"""Mesh peer engine: relay forwarding, prekey cache, inbox/outbox SQLite, and feed gossip."""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time

from graviton.crypto.aead import AeadUnavailableError, aead_available, open_sealed, seal
from graviton.crypto.kdf import hkdf
from graviton.mesh.protocol import (
    MAX_EPOCH_LAG,
    MeshEnvelope,
    MeshFormatError,
    MeshVerificationError,
    PrekeyBundle,
    PrekeyItem,
    append_hop_record,
    create_origin_envelope,
    create_prekey_bundle,
    decode_mesh_envelope,
    decode_prekey_bundle,
    encode_mesh_envelope,
    encode_prekey_bundle,
    open_mesh_payload,
    seal_mesh_payload,
    verify_mesh_envelope,
    verify_prekey_bundle,
)
from graviton.net.client import NodeClient
from graviton.nodes import Node
from graviton.storage import atomic_write_text

MAX_OUTBOX_TOTAL = 200
MAX_OUTBOX_PER_ORIGIN = 50
BACKOFF_SCHEDULE_S = (0.25, 0.5, 1.0, 2.0, 4.0)


class MeshPeerEngine:
    """Manages mesh.db, prekeys, relay algorithm, outbox retries, and neighbour feed gossip."""

    def __init__(
        self,
        node_dir: Path,
        node: Node,
        *,
        handle: str,
        device_id: str,
        key_version: int,
        signing_sk: bytes,
        neighbours: dict[str, dict],
        sync_interval_s: float = 0.2,
        audit_fn=None,
        malicious_tamper: bool = False,
    ) -> None:
        self.node_dir = Path(node_dir)
        self.node = node
        self.handle = handle
        self.device_id = device_id
        self.key_version = key_version
        self._signing_sk = bytes(signing_sk)
        self.neighbours = {k: dict(v) for k, v in neighbours.items()}
        self.sync_interval_s = sync_interval_s
        self._audit_fn = audit_fn
        self.malicious_tamper = malicious_tamper

        self.db_path = self.node_dir / "mesh.db"
        self.prekey_secrets_path = self.node_dir / "mesh_prekeys.enc.json"
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

        self._init_db()
        if aead_available():
            self._ensure_own_prekeys()

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return closing(conn)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS seen (
                    origin TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    first_seen INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (origin, message_id)
                );
                CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    origin TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    neighbour TEXT NOT NULL,
                    message_bytes BLOB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_try REAL NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inbox (
                    message_id TEXT PRIMARY KEY,
                    origin TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    sealed_plaintext TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS prekeys (
                    owner TEXT NOT NULL,
                    prekey_id TEXT NOT NULL,
                    kem_pk_b64 TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    bundle_bytes BLOB NOT NULL,
                    PRIMARY KEY (owner, prekey_id)
                );
                """
            )

    def _audit(
        self,
        actor: str,
        op_name: str,
        decision: str,
        reason: str,
        *,
        message_id: str = "",
        origin: str = "",
        destination: str = "",
        hop_index: int = 0,
        neighbour: str = "",
        auth_verified: bool = True,
    ) -> None:
        if self._audit_fn is None:
            return
        meta = json.dumps(
            {
                "service": "mesh",
                "reason": reason,
                "message_id": message_id,
                "origin": origin,
                "destination": destination,
                "hop_index": hop_index,
                "neighbour": neighbour,
                "auth_verified": auth_verified,
            },
            separators=(",", ":"),
        )
        self._audit_fn(actor, "mesh", op_name, decision, meta)

    def _inbox_key(self) -> bytes:
        return hkdf(b"graviton-mesh-inbox", self._signing_sk, b"mesh-inbox-v1", 32)

    def _prekey_store_key(self) -> bytes:
        return hkdf(b"graviton-mesh-prekeys", self._signing_sk, b"prekeys-v1", 32)

    def _load_prekey_secrets(self) -> dict[str, str]:
        if not self.prekey_secrets_path.is_file():
            return {}
        raw = json.loads(self.prekey_secrets_path.read_text(encoding="utf-8"))
        pt = open_sealed(
            self._prekey_store_key(),
            base64.b64decode(raw["nonce_b64"]),
            base64.b64decode(raw["ct_b64"]),
            b"mesh-prekeys-v1",
        )
        return json.loads(pt.decode("utf-8"))

    def _save_prekey_secrets(self, sk_map_b64: dict[str, str]) -> None:
        pt = json.dumps(sk_map_b64, separators=(",", ":")).encode("utf-8")
        nonce, ct = seal(self._prekey_store_key(), pt, b"mesh-prekeys-v1")
        atomic_write_text(
            self.prekey_secrets_path,
            json.dumps(
                {
                    "version": 1,
                    "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                    "ct_b64": base64.b64encode(ct).decode("ascii"),
                },
                separators=(",", ":"),
            ),
        )

    def _consume_prekey_sk(self, prekey_id: str) -> bytes | None:
        with self._lock:
            sk_map = self._load_prekey_secrets()
            val = sk_map.pop(prekey_id, None)
            if val is None:
                return None
            self._save_prekey_secrets(sk_map)
            return base64.b64decode(val, validate=True)

    def _ensure_own_prekeys(self) -> None:
        now = int(time.time())
        with self._lock:
            sk_map = self._load_prekey_secrets()
            if len(sk_map) >= 4:
                return
            bundle, new_secrets = create_prekey_bundle(
                owner=self.handle,
                device_id=self.device_id,
                key_version=self.key_version,
                signing_sk=self._signing_sk,
                created_at=now,
                expires_at=now + 86400,
                count=8,
            )
            for pid, sk in new_secrets.items():
                sk_map[pid] = base64.b64encode(sk).decode("ascii")
            self._save_prekey_secrets(sk_map)
            self._store_verified_bundle(bundle, encode_prekey_bundle(bundle))

    def get_own_bundle_bytes(self) -> bytes:
        now = int(time.time())
        bundle, new_secrets = create_prekey_bundle(
            owner=self.handle,
            device_id=self.device_id,
            key_version=self.key_version,
            signing_sk=self._signing_sk,
            created_at=now,
            expires_at=now + 86400,
            count=8,
        )
        with self._lock:
            sk_map = self._load_prekey_secrets()
            for pid, sk in new_secrets.items():
                sk_map[pid] = base64.b64encode(sk).decode("ascii")
            self._save_prekey_secrets(sk_map)
        raw = encode_prekey_bundle(bundle)
        self._store_verified_bundle(bundle, raw)
        return raw

    def _store_verified_bundle(self, bundle: PrekeyBundle, raw: bytes) -> None:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for it in bundle.items:
                conn.execute(
                    "INSERT OR REPLACE INTO prekeys (owner, prekey_id, kem_pk_b64, expires_at, bundle_bytes) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        bundle.owner,
                        it.prekey_id,
                        base64.b64encode(it.kem_pk).decode("ascii"),
                        bundle.expires_at,
                        raw,
                    ),
                )
            conn.execute("COMMIT")

    def pop_cached_prekey(self, owner: str) -> PrekeyItem | None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM prekeys WHERE expires_at < ?", (now,))
            row = conn.execute(
                "SELECT prekey_id, kem_pk_b64 FROM prekeys WHERE owner = ? LIMIT 1",
                (owner,),
            ).fetchone()
            if row is not None:
                conn.execute(
                    "DELETE FROM prekeys WHERE owner = ? AND prekey_id = ?",
                    (owner, row["prekey_id"]),
                )
            conn.execute("COMMIT")
        if row is None:
            return None
        return PrekeyItem(
            prekey_id=str(row["prekey_id"]),
            kem_pk=base64.b64decode(row["kem_pk_b64"], validate=True),
        )

    def _is_active_neighbour(self, handle: str) -> bool:
        info = self.neighbours.get(handle)
        return bool(info and info.get("up", True))

    def set_link_state(self, neighbour: str, state: str) -> bool:
        if neighbour not in self.neighbours or state not in ("up", "down"):
            return False
        self.neighbours[neighbour]["up"] = state == "up"
        return True

    def start_background(self) -> None:
        self._stop_event.clear()
        t_out = threading.Thread(target=self._outbox_loop, daemon=True)
        t_gos = threading.Thread(target=self._gossip_loop, daemon=True)
        t_out.start()
        t_gos.start()
        self._threads = [t_out, t_gos]

    def stop_background(self) -> None:
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads = []

    def _resolve_key(self, actor: str, dev: str, ver: int) -> bytes | None:
        return self.node.get_device_public_key(actor, dev, ver)

    def _is_revoked_now(self, actor: str, dev: str, ver: int) -> bool:
        return self.node.check_actor(actor).decision != "allow"

    def _is_revoked_at(self, actor: str, dev: str, ver: int, epoch: int) -> bool:
        return self.node.was_key_revoked_at_epoch(actor, dev, ver, epoch)

    def handle_prekey_announce(self, neighbour: str, raw_bundle: bytes) -> tuple[bool, dict]:
        if not self._is_active_neighbour(neighbour):
            self._audit(neighbour, "PREKEY_ANNOUNCE", "deny", "NEIGHBOUR_NOT_ALLOWED", neighbour=neighbour)
            return False, {}
        try:
            bundle = decode_prekey_bundle(raw_bundle)
            if self._is_revoked_now(bundle.owner, bundle.device_id, bundle.key_version):
                raise MeshVerificationError("OWNER_REVOKED", "Prekey owner revoked")
            pk = self._resolve_key(bundle.owner, bundle.device_id, bundle.key_version)
            if pk is None:
                raise MeshVerificationError("UNKNOWN_OWNER", "Unknown prekey owner key")
            verify_prekey_bundle(bundle, pk, now=int(time.time()))
        except (MeshFormatError, MeshVerificationError) as exc:
            self._audit(neighbour, "PREKEY_ANNOUNCE", "deny", str(exc), neighbour=neighbour)
            return False, {}

        # Deduplicate using prekeys table check
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM prekeys WHERE owner = ? AND prekey_id = ?",
                (bundle.owner, bundle.items[0].prekey_id),
            ).fetchone()
        if existing is not None:
            return True, {"stored": False, "duplicate": True}

        self._store_verified_bundle(bundle, raw_bundle)
        self._audit(neighbour, "PREKEY_ANNOUNCE", "allow", f"owner={bundle.owner}", origin=bundle.owner, neighbour=neighbour)
        self._gossip_prekey_to_neighbours(raw_bundle, exclude=neighbour)
        return True, {"stored": True, "owner": bundle.owner}

    def _gossip_prekey_to_neighbours(self, raw_bundle: bytes, *, exclude: str | None = None) -> None:
        for nb, info in list(self.neighbours.items()):
            if nb == exclude or not info.get("up", True):
                continue
            try:
                npk = base64.b64decode(info["node_pk_b64"]) if info.get("node_pk_b64") else None
                with NodeClient(info["host"], int(info["port"]), expected_node_pk=npk, timeout=2.0) as cli:
                    cli.prekey_announce(self.handle, self.device_id, self.key_version, self._signing_sk, raw_bundle)
            except Exception:
                pass

    def handle_mesh_forward(self, neighbour: str, raw_envelope: bytes, *, allow_self_origin: bool = False) -> tuple[bool, dict]:
        if not allow_self_origin and not self._is_active_neighbour(neighbour):
            self._audit(neighbour, "MESH_DROP", "deny", "NEIGHBOUR_NOT_ALLOWED", neighbour=neighbour)
            return False, {}

        try:
            env = decode_mesh_envelope(raw_envelope)
        except MeshFormatError as exc:
            self._audit(neighbour, "MESH_DROP", "deny", f"FORMAT:{exc}", neighbour=neighbour)
            return False, {}

        h = env.header
        mid_hex = h.message_id.hex()
        now = int(time.time())

        # Cheap dedupe lookup BEFORE expensive ML-DSA verification
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM seen WHERE expires_at < ?", (now,))
            dup = conn.execute(
                "SELECT 1 FROM seen WHERE origin = ? AND message_id = ?",
                (h.origin, mid_hex),
            ).fetchone()
            conn.execute("COMMIT")
        if dup is not None:
            self._audit(neighbour, "MESH_DROP", "deny", "DUPLICATE", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(env.hops), neighbour=neighbour)
            return True, {"duplicate": True}

        feed_id, _ = self.node.get_trust_root()
        is_dest = h.destination == self.handle
        try:
            notes = verify_mesh_envelope(
                env,
                expected_feed_id=feed_id,
                authenticated_neighbour=neighbour,
                now=now,
                current_epoch=self.node.applied_epoch(),
                resolve_key_fn=self._resolve_key,
                is_revoked_now_fn=self._is_revoked_now,
                is_revoked_at_epoch_fn=self._is_revoked_at,
                for_delivery=is_dest,
            )
        except MeshVerificationError as exc:
            self._audit(neighbour, "MESH_DROP", "deny", exc.reason, message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(env.hops), neighbour=neighbour)
            return False, {}

        # ONLY NOW insert into seen cache (prevents cache poisoning)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR IGNORE INTO seen (origin, message_id, first_seen, expires_at) VALUES (?, ?, ?, ?)",
                (h.origin, mid_hex, now, h.expires_at),
            )
            conn.execute("COMMIT")

        if is_dest:
            try:
                pt = open_mesh_payload(
                    origin=h.origin,
                    destination=h.destination,
                    message_id=h.message_id,
                    inner_payload=env.inner_payload,
                    consume_prekey_sk_fn=self._consume_prekey_sk,
                )
            except (MeshFormatError, MeshVerificationError, AeadUnavailableError) as exc:
                self._audit(neighbour, "MESH_DROP", "deny", f"DECRYPT:{exc}", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(env.hops), neighbour=neighbour)
                return False, {}
            nonce, ct = seal(self._inbox_key(), pt, mid_hex.encode("ascii"))
            sealed_json = json.dumps(
                {"nonce_b64": base64.b64encode(nonce).decode("ascii"), "ct_b64": base64.b64encode(ct).decode("ascii")},
                separators=(",", ":"),
            )
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT OR REPLACE INTO inbox (message_id, origin, received_at, sealed_plaintext) VALUES (?, ?, ?, ?)",
                    (mid_hex, h.origin, now, sealed_json),
                )
                conn.execute("COMMIT")
            self._audit(self.handle, "MESH_DELIVER", "allow", ",".join(notes) or "DELIVERED", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(env.hops), neighbour=neighbour)
            return True, {"delivered": True, "message_id": mid_hex}

        # Relay forward path
        if len(env.hops) >= h.max_hops:
            self._audit(self.handle, "MESH_DROP", "deny", "HOP_LIMIT_EXCEEDED", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(env.hops), neighbour=neighbour)
            return True, {"dropped": "hop_limit"}

        if not allow_self_origin:
            fwd_env = append_hop_record(
                env,
                relay_handle=self.handle,
                relay_device_id=self.device_id,
                relay_key_version=self.key_version,
                relay_epoch=self.node.applied_epoch(),
                relay_sk=self._signing_sk,
            )
        else:
            fwd_env = env

        if self.malicious_tamper and fwd_env.inner_payload:
            bad = bytearray(fwd_env.inner_payload)
            bad[0] ^= 0xFF
            fwd_env = MeshEnvelope(
                header=fwd_env.header,
                origin_sig=fwd_env.origin_sig,
                inner_payload=bytes(bad),
                hops=fwd_env.hops,
            )

        fwd_bytes = encode_mesh_envelope(fwd_env)
        already_on_path = {h.origin} | {hp.relay_handle for hp in fwd_env.hops}
        targets = [
            nb
            for nb, info in self.neighbours.items()
            if info.get("up", True) and nb != neighbour and nb not in already_on_path
        ]
        queued = 0
        forwarded = 0
        for nb in targets:
            if self._send_to_neighbour(nb, fwd_bytes):
                forwarded += 1
                self._audit(self.handle, "MESH_FORWARD", "allow", f"to={nb}", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(fwd_env.hops), neighbour=nb)
            else:
                if self._enqueue_outbox(h.origin, mid_hex, nb, fwd_bytes, h.expires_at):
                    queued += 1
                    self._audit(self.handle, "MESH_QUEUE", "allow", f"queued_for={nb}", message_id=mid_hex, origin=h.origin, destination=h.destination, hop_index=len(fwd_env.hops), neighbour=nb)
        return True, {"forwarded": forwarded, "queued": queued, "message_id": mid_hex}

    def _send_to_neighbour(self, nb: str, fwd_bytes: bytes) -> bool:
        info = self.neighbours.get(nb)
        if not info or not info.get("up", True):
            return False
        try:
            npk = base64.b64decode(info["node_pk_b64"]) if info.get("node_pk_b64") else None
            with NodeClient(info["host"], int(info["port"]), expected_node_pk=npk, timeout=5.0) as cli:
                cli.mesh_forward(self.handle, self.device_id, self.key_version, self._signing_sk, fwd_bytes)
            return True
        except Exception as exc:
            self._audit(self.handle, "MESH_SEND_ERR", "deny", f"{nb}:{type(exc).__name__}:{exc}", neighbour=nb)
            return False

    def _enqueue_outbox(self, origin: str, message_id: str, neighbour: str, msg_bytes: bytes, expires_at: int) -> bool:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            tot = conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
            orig_cnt = conn.execute("SELECT COUNT(*) FROM outbox WHERE origin = ?", (origin,)).fetchone()[0]
            if tot >= MAX_OUTBOX_TOTAL or orig_cnt >= MAX_OUTBOX_PER_ORIGIN:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                "INSERT INTO outbox (origin, message_id, neighbour, message_bytes, attempts, next_try, expires_at) "
                "VALUES (?, ?, ?, ?, 0, ?, ?)",
                (origin, message_id, neighbour, msg_bytes, time.time() + BACKOFF_SCHEDULE_S[0], expires_at),
            )
            conn.execute("COMMIT")
        return True

    def _outbox_loop(self) -> None:
        while not self._stop_event.wait(0.25):
            now_f = time.time()
            now_i = int(now_f)
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM outbox WHERE expires_at < ?", (now_i,))
                rows = conn.execute(
                    "SELECT id, origin, message_id, neighbour, message_bytes, attempts FROM outbox "
                    "WHERE next_try <= ? ORDER BY id ASC LIMIT 10",
                    (now_f,),
                ).fetchall()
                conn.execute("COMMIT")
            for r in rows:
                if self._send_to_neighbour(r["neighbour"], bytes(r["message_bytes"])):
                    with self._connect() as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute("DELETE FROM outbox WHERE id = ?", (r["id"],))
                        conn.execute("COMMIT")
                    self._audit(self.handle, "MESH_RETRY", "allow", f"delivered_to={r['neighbour']}", message_id=r["message_id"], origin=r["origin"], neighbour=r["neighbour"])
                else:
                    att = int(r["attempts"]) + 1
                    delay = BACKOFF_SCHEDULE_S[min(att, len(BACKOFF_SCHEDULE_S) - 1)]
                    with self._connect() as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute("UPDATE outbox SET attempts = ?, next_try = ? WHERE id = ?", (att, time.time() + delay, r["id"]))
                        conn.execute("COMMIT")

    def _gossip_loop(self) -> None:
        while not self._stop_event.wait(self.sync_interval_s):
            my_epoch = self.node.applied_epoch()
            for nb, info in list(self.neighbours.items()):
                if not info.get("up", True):
                    continue
                try:
                    npk = base64.b64decode(info["node_pk_b64"]) if info.get("node_pk_b64") else None
                    with NodeClient(info["host"], int(info["port"]), expected_node_pk=npk, timeout=2.0) as cli:
                        if cli.hello and cli.hello.node_epoch > my_epoch:
                            entries = cli.feed_pull(self.handle, self.device_id, self.key_version, self._signing_sk, my_epoch)
                            if entries:
                                self.node.apply_entries(entries)
                                my_epoch = self.node.applied_epoch()
                                self.push_feed_to_neighbours(entries, exclude=nb)
                except Exception:
                    pass

    def push_feed_to_neighbours(self, entries: list[bytes], *, exclude: str | None = None) -> None:
        if not entries:
            return
        for nb, info in list(self.neighbours.items()):
            if nb == exclude or not info.get("up", True):
                continue
            try:
                npk = base64.b64decode(info["node_pk_b64"]) if info.get("node_pk_b64") else None
                with NodeClient(info["host"], int(info["port"]), expected_node_pk=npk, timeout=2.0) as cli:
                    cli.feed_push(entries)
            except Exception:
                pass

    def read_inbox(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT message_id, origin, received_at, sealed_plaintext FROM inbox ORDER BY received_at ASC"
            ).fetchall()
        out: list[dict] = []
        for r in rows:
            blob = json.loads(r["sealed_plaintext"])
            pt = open_sealed(
                self._inbox_key(),
                base64.b64decode(blob["nonce_b64"]),
                base64.b64decode(blob["ct_b64"]),
                str(r["message_id"]).encode("ascii"),
            )
            out.append(
                {
                    "message_id": r["message_id"],
                    "origin": r["origin"],
                    "received_at": int(r["received_at"]),
                    "text": pt.decode("utf-8", errors="replace"),
                }
            )
        return out
