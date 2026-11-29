"""Mesh cluster orchestrator, link/node lifecycle, and external probes (Stage M3)."""
from __future__ import annotations

import base64
import json
import math
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import time

from graviton.crypto.keystore import load_keystore, save_keystore
from graviton.crypto.signatures import generate_signing_keypair
from graviton.daemon.node import init_node_daemon
from graviton.feed.author import FeedAuthor
from graviton.mesh.protocol import (
    PrekeyItem,
    create_origin_envelope,
    encode_mesh_envelope,
    seal_mesh_payload,
)
from graviton.net.client import NodeClient
from graviton.net.protocol import OP_STATUS, STATUS_DENIED, STATUS_OK
from graviton.storage import atomic_write_text, ensure_state_dir

DEFAULT_TOPOLOGY = {
    "peers": ["kavya", "arjun", "tara", "dev", "neel", "meera", "zoya", "mallory"],
    "links": [
        ["arjun", "tara"],
        ["tara", "dev"],
        ["dev", "neel"],
        ["arjun", "meera"],
        ["meera", "zoya"],
        ["zoya", "neel"],
        ["kavya", "tara"],
        ["kavya", "meera"],
        ["mallory", "dev"],
        ["mallory", "zoya"],
    ],
}

CLUSTER_META = "mesh_cluster.json"


def _alloc_ports(n: int) -> list[int]:
    socks = []
    ports = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def _wait_ready(proc: subprocess.Popen, ready_file: Path, timeout: float = 12.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"Mesh peer exited early ({proc.returncode}): {out}\n{err}")
        if ready_file.is_file():
            try:
                info = json.loads(ready_file.read_text(encoding="utf-8"))
                if "port" in info:
                    return info
            except Exception:
                pass
        time.sleep(0.05)
    proc.kill()
    raise TimeoutError("Mesh peer readiness timed out")


def mesh_init(
    mesh_dir: Path,
    passphrase: str,
    *,
    topology_path: Path | None = None,
    group_name: str = "workplace-mesh",
    demo_bootstrap: bool = True,
) -> dict:
    ensure_state_dir(mesh_dir)
    topo = json.loads(topology_path.read_text(encoding="utf-8")) if topology_path else dict(DEFAULT_TOPOLOGY)
    peers = list(topo["peers"])
    links = [list(e) for e in topo["links"]]

    admin_pk, admin_sk = generate_signing_keypair()
    feed_id = secrets.token_hex(16)
    save_keystore(mesh_dir / "admin.keystore.json", f"admin:{group_name}", admin_pk, admin_sk, passphrase)
    author = FeedAuthor(feed_id, admin_sk)
    entries = [author.genesis()]

    ports = _alloc_ports(len(peers))
    port_map = dict(zip(peers, ports))
    adj: dict[str, list[str]] = {h: [] for h in peers}
    for a, b in links:
        adj[a].append(b)
        adj[b].append(a)

    node_pks: dict[str, str] = {}
    peer_meta: dict[str, dict] = {}
    for h in peers:
        pdir = mesh_dir / "peers" / h
        _, npk, _ = init_node_daemon(pdir, h, feed_id, admin_pk)
        npk_b64 = base64.b64encode(npk).decode("ascii")
        node_pks[h] = npk_b64
        pk, sk = generate_signing_keypair()
        dev_id = f"{h}-dev"
        save_keystore(pdir / "peer.keystore.json", f"mesh:{h}:{dev_id}", pk, sk, passphrase)
        if demo_bootstrap:
            entries.append(author.register_key(h, dev_id, pk))
        peer_meta[h] = {
            "handle": h,
            "device_id": dev_id,
            "key_version": 1,
            "host": "127.0.0.1",
            "port": port_map[h],
            "node_pk_b64": npk_b64,
            "dir": str(pdir),
            "pid": None,
        }

    for h in peers:
        pdir = mesh_dir / "peers" / h
        nbs = {
            nb: {"host": "127.0.0.1", "port": port_map[nb], "node_pk_b64": node_pks[nb], "up": True}
            for nb in adj[h]
        }
        atomic_write_text(
            pdir / "peer_config.json",
            json.dumps(
                {
                    "handle": h,
                    "device_id": peer_meta[h]["device_id"],
                    "key_version": 1,
                    "neighbours": nbs,
                    "operators": ["kavya", "admin"],
                },
                separators=(",", ":"),
            ),
        )

    cluster = {
        "group_name": group_name,
        "feed_id": feed_id,
        "admin_pk_b64": base64.b64encode(admin_pk).decode("ascii"),
        "author_epoch": author.epoch,
        "author_last_hash_hex": author.last_hash.hex(),
        "entries_hex": [e.hex() for e in entries],
        "links": links,
        "peers": peer_meta,
    }
    atomic_write_text(mesh_dir / CLUSTER_META, json.dumps(cluster, indent=2))
    return cluster


def _load_cluster(mesh_dir: Path) -> dict:
    return json.loads((mesh_dir / CLUSTER_META).read_text(encoding="utf-8"))


def _save_cluster(mesh_dir: Path, cluster: dict) -> None:
    atomic_write_text(mesh_dir / CLUSTER_META, json.dumps(cluster, indent=2))


def mesh_node_start(
    mesh_dir: Path,
    handle: str,
    passphrase: str,
    *,
    sync_interval_s: float = 0.15,
    malicious_tamper: bool = False,
) -> dict:
    cluster = _load_cluster(mesh_dir)
    pm = cluster["peers"][handle]
    pdir = Path(pm["dir"])
    ready = pdir / "ready.json"
    ready.unlink(missing_ok=True)
    env = os.environ.copy()
    env["GRAVITON_MESH_PASSPHRASE"] = passphrase
    cmd = [
        sys.executable, "-m", "graviton.mesh.run_peer",
        "--dir", str(pdir),
        "--listen", f"{pm['host']}:{pm['port']}",
        "--ready-file", str(ready),
        "--sync-interval", str(sync_interval_s),
    ]
    if malicious_tamper:
        cmd.append("--malicious-tamper")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    info = _wait_ready(proc, ready)
    pm["pid"] = proc.pid
    pm["port"] = int(info["port"])
    _save_cluster(mesh_dir, cluster)
    with NodeClient(pm["host"], pm["port"], expected_node_pk=base64.b64decode(pm["node_pk_b64"])) as cli:
        cli.feed_push([bytes.fromhex(h) for h in cluster["entries_hex"]])
    return pm


def mesh_node_stop(mesh_dir: Path, handle: str, *, force: bool = False) -> bool:
    cluster = _load_cluster(mesh_dir)
    pm = cluster["peers"][handle]
    pid = pm.get("pid")
    if pid is None:
        return False
    try:
        sig = signal.SIGKILL if (force and hasattr(signal, "SIGKILL")) else signal.SIGTERM
        os.kill(int(pid), sig)
    except OSError:
        pass
    pm["pid"] = None
    _save_cluster(mesh_dir, cluster)
    return True


def _announce_all_prekeys(cluster: dict, passphrase: str) -> None:
    for h, pm in cluster["peers"].items():
        pdir = Path(pm["dir"])
        conn = sqlite3.connect(str(pdir / "mesh.db"))
        row = conn.execute("SELECT bundle_bytes FROM prekeys WHERE owner = ? LIMIT 1", (h,)).fetchone()
        conn.close()
        if row is None:
            continue
        bundle_b = bytes(row[0])
        _, _, sk = load_keystore(pdir / "peer.keystore.json", passphrase)
        # Announce to self's first neighbour so it gossips across the mesh
        cfg = json.loads((pdir / "peer_config.json").read_text(encoding="utf-8"))
        for nb in cfg.get("neighbours", {}):
            nb_pm = cluster["peers"][nb]
            try:
                with NodeClient(nb_pm["host"], int(nb_pm["port"]), expected_node_pk=base64.b64decode(nb_pm["node_pk_b64"])) as cli:
                    cli.prekey_announce(h, pm["device_id"], 1, sk, bundle_b)
                break
            except Exception:
                continue


def mesh_up(
    mesh_dir: Path,
    passphrase: str,
    *,
    sync_interval_s: float = 0.15,
    malicious_peers: set[str] | None = None,
) -> dict:
    cluster = _load_cluster(mesh_dir)
    mal = malicious_peers or set()
    for h in cluster["peers"]:
        mesh_node_start(mesh_dir, h, passphrase, sync_interval_s=sync_interval_s, malicious_tamper=(h in mal))
    cluster = _load_cluster(mesh_dir)
    _announce_all_prekeys(cluster, passphrase)
    time.sleep(0.4)
    return cluster


def mesh_down(mesh_dir: Path) -> int:
    if not (mesh_dir / CLUSTER_META).is_file():
        return 0
    cluster = _load_cluster(mesh_dir)
    stopped = 0
    for h, pm in cluster["peers"].items():
        if pm.get("pid") is not None:
            mesh_node_stop(mesh_dir, h)
            stopped += 1
    return stopped


def mesh_status(mesh_dir: Path) -> list[dict]:
    cluster = _load_cluster(mesh_dir)
    out: list[dict] = []
    for h, pm in cluster["peers"].items():
        epoch = None
        alive = False
        try:
            with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"]), timeout=5.0) as cli:
                alive = True
                epoch = cli.hello.node_epoch if cli.hello else None
        except Exception:
            pass
        out.append({"handle": h, "pid": pm.get("pid"), "alive": alive, "host": pm["host"], "port": pm["port"], "epoch": epoch})
    return out


def mesh_send(
    mesh_dir: Path,
    origin: str,
    destination: str,
    text: str,
    passphrase: str,
    *,
    max_hops: int = 4,
    ttl_s: int = 120,
) -> dict:
    cluster = _load_cluster(mesh_dir)
    orig_pm = cluster["peers"][origin]
    pdir = Path(orig_pm["dir"])
    _, _, orig_sk = load_keystore(pdir / "peer.keystore.json", passphrase)

    conn = sqlite3.connect(str(pdir / "mesh.db"))
    row = conn.execute("SELECT prekey_id, kem_pk_b64 FROM prekeys WHERE owner = ? LIMIT 1", (destination,)).fetchone()
    if row is not None:
        conn.execute("DELETE FROM prekeys WHERE owner = ? AND prekey_id = ?", (destination, row[0]))
        conn.commit()
    conn.close()
    if row is None:
        raise RuntimeError(f"No cached prekey available for '{destination}'")
    pk_item = PrekeyItem(str(row[0]), base64.b64decode(row[1]))

    now = int(time.time())
    mid = secrets.token_bytes(16)
    ct = seal_mesh_payload(
        origin=origin, destination=destination, message_id=mid, prekey=pk_item, plaintext=text.encode("utf-8")
    )
    env = create_origin_envelope(
        feed_id=cluster["feed_id"],
        origin=origin,
        origin_device_id=orig_pm["device_id"],
        origin_key_version=int(orig_pm["key_version"]),
        origin_sk=orig_sk,
        destination=destination,
        inner_payload=ct,
        max_hops=max_hops,
        created_at=now,
        expires_at=now + ttl_s,
        message_id=mid,
    )
    with NodeClient(orig_pm["host"], int(orig_pm["port"]), expected_node_pk=base64.b64decode(orig_pm["node_pk_b64"])) as cli:
        return cli.mesh_forward(origin, orig_pm["device_id"], int(orig_pm["key_version"]), orig_sk, encode_mesh_envelope(env))


def mesh_inbox(mesh_dir: Path, handle: str, passphrase: str) -> list[dict]:
    cluster = _load_cluster(mesh_dir)
    pm = cluster["peers"][handle]
    _, _, sk = load_keystore(Path(pm["dir"]) / "peer.keystore.json", passphrase)
    with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"])) as cli:
        return cli.mesh_inbox(handle, pm["device_id"], int(pm["key_version"]), sk)


def mesh_link(mesh_dir: Path, state: str, peer_a: str, peer_b: str, passphrase: str) -> None:
    cluster = _load_cluster(mesh_dir)
    kavya_pm = cluster["peers"]["kavya"]
    _, _, kavya_sk = load_keystore(Path(kavya_pm["dir"]) / "peer.keystore.json", passphrase)
    for src, dst in ((peer_a, peer_b), (peer_b, peer_a)):
        pm = cluster["peers"][src]
        with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"])) as cli:
            cli.mesh_link("kavya", kavya_pm["device_id"], int(kavya_pm["key_version"]), kavya_sk, dst, state)


def mesh_revoke_via(mesh_dir: Path, target_handle: str, via_peer: str, passphrase: str) -> dict:
    cluster = _load_cluster(mesh_dir)
    _, _, admin_sk = load_keystore(mesh_dir / "admin.keystore.json", passphrase)
    author = FeedAuthor(cluster["feed_id"], admin_sk)
    author.epoch = int(cluster["author_epoch"])
    author.last_hash = bytes.fromhex(cluster["author_last_hash_hex"])
    rev_entry = author.revoke_actor(target_handle)
    cluster["author_epoch"] = author.epoch
    cluster["author_last_hash_hex"] = author.last_hash.hex()
    cluster["entries_hex"].append(rev_entry.hex())
    _save_cluster(mesh_dir, cluster)

    pm = cluster["peers"][via_peer]
    with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"])) as cli:
        return cli.feed_push([rev_entry])


def mesh_probe(mesh_dir: Path, mode: str, passphrase: str, *, runs: int = 30) -> dict:
    cluster = _load_cluster(mesh_dir)
    if mode == "revocation":
        _, _, admin_sk = load_keystore(mesh_dir / "admin.keystore.json", passphrase)
        author = FeedAuthor(cluster["feed_id"], admin_sk)
        author.epoch = int(cluster["author_epoch"])
        author.last_hash = bytes.fromhex(cluster["author_last_hash_hex"])
        via_pm = cluster["peers"]["kavya"]
        live_peers = [pm for h, pm in cluster["peers"].items() if pm.get("pid") is not None]
        samples: list[float] = []
        for i in range(runs):
            uh = f"mprobe-{i}"
            ud = f"mprobe-dev-{i}"
            upk, usk = generate_signing_keypair()
            reg = author.register_key(uh, ud, upk)
            with NodeClient(via_pm["host"], int(via_pm["port"]), expected_node_pk=base64.b64decode(via_pm["node_pk_b64"])) as cli:
                cli.feed_push([reg])
            # Wait for all live peers to allow uh
            dl = time.monotonic() + 10.0
            for pm in live_peers:
                while time.monotonic() < dl:
                    try:
                        with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"]), timeout=2.0) as cli:
                            if cli.send_request(uh, ud, 1, usk, OP_STATUS).status == STATUS_OK:
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
            rev = author.revoke_actor(uh)
            t0 = time.monotonic_ns()
            with NodeClient(via_pm["host"], int(via_pm["port"]), expected_node_pk=base64.b64decode(via_pm["node_pk_b64"])) as cli:
                cli.feed_push([rev])
            rem = list(live_peers)
            last_ms = 0.0
            dl2 = time.monotonic() + 15.0
            while rem and time.monotonic() < dl2:
                still = []
                for pm in rem:
                    try:
                        with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"]), timeout=2.0) as cli:
                            if cli.send_request(uh, ud, 1, usk, OP_STATUS).status == STATUS_DENIED:
                                last_ms = max(last_ms, (time.monotonic_ns() - t0) / 1_000_000.0)
                                continue
                    except Exception:
                        pass
                    still.append(pm)
                rem = still
                if rem:
                    time.sleep(0.05)
            samples.append(round(last_ms, 3))
        s = sorted(samples)
        p95 = s[min(len(s) - 1, max(0, math.ceil(0.95 * len(s)) - 1))]
        return {"mode": "revocation", "runs": runs, "peer_count": len(live_peers), "last_peer_median_ms": round(statistics.median(s), 3), "last_peer_p95_ms": round(p95, 3), "last_peer_max_ms": round(max(s), 3)}

    if mode == "latency":
        t0 = time.monotonic_ns()
        res = mesh_send(mesh_dir, "arjun", "neel", f"lat-{secrets.token_hex(4)}", passphrase)
        mid = res["message_id"]
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            if any(m["message_id"] == mid for m in mesh_inbox(mesh_dir, "neel", passphrase)):
                return {"mode": "latency", "e2ee_ms": round((time.monotonic_ns() - t0) / 1_000_000.0, 3)}
            time.sleep(0.05)
        raise TimeoutError("Latency probe timed out")

    if mode == "throughput":
        cnt = 5
        t0 = time.monotonic_ns()
        for i in range(cnt):
            mesh_send(mesh_dir, "arjun", "neel", f"tp-{i}", passphrase)
        dt = max(1e-6, (time.monotonic_ns() - t0) / 1_000_000_000.0)
        return {"mode": "throughput", "messages": cnt, "msgs_per_sec": round(cnt / dt, 3)}

    raise ValueError(f"Unknown probe mode: {mode}")
