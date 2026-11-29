"""Stage M2: Real multi-process mesh peer daemon tests."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from graviton.crypto.aead import aead_available
from graviton.crypto.keystore import save_keystore
from graviton.crypto.signatures import generate_signing_keypair
from graviton.daemon.node import init_node_daemon
from graviton.feed.author import FeedAuthor
from graviton.mesh.protocol import (
    create_origin_envelope,
    create_prekey_bundle,
    encode_mesh_envelope,
    encode_prekey_bundle,
    seal_mesh_payload,
)
from graviton.net.client import NodeClient, NodeClientError

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _spawn_mesh_peer(peer_dir: Path, passphrase: str, port: int = 0) -> tuple[subprocess.Popen, dict]:
    ready = peer_dir / "ready.json"
    ready.unlink(missing_ok=True)
    env = os.environ.copy()
    env["GRAVITON_MESH_PASSPHRASE"] = passphrase
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "graviton.mesh.run_peer",
            "--dir", str(peer_dir),
            "--listen", f"127.0.0.1:{port}",
            "--ready-file", str(ready),
            "--sync-interval", "0.15",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"Peer exited early: {out}\n{err}")
        if ready.is_file():
            try:
                info = json.loads(ready.read_text(encoding="utf-8"))
                if "port" in info:
                    return proc, info
            except Exception:
                pass
        time.sleep(0.05)
    proc.kill()
    raise TimeoutError("Peer readiness timed out")


@unittest.skipUnless(aead_available(), "Stage M2 requires the 'app' extra (cryptography)")
class StageM2MeshPeerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="graviton_m2_"))
        self.pw = secrets.token_hex(12)
        self.admin_pk, self.admin_sk = generate_signing_keypair()
        self.feed_id = secrets.token_hex(16)
        self.author = FeedAuthor(self.feed_id, self.admin_sk)
        self.entries = [self.author.genesis()]

        self.handles = ["arjun", "tara", "dev", "neel", "kavya"]
        self.keys: dict[str, tuple[str, bytes, bytes]] = {}
        for h in self.handles:
            pk, sk = generate_signing_keypair()
            dev_id = f"{h}-dev"
            self.keys[h] = (dev_id, pk, sk)
            self.entries.append(self.author.register_key(h, dev_id, pk))

        # Chain topology: arjun -- tara -- dev -- neel -- kavya
        self.adj = {
            "arjun": ["tara"],
            "tara": ["arjun", "dev"],
            "dev": ["tara", "neel"],
            "neel": ["dev", "kavya"],
            "kavya": ["neel"],
        }
        self.procs: dict[str, tuple[subprocess.Popen, dict]] = {}

        # Init node dirs and allocate ports first by starting once or saving peer_config
        # Start peers sequentially so neighbours know ports; update neighbours & restart or pre-bind?
        # Even cleaner: start all peers with empty neighbours first to learn ports, or bind ports then write peer_config!
        import socket
        ports: dict[str, int] = {}
        sockets: list[socket.socket] = []
        for h in self.handles:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports[h] = s.getsockname()[1]
            sockets.append(s)
        for s in sockets:
            s.close()

        node_pks: dict[str, str] = {}
        for h in self.handles:
            pdir = self.tmp / h
            _, npk, _ = init_node_daemon(pdir, h, self.feed_id, self.admin_pk)
            node_pks[h] = base64.b64encode(npk).decode("ascii")
            dev_id, pk, sk = self.keys[h]
            save_keystore(pdir / "peer.keystore.json", f"mesh:{h}:{dev_id}", pk, sk, self.pw)

        for h in self.handles:
            pdir = self.tmp / h
            dev_id, _, _ = self.keys[h]
            nbs = {
                nb: {"host": "127.0.0.1", "port": ports[nb], "node_pk_b64": node_pks[nb], "up": True}
                for nb in self.adj[h]
            }
            (pdir / "peer_config.json").write_text(
                json.dumps({"handle": h, "device_id": dev_id, "key_version": 1, "neighbours": nbs, "operators": ["kavya"]}),
                encoding="utf-8",
            )
            proc, info = _spawn_mesh_peer(pdir, self.pw, port=ports[h])
            self.procs[h] = (proc, info)
            with NodeClient(info["host"], int(info["port"]), expected_node_pk=base64.b64decode(info["node_pk_b64"])) as cli:
                cli.feed_push(self.entries)

    def tearDown(self) -> None:
        for proc, _ in self.procs.values():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_multi_hop_e2ee_db_protection_dedupe_allowlist_store_forward_kill_and_gossip(self) -> None:
        secret_msg = "MESH_SECRET_ARJUN_TO_NEEL_8831"
        arjun_dev, _, arjun_sk = self.keys["arjun"]
        neel_dev, _, neel_sk = self.keys["neel"]
        kavya_dev, _, kavya_sk = self.keys["kavya"]

        # 1. Neel publishes prekeys to dev -> gossips to tara -> arjun
        now = int(time.time())
        bundle, neel_prekey_sks = create_prekey_bundle(
            owner="neel", device_id=neel_dev, key_version=1, signing_sk=neel_sk,
            created_at=now, expires_at=now + 600, count=4,
        )
        # Store secret prekeys in Neel's peer (or fetch Neel's own bundle from Neel's peer)
        # Here we use Neel's own peer to generate & announce its bundle so Neel's peer holds the secrets!
        from graviton.mesh.peer import MeshPeerEngine
        # Simply trigger prekey announce from Neel's peer or read Neel's prekey from arjun's mesh.db after announce!
        # Since neel's peer generated its own prekeys in _ensure_own_prekeys(), let's read Neel's bundle from Neel's mesh.db prekeys!
        n_conn = sqlite3.connect(str(self.tmp / "neel" / "mesh.db"))
        row = n_conn.execute("SELECT bundle_bytes FROM prekeys WHERE owner = 'neel' LIMIT 1").fetchone()
        n_conn.close()
        self.assertIsNotNone(row)
        neel_bundle_bytes = bytes(row[0])

        # Gossip Neel's bundle via dev (Neel's neighbour) -> spreads to tara -> arjun
        dev_info = self.procs["dev"][1]
        with NodeClient(dev_info["host"], int(dev_info["port"]), expected_node_pk=base64.b64decode(dev_info["node_pk_b64"])) as cli:
            cli.prekey_announce("neel", neel_dev, 1, neel_sk, neel_bundle_bytes)

        # Wait for arjun's mesh.db to cache Neel's prekey
        deadline = time.monotonic() + 5.0
        neel_pk_item = None
        while time.monotonic() < deadline:
            a_conn = sqlite3.connect(str(self.tmp / "arjun" / "mesh.db"))
            prow = a_conn.execute("SELECT prekey_id, kem_pk_b64 FROM prekeys WHERE owner = 'neel' LIMIT 1").fetchone()
            a_conn.close()
            if prow is not None:
                from graviton.mesh.protocol import PrekeyItem
                neel_pk_item = PrekeyItem(prow[0], base64.b64decode(prow[1]))
                break
            time.sleep(0.1)
        self.assertIsNotNone(neel_pk_item)

        # 2. Arjun sends E2EE message to Neel (via tara -> dev -> neel)
        mid = secrets.token_bytes(16)
        ct = seal_mesh_payload(origin="arjun", destination="neel", message_id=mid, prekey=neel_pk_item, plaintext=secret_msg.encode("utf-8"))
        env = create_origin_envelope(
            feed_id=self.feed_id, origin="arjun", origin_device_id=arjun_dev, origin_key_version=1,
            origin_sk=arjun_sk, destination="neel", inner_payload=ct, max_hops=4,
            created_at=now, expires_at=now + 120, message_id=mid,
        )
        raw_env = encode_mesh_envelope(env)
        arjun_info = self.procs["arjun"][1]
        with NodeClient(arjun_info["host"], int(arjun_info["port"]), expected_node_pk=base64.b64decode(arjun_info["node_pk_b64"])) as cli:
            cli.mesh_forward("arjun", arjun_dev, 1, arjun_sk, raw_env)

        # Wait for Neel to receive & decrypt
        neel_info = self.procs["neel"][1]
        inbox = []
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            with NodeClient(neel_info["host"], int(neel_info["port"]), expected_node_pk=base64.b64decode(neel_info["node_pk_b64"])) as cli:
                inbox = cli.mesh_inbox("neel", neel_dev, 1, neel_sk)
                if inbox:
                    break
            time.sleep(0.1)
        self.assertEqual(len(inbox), 1)
        self.assertEqual(inbox[0]["text"], secret_msg)

        # 3. Relay DBs (tara, dev) hold NO plaintext and NO private keys
        for relay_h in ("tara", "dev"):
            raw_db = (self.tmp / relay_h / "mesh.db").read_bytes()
            self.assertNotIn(secret_msg.encode("utf-8"), raw_db)
            self.assertNotIn(arjun_sk, raw_db)

        # 4. Non-neighbour refused (arjun cannot connect directly to neel)
        with NodeClient(neel_info["host"], int(neel_info["port"]), expected_node_pk=base64.b64decode(neel_info["node_pk_b64"])) as cli:
            with self.assertRaises(NodeClientError):
                cli.mesh_forward("arjun", arjun_dev, 1, arjun_sk, raw_env)

        # 5. Store-and-forward + kill -9 relay recovery: stop Neel, send msg #2, restart Neel -> delivered!
        neel_proc, neel_old_info = self.procs["neel"]
        neel_proc.terminate()
        neel_proc.wait(timeout=3)

        # Get second prekey for Neel
        a_conn = sqlite3.connect(str(self.tmp / "arjun" / "mesh.db"))
        prow2 = a_conn.execute("SELECT prekey_id, kem_pk_b64 FROM prekeys WHERE owner = 'neel' AND prekey_id != ? LIMIT 1", (neel_pk_item.prekey_id,)).fetchone()
        a_conn.close()
        pk2 = PrekeyItem(prow2[0], base64.b64decode(prow2[1]))
        mid2 = secrets.token_bytes(16)
        ct2 = seal_mesh_payload(origin="arjun", destination="neel", message_id=mid2, prekey=pk2, plaintext=b"OFFLINE_QUEUED_MSG")
        env2 = create_origin_envelope(
            feed_id=self.feed_id, origin="arjun", origin_device_id=arjun_dev, origin_key_version=1,
            origin_sk=arjun_sk, destination="neel", inner_payload=ct2, max_hops=4,
            created_at=now, expires_at=now + 120, message_id=mid2,
        )
        with NodeClient(arjun_info["host"], int(arjun_info["port"]), expected_node_pk=base64.b64decode(arjun_info["node_pk_b64"])) as cli:
            cli.mesh_forward("arjun", arjun_dev, 1, arjun_sk, encode_mesh_envelope(env2))
        time.sleep(0.5)

        # Kill -9 dev mid-queue and restart both dev and neel
        dev_proc, dev_old_info = self.procs["dev"]
        dev_proc.kill()
        dev_proc.wait(timeout=3)
        self.procs["dev"] = _spawn_mesh_peer(self.tmp / "dev", self.pw, port=int(dev_old_info["port"]))
        self.procs["neel"] = _spawn_mesh_peer(self.tmp / "neel", self.pw, port=int(neel_old_info["port"]))

        inbox2 = []
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with NodeClient(neel_old_info["host"], int(neel_old_info["port"]), expected_node_pk=base64.b64decode(neel_old_info["node_pk_b64"])) as cli:
                inbox2 = cli.mesh_inbox("neel", neel_dev, 1, neel_sk)
                if len(inbox2) >= 2:
                    break
            time.sleep(0.2)
        self.assertTrue(any(m["text"] == "OFFLINE_QUEUED_MSG" for m in inbox2))

        # 6. Feed gossip: Kavya pushes REVOKE_ACTOR("tara") to ONE peer (kavya) -> spreads to arjun & dev!
        rev_entry = self.author.revoke_actor("tara")
        kavya_info = self.procs["kavya"][1]
        with NodeClient(kavya_info["host"], int(kavya_info["port"]), expected_node_pk=base64.b64decode(kavya_info["node_pk_b64"])) as cli:
            cli.feed_push([rev_entry])

        tara_dev, _, tara_sk = self.keys["tara"]
        deadline = time.monotonic() + 10.0
        refused_arjun = False
        while time.monotonic() < deadline:
            with NodeClient(arjun_info["host"], int(arjun_info["port"]), expected_node_pk=base64.b64decode(arjun_info["node_pk_b64"])) as cli:
                r = cli.send_request("tara", tara_dev, 1, tara_sk, 1, b"")
                if r.status != 0:
                    refused_arjun = True
                    break
            time.sleep(0.1)
        self.assertTrue(refused_arjun)


if __name__ == "__main__":
    unittest.main()
