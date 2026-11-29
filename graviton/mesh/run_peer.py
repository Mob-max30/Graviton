"""Subprocess entrypoint for running a real MeshPeerEngine inside NodeDaemon."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal

from graviton.crypto.keystore import load_keystore
from graviton.daemon.node import NodeDaemon
from graviton.mesh.peer import MeshPeerEngine


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a Graviton mesh peer daemon")
    parser.add_argument("--dir", required=True, type=Path)
    parser.add_argument("--listen", default="127.0.0.1:0")
    parser.add_argument("--ready-file", type=Path, required=True)
    parser.add_argument("--sync-interval", type=float, default=0.2)
    parser.add_argument("--malicious-tamper", action="store_true")
    args = parser.parse_args(argv)

    cfg = json.loads((args.dir / "peer_config.json").read_text(encoding="utf-8"))
    passphrase = os.environ.get("GRAVITON_MESH_PASSPHRASE", "")
    if not passphrase:
        raise RuntimeError("GRAVITON_MESH_PASSPHRASE environment variable is required")
    _, _, signing_sk = load_keystore(args.dir / "peer.keystore.json", passphrase)

    host, port_s = args.listen.rsplit(":", 1)
    daemon = NodeDaemon(
        args.dir,
        host=host,
        port=int(port_s),
        operators=set(cfg.get("operators", ["kavya", "admin"])),
        ready_file=args.ready_file,
        sync_interval_s=args.sync_interval,
    )
    mesh = MeshPeerEngine(
        args.dir,
        daemon.node,
        handle=cfg["handle"],
        device_id=cfg["device_id"],
        key_version=int(cfg.get("key_version", 1)),
        signing_sk=signing_sk,
        neighbours=cfg.get("neighbours", {}),
        sync_interval_s=args.sync_interval,
        audit_fn=lambda actor, svc, op, dec, meta: daemon._audit_event(actor, svc, op, dec, meta),
        malicious_tamper=args.malicious_tamper,
    )
    daemon.mesh_engine = mesh

    def _shutdown(_sig, _frm) -> None:
        daemon.stop()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    daemon.start()
    try:
        daemon.serve_forever()
    finally:
        daemon.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
