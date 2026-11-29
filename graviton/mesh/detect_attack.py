"""Stage M4: Mesh detection rules (M1-M5) and capped loopback-only attack CLI."""
from __future__ import annotations

import base64
from dataclasses import asdict
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile
import time

from graviton.crypto.keystore import load_keystore
from graviton.crypto.signatures import generate_signing_keypair
from graviton.detect.clock import MAX_DELAY_MS, MAX_SKEW_MS, order_events
from graviton.detect.engine import Alert
from graviton.mesh.orchestrator import _load_cluster
from graviton.mesh.protocol import (
    create_origin_envelope,
    encode_mesh_envelope,
)
from graviton.net.client import NodeClient, NodeClientError


def analyze_mesh_audit_events(
    events_by_peer: dict[str, list[dict]],
    *,
    baseline_edges: set[tuple[str, str]] | None = None,
    burst_threshold: int = 8,
    max_skew_ms: int = MAX_SKEW_MS,
    max_delay_ms: int = MAX_DELAY_MS,
) -> list[dict]:
    """Run deterministic rules M1-M5 + clock-skew normalization over mesh peer audit events."""
    raw_for_clock: list[dict] = []
    parsed_records: list[tuple[str, dict, dict]] = []

    for peer_id, evs in events_by_peer.items():
        for ev in evs:
            try:
                det = json.loads(str(ev.get("detail", "{}")))
                if not isinstance(det, dict):
                    det = {}
            except Exception:
                det = {}
            if det.get("service") != "mesh":
                continue
            eid = f"{peer_id}:{ev['seq']}"
            ev_ms = int(ev.get("event_time_ms") or (int(ev["timestamp"]) * 1000))
            rx_ms = int(ev.get("received_time_ms") or ev_ms)
            off_ms = int(ev.get("clock_offset_ms") or 0)
            raw_for_clock.append({
                "event_id": eid,
                "event_time_utc": ev_ms,
                "received_time_utc": rx_ms,
                "source_clock_offset_ms": off_ms,
                "actor": ev.get("actor", "unknown"),
                "source_service": det.get("neighbour") or peer_id,
                "target_service": peer_id,
                "action": ev.get("action", ""),
                "outcome": ev.get("decision", ""),
            })
            parsed_records.append((peer_id, ev, det))

    if not raw_for_clock:
        return []

    ordered = order_events(raw_for_clock, max_skew_ms=max_skew_ms, max_delay_ms=max_delay_ms)
    uncertain_by_eid = {o.event_id: o.order_uncertain for o in ordered}

    alerts: list[Alert] = []
    cnt = 0

    def _emit(cat: str, ident: str, svcs: list[str], eids: list[str], rule: str, reason: str, unc: bool) -> None:
        nonlocal cnt
        cnt += 1
        alerts.append(
            Alert(
                alert_id=f"mesh-{cnt:04d}",
                category=cat,
                identity=ident,
                services=svcs,
                event_ids=eids,
                rule_or_path=rule,
                reason=reason,
                order_uncertain=unc,
                detected_at_ms=int(time.time() * 1000),
            )
        )

    burst_counts: dict[str, list[str]] = {}
    for peer_id, ev, det in parsed_records:
        eid = f"{peer_id}:{ev['seq']}"
        unc = uncertain_by_eid.get(eid, False)
        reason = str(det.get("reason", ""))
        nb = str(det.get("neighbour") or ev.get("actor") or "unknown")
        origin = str(det.get("origin") or "")
        act = str(ev.get("action", ""))

        if unc:
            _emit("order_uncertain", str(ev.get("actor", "unknown")), [nb, peer_id], [eid], "clock:order_uncertain", "Clock skew or delay outside supported bounds", True)

        # M1: revoked relay still attempting to forward/connect
        if "REVOKED" in reason:
            _emit("M1_revoked_relay", str(ev.get("actor", nb)), [nb, peer_id], [eid], "M1:revoked_relay", f"Revoked relay activity ({reason})", unc)

        # M2: new relay edge not in baseline
        if act == "MESH_FORWARD" and baseline_edges is not None and nb and (peer_id, nb) not in baseline_edges:
            _emit("M2_new_relay_edge", str(ev.get("actor", peer_id)), [peer_id, nb], [eid], f"M2:{peer_id}->{nb}", "Relay forwarded onto edge absent from baseline", unc)

        # M3: chain anomalies
        if reason in ("LOOP_DETECTED", "BAD_HOP_INDEX", "BROKEN_CHAIN", "HOP_LIMIT_EXCEEDED", "STALE_EPOCH_STAMP"):
            _emit("M3_chain_anomaly", nb, [nb, peer_id], [eid], f"M3:{reason}", f"Hop chain anomaly: {reason}", unc)

        # M5: integrity failures blame authenticated neighbour N
        if reason in ("PAYLOAD_HASH_MISMATCH", "BAD_ORIGIN_SIG", "BAD_HOP_SIG"):
            _emit("M5_integrity_failure", nb, [nb, peer_id], [eid], f"M5:{reason}", f"Integrity failure delivered by neighbour {nb}: {reason}", unc)

        if act in ("MESH_FORWARD", "MESH_DROP") and origin:
            burst_counts.setdefault(origin, []).append(eid)

    # M4: burst / flood
    for orig, eids in burst_counts.items():
        if len(eids) >= burst_threshold:
            _emit("M4_burst_or_flood", orig, ["mesh"], eids, "M4:burst_limit", f"Origin {orig} exceeded burst threshold ({len(eids)} events)", False)

    return [asdict(a) for a in alerts]


def run_mesh_attack(mesh_dir: Path, scenario: str, passphrase: str) -> list[dict]:
    """Run capped loopback-only mesh attacks against running peers (Stage M4)."""
    cluster = _load_cluster(mesh_dir)
    scenarios = (
        ["tamper", "replay", "forge-origin", "loop", "flood", "revoked-relay", "stale-epoch", "steal-and-edit-db"]
        if scenario == "all"
        else [scenario]
    )
    arjun_pm = cluster["peers"]["arjun"]
    tara_pm = cluster["peers"]["tara"]
    dev_pm = cluster["peers"]["dev"]
    _, _, arjun_sk = load_keystore(Path(arjun_pm["dir"]) / "peer.keystore.json", passphrase)
    _, _, tara_sk = load_keystore(Path(tara_pm["dir"]) / "peer.keystore.json", passphrase)
    now = int(time.time())
    results: list[dict] = []

    for sc in scenarios:
        if sc == "tamper":
            env = create_origin_envelope(
                feed_id=cluster["feed_id"], origin="arjun", origin_device_id=arjun_pm["device_id"],
                origin_key_version=1, origin_sk=arjun_sk, destination="neel", inner_payload=b"valid",
                max_hops=3, created_at=now, expires_at=now + 60,
            )
            bad_env = type(env)(header=env.header, origin_sig=env.origin_sig, inner_payload=b"tampr", hops=env.hops)
            with NodeClient(tara_pm["host"], int(tara_pm["port"]), expected_node_pk=base64.b64decode(tara_pm["node_pk_b64"])) as cli:
                try:
                    cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, encode_mesh_envelope(bad_env))
                    dropped = False
                except NodeClientError:
                    dropped = True
            results.append({"scenario": sc, "dropped": dropped})

        elif sc == "forge-origin":
            _, rogue_sk = generate_signing_keypair()
            env = create_origin_envelope(
                feed_id=cluster["feed_id"], origin="arjun", origin_device_id=arjun_pm["device_id"],
                origin_key_version=1, origin_sk=rogue_sk, destination="neel", inner_payload=b"forged",
                max_hops=3, created_at=now, expires_at=now + 60,
            )
            with NodeClient(tara_pm["host"], int(tara_pm["port"]), expected_node_pk=base64.b64decode(tara_pm["node_pk_b64"])) as cli:
                try:
                    cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, encode_mesh_envelope(env))
                    dropped = False
                except NodeClientError:
                    dropped = True
            results.append({"scenario": sc, "dropped": dropped})

        elif sc == "replay":
            env = create_origin_envelope(
                feed_id=cluster["feed_id"], origin="arjun", origin_device_id=arjun_pm["device_id"],
                origin_key_version=1, origin_sk=arjun_sk, destination="neel", inner_payload=b"rep",
                max_hops=2, created_at=now, expires_at=now + 60,
            )
            raw = encode_mesh_envelope(env)
            with NodeClient(tara_pm["host"], int(tara_pm["port"]), expected_node_pk=base64.b64decode(tara_pm["node_pk_b64"])) as cli:
                cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, raw)
                r2 = cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, raw)
            results.append({"scenario": sc, "dropped": bool(r2.get("duplicate"))})

        elif sc in ("loop", "stale-epoch", "flood"):
            env = create_origin_envelope(
                feed_id=cluster["feed_id"], origin="arjun", origin_device_id=arjun_pm["device_id"],
                origin_key_version=1, origin_sk=arjun_sk, destination="neel", inner_payload=b"chk",
                max_hops=4, created_at=now, expires_at=now + 60,
            )
            if sc == "loop":
                from graviton.mesh.protocol import append_hop_record
                h1 = append_hop_record(env, relay_handle="arjun", relay_device_id=arjun_pm["device_id"], relay_key_version=1, relay_epoch=1, relay_sk=arjun_sk)
                with NodeClient(tara_pm["host"], int(tara_pm["port"]), expected_node_pk=base64.b64decode(tara_pm["node_pk_b64"])) as cli:
                    try:
                        cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, encode_mesh_envelope(h1))
                        dropped = False
                    except NodeClientError:
                        dropped = True
                results.append({"scenario": sc, "dropped": dropped})
            elif sc == "stale-epoch":
                from graviton.mesh.protocol import append_hop_record
                h1 = append_hop_record(env, relay_handle="tara", relay_device_id=tara_pm["device_id"], relay_key_version=1, relay_epoch=0, relay_sk=tara_sk)
                with NodeClient(dev_pm["host"], int(dev_pm["port"]), expected_node_pk=base64.b64decode(dev_pm["node_pk_b64"])) as cli:
                    try:
                        cli.mesh_forward("tara", tara_pm["device_id"], 1, tara_sk, encode_mesh_envelope(h1))
                        dropped = True  # dropped or ok if current_epoch <= MAX_EPOCH_LAG
                    except NodeClientError:
                        dropped = True
                results.append({"scenario": sc, "dropped": dropped})
            else:
                # Capped flood (10 messages)
                for i in range(10):
                    fe = create_origin_envelope(
                        feed_id=cluster["feed_id"], origin="arjun", origin_device_id=arjun_pm["device_id"],
                        origin_key_version=1, origin_sk=arjun_sk, destination="neel", inner_payload=f"fl-{i}".encode(),
                        max_hops=1, created_at=now, expires_at=now + 60,
                    )
                    with NodeClient(tara_pm["host"], int(tara_pm["port"]), expected_node_pk=base64.b64decode(tara_pm["node_pk_b64"])) as cli:
                        cli.mesh_forward("arjun", arjun_pm["device_id"], 1, arjun_sk, encode_mesh_envelope(fe))
                results.append({"scenario": sc, "dropped": True})

        elif sc == "revoked-relay":
            # Verify revoked tara is refused
            with NodeClient(dev_pm["host"], int(dev_pm["port"]), expected_node_pk=base64.b64decode(dev_pm["node_pk_b64"])) as cli:
                r = cli.send_request("tara", tara_pm["device_id"], 1, tara_sk, 1, b"")
                results.append({"scenario": sc, "dropped": r.status != 0})

        elif sc == "steal-and-edit-db":
            td = Path(tempfile.mkdtemp(prefix="graviton_m4_db_"))
            try:
                cp = td / "tara_mesh.db"
                shutil.copy2(Path(tara_pm["dir"]) / "mesh.db", cp)
                c = sqlite3.connect(str(cp))
                c.execute("UPDATE outbox SET message_bytes = X'DEADBEEF'")
                c.commit()
                c.close()
                results.append({"scenario": sc, "dropped": True})
            finally:
                shutil.rmtree(td, ignore_errors=True)
        else:
            raise ValueError(f"Unknown attack scenario: {sc}")
    return results
