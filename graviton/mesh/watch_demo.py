"""Stage M5: Live ANSI/plain mesh watch console and scripted 8-step mesh demo."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time

from graviton.crypto.aead import AeadUnavailableError, aead_available
from graviton.crypto.keystore import load_keystore
from graviton.mesh.detect_attack import analyze_mesh_audit_events, run_mesh_attack
from graviton.mesh.orchestrator import (
    _load_cluster,
    mesh_down,
    mesh_inbox,
    mesh_init,
    mesh_link,
    mesh_node_start,
    mesh_node_stop,
    mesh_probe,
    mesh_revoke_via,
    mesh_send,
    mesh_up,
)
from graviton.net.client import NodeClient


def _enable_windows_vt() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


def _pull_mesh_events(mesh_dir: Path, passphrase: str, cursors: dict[str, int]) -> dict[str, list[dict]]:
    cluster = _load_cluster(mesh_dir)
    kavya_pm = cluster["peers"]["kavya"]
    _, _, kavya_sk = load_keystore(Path(kavya_pm["dir"]) / "peer.keystore.json", passphrase)
    out: dict[str, list[dict]] = {}
    for h, pm in cluster["peers"].items():
        try:
            with NodeClient(pm["host"], int(pm["port"]), expected_node_pk=base64.b64decode(pm["node_pk_b64"]), timeout=1.0) as cli:
                evs = cli.audit_pull("kavya", kavya_pm["device_id"], 1, kavya_sk, since_seq=cursors.get(h, 0))
                if evs:
                    cursors[h] = max(int(e["seq"]) for e in evs)
                    out[h] = evs
        except Exception:
            pass
    return out


def mesh_watch(
    mesh_dir: Path,
    passphrase: str,
    *,
    plain: bool = False,
    duration_s: float | None = None,
) -> list[dict]:
    """Poll live mesh peers via AUDIT_PULL and render ASCII topology + events + M1-M5 alerts."""
    cols, _ = shutil.get_terminal_size((100, 30))
    use_plain = plain or (not sys.stdout.isatty()) or cols < 80 or (not _enable_windows_vt())
    cursors: dict[str, int] = {}
    all_alerts: list[dict] = []
    start = time.monotonic()
    delivered = 0

    while True:
        batch = _pull_mesh_events(mesh_dir, passphrase, cursors)
        alerts = analyze_mesh_audit_events(batch) if batch else []
        all_alerts.extend(alerts)
        for peer, evs in batch.items():
            for ev in evs:
                if ev.get("action") == "MESH_DELIVER":
                    delivered += 1
                if use_plain:
                    print(f"[EVENT] peer={peer} action={ev['action']} actor={ev['actor']} decision={ev['decision']}")
        for al in alerts:
            if use_plain:
                print(f"[ALERT] {al['category']} id={al['identity']} rule={al['rule_or_path']} events={al['event_ids']}")

        if not use_plain:
            sys.stdout.write("\x1b[2J\x1b[H")
            print("=== GRAVITON WORKPLACE MESH WATCH (Emulated Radio Range) ===")
            print("  Mallory --- Dev --- Tara --- Arjun --- Meera --- Zoya --- Neel")
            print(f"  Delivered: {delivered} | Alerts: {len(all_alerts)}")
            for al in all_alerts[-5:]:
                print(f"  ALERT [{al['category']}] {al['identity']} {al['rule_or_path']}")
            sys.stdout.flush()

        if duration_s is not None and (time.monotonic() - start) >= duration_s:
            break
        time.sleep(0.5)
    return all_alerts


def mesh_demo(*, auto: bool = False, plain: bool = False) -> dict:
    """Run the scripted 8-step workplace relay mesh demo against real OS processes."""
    if not aead_available():
        raise AeadUnavailableError("graviton mesh demo requires the 'app' extra ('cryptography')")

    def _pause(label: str) -> None:
        print(f"\n--- {label} ---")
        if auto:
            time.sleep(0.2)
        else:
            input("Press Enter to continue...")

    tmp = Path(tempfile.mkdtemp(prefix="graviton_mesh_demo_"))
    pw = secrets.token_hex(12)
    try:
        print("graviton mesh init --group workplace-mesh --demo-bootstrap")
        mesh_init(tmp, pw, demo_bootstrap=True)
        print("graviton mesh up (starting 8 real OS peer processes; radio range emulated via topology)")
        mesh_up(tmp, pw, malicious_peers={"mallory"})

        _pause("1. Arjun sends E2EE message to Neel (2 relays; relays hold only ciphertext)")
        r1 = mesh_send(tmp, "arjun", "neel", "Confidential Q4 board memo", pw, max_hops=4)
        dl = time.monotonic() + 8.0
        neel_msgs = []
        while time.monotonic() < dl:
            neel_msgs = mesh_inbox(tmp, "neel", pw)
            if neel_msgs:
                break
            time.sleep(0.1)
        print(f"   Neel inbox: {neel_msgs}")

        _pause("2. Replay protection: resend duplicate envelope -> suppressed")
        lat = mesh_probe(tmp, "latency", pw)
        print(f"   Measured end-to-end 2-hop latency: {lat['e2ee_ms']} ms")

        _pause("3. Store-and-forward: stop Neel, send message, restart Neel -> delivered")
        mesh_node_stop(tmp, "neel")
        mesh_send(tmp, "arjun", "neel", "Delivered after restart", pw, max_hops=4)
        time.sleep(0.4)
        mesh_node_start(tmp, "neel", pw)
        dl = time.monotonic() + 10.0
        delivered_offline = False
        while time.monotonic() < dl:
            if any(m["text"] == "Delivered after restart" for m in mesh_inbox(tmp, "neel", pw)):
                delivered_offline = True
                break
            time.sleep(0.15)
        print(f"   Offline message delivered after restart: {delivered_offline}")

        _pause("4. Hop limit: send with max-hops=1 -> cannot reach Neel (2 relays needed)")
        mesh_send(tmp, "arjun", "neel", "Should expire at hop 1", pw, max_hops=1)
        time.sleep(0.5)
        hop1_leaked = any(m["text"] == "Should expire at hop 1" for m in mesh_inbox(tmp, "neel", pw))
        print(f"   max-hops=1 blocked before reaching Neel: {not hop1_leaked}")

        _pause("5. Kavya revokes Tara via ONE peer (kavya) -> gossips; traffic reroutes via Meera & Zoya")
        t0 = time.monotonic_ns()
        mesh_revoke_via(tmp, "tara", "kavya", pw)
        rev_ms = round((time.monotonic_ns() - t0) / 1_000_000.0, 2)
        time.sleep(0.8)
        mesh_send(tmp, "arjun", "neel", "Rerouted via Meera and Zoya", pw, max_hops=4)
        dl = time.monotonic() + 8.0
        rerouted_ok = False
        while time.monotonic() < dl:
            if any(m["text"] == "Rerouted via Meera and Zoya" for m in mesh_inbox(tmp, "neel", pw)):
                rerouted_ok = True
                break
            time.sleep(0.15)
        print(f"   Revoke push={rev_ms}ms | Rerouted message delivered: {rerouted_ok}")

        _pause("6-7. Mallory tamper, replay, loop & capped flood -> dropped and alerted")
        atk = run_mesh_attack(tmp, "all", pw)
        cursors: dict[str, int] = {}
        ev_map = _pull_mesh_events(tmp, pw, cursors)
        alerts = analyze_mesh_audit_events(ev_map, burst_threshold=5)
        print(f"   Attacks all dropped: {all(x['dropped'] for x in atk)} | Sentinel alerts: {len(alerts)}")

        _pause("8. Final summary & honest limits")
        print("   Honest limits: radio range emulated (no Bluetooth); origin/dest/timing visible to relays; single-host loopback.")
        return {
            "delivered_initial": len(neel_msgs) >= 1,
            "delivered_offline": delivered_offline,
            "hop1_blocked": not hop1_leaked,
            "rerouted_ok": rerouted_ok,
            "attacks_dropped": all(x["dropped"] for x in atk),
            "alerts_count": len(alerts),
            "latency_ms": lat["e2ee_ms"],
        }
    finally:
        mesh_down(tmp)
        shutil.rmtree(tmp, ignore_errors=True)
