"""Stages M3-M5: Orchestrator, link reroute, probes, detection M1-M5, and scripted mesh demo."""
from __future__ import annotations

from pathlib import Path
import secrets
import shutil
import tempfile
import time
import unittest

from graviton.crypto.aead import aead_available
from graviton.mesh.detect_attack import analyze_mesh_audit_events
from graviton.mesh.orchestrator import (
    mesh_down,
    mesh_inbox,
    mesh_init,
    mesh_link,
    mesh_probe,
    mesh_send,
    mesh_status,
    mesh_up,
)
from graviton.mesh.watch_demo import mesh_demo


class StageM3M4M5Tests(unittest.TestCase):
    def test_01_mesh_detection_rules_m1_to_m5_and_benign_zero_alerts(self) -> None:
        now = 1_770_000_000
        # Benign workflow raises 0 alerts
        benign = {
            "tara": [{
                "seq": 1, "timestamp": now, "actor": "arjun", "action": "MESH_FORWARD",
                "decision": "allow", "detail": '{"service":"mesh","reason":"to=dev","origin":"arjun","neighbour":"dev"}',
            }]
        }
        self.assertEqual(analyze_mesh_audit_events(benign, baseline_edges={("tara", "dev")}), [])

        # Malicious events trigger M1, M2, M3, M4, M5, and order_uncertain
        bad = {
            "dev": [
                {"seq": 1, "timestamp": now, "actor": "tara", "action": "MESH_DROP", "decision": "deny",
                 "detail": '{"service":"mesh","reason":"RELAY_REVOKED","origin":"arjun","neighbour":"tara"}'},
                {"seq": 2, "timestamp": now, "actor": "dev", "action": "MESH_FORWARD", "decision": "allow",
                 "detail": '{"service":"mesh","reason":"to=mallory","origin":"arjun","neighbour":"mallory"}'},
                {"seq": 3, "timestamp": now, "actor": "mallory", "action": "MESH_DROP", "decision": "deny",
                 "detail": '{"service":"mesh","reason":"LOOP_DETECTED","origin":"arjun","neighbour":"mallory"}'},
                {"seq": 4, "timestamp": now, "actor": "mallory", "action": "MESH_DROP", "decision": "deny",
                 "detail": '{"service":"mesh","reason":"PAYLOAD_HASH_MISMATCH","origin":"arjun","neighbour":"mallory"}'},
                {"seq": 5, "timestamp": now, "clock_offset_ms": 20_000, "actor": "arjun", "action": "MESH_FORWARD", "decision": "allow",
                 "detail": '{"service":"mesh","reason":"to=zoya","origin":"arjun","neighbour":"zoya"}'},
            ]
        }
        alerts = analyze_mesh_audit_events(bad, baseline_edges={("dev", "neel")}, burst_threshold=3)
        cats = {a["category"] for a in alerts}
        self.assertTrue({"M1_revoked_relay", "M2_new_relay_edge", "M3_chain_anomaly", "M4_burst_or_flood", "M5_integrity_failure", "order_uncertain"} <= cats)

    @unittest.skipUnless(aead_available(), "Stage M3-M5 live demo requires 'app' extra (cryptography)")
    def test_02_mesh_demo_auto_plain_and_link_reroute(self) -> None:
        res = mesh_demo(auto=True, plain=True)
        self.assertTrue(res["delivered_initial"])
        self.assertTrue(res["delivered_offline"])
        self.assertTrue(res["hop1_blocked"])
        self.assertTrue(res["rerouted_ok"])
        self.assertTrue(res["attacks_dropped"])
        self.assertGreaterEqual(res["alerts_count"], 1)

        # Also test link down reroute + throughput probe on a fresh cluster
        td = Path(tempfile.mkdtemp(prefix="graviton_m3_"))
        pw = secrets.token_hex(12)
        try:
            mesh_init(td, pw, demo_bootstrap=True)
            mesh_up(td, pw)
            st = mesh_status(td)
            self.assertEqual(len(st), 8)
            self.assertTrue(all(x["alive"] for x in st))
            mesh_link(td, "down", "arjun", "tara", pw)
            tp = mesh_probe(td, "throughput", pw)
            self.assertGreater(tp["msgs_per_sec"], 0.0)
            dl = time.monotonic() + 8.0
            while time.monotonic() < dl:
                if len(mesh_inbox(td, "neel", pw)) >= 5:
                    break
                time.sleep(0.15)
            self.assertGreaterEqual(len(mesh_inbox(td, "neel", pw)), 5)
        finally:
            mesh_down(td)
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
