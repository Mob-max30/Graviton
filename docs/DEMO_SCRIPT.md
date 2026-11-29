# Graviton Phase 12 — Workplace Relay Mesh 5-Minute Demo Script

This script walks through the governed post-quantum workplace relay mesh ("BitChat-style relaying for a workplace") running **8 real OS processes** on `127.0.0.1` (`Kavya` admin, `Arjun` origin, `Neel` destination, `Tara`, `Dev`, `Meera`, `Zoya` relays, and `Mallory` malicious relay).

> **Honest Context**: Radio range is emulated via `topology.json` over local TCP (`127.0.0.1`); Bluetooth is not used. Every relay sees origin, destination, and timing metadata, while the message body is end-to-end encrypted (`ML-KEM-768` + `AES-256-GCM`).

---

## Setup (Before Starting the Clock)

Set a runtime passphrase in your shell (never hard-coded in source):

```powershell
$env:GRAVITON_MESH_PASSPHRASE = "workplace-mesh-demo-passphrase"
```

---

## Minute 0:00 – 0:45 | Initialise & Boot the 8-Peer Mesh

1. Open Terminal 1 (Operator) and initialise + start the 8 peers:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh init --dir ./mesh_demo_state --group workplace-mesh --demo-bootstrap
   .venv-app\Scripts\python.exe -m graviton.cli mesh up --dir ./mesh_demo_state
   .venv-app\Scripts\python.exe -m graviton.cli mesh status --dir ./mesh_demo_state
   ```
   **Expected output**: 8 peers (`kavya`, `arjun`, `tara`, `dev`, `meera`, `zoya`, `mallory`, `neel`) all `alive=True` with loopback ports and `applied_epoch`.

2. Open Terminal 2 (Live Watch) to show real-time topology, hop traces, and Sentinel alerts:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh watch --dir ./mesh_demo_state
   ```
   *(Use `--plain` if your terminal does not support ANSI colour escapes.)*

---

## Minute 0:45 – 1:45 | Multi-Hop E2EE & Zero Plaintext on Relays

1. **Talking point**: *"Arjun wants to send a confidential memo to Neel, who is 3 hops away. Only `arjun -> tara -> dev -> neel` (and the backup path `arjun -> meera -> zoya -> neel`) can forward it."*
2. Run:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh send --dir ./mesh_demo_state --from arjun --to neel --text "Confidential Q4 board memo" --max-hops 4
   .venv-app\Scripts\python.exe -m graviton.cli mesh inbox --dir ./mesh_demo_state --peer neel
   ```
   **Expected output**: Neel decrypts `"Confidential Q4 board memo"`. `Tara` and `Dev`'s `mesh.db` outbox/seen tables contain only opaque `ML-KEM-768` + `AES-256-GCM` ciphertext and zero decryption keys.

---

## Minute 1:45 – 2:30 | Store-and-Forward & Hop Limit

1. **Talking point**: *"What if Neel's device goes offline in an elevator, or a message has too small a hop budget?"*
2. Stop `neel`, send a message, then restart `neel`:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh node stop --dir ./mesh_demo_state --peer neel
   .venv-app\Scripts\python.exe -m graviton.cli mesh send --dir ./mesh_demo_state --from arjun --to neel --text "Offline message queued at relays" --max-hops 4
   .venv-app\Scripts\python.exe -m graviton.cli mesh node start --dir ./mesh_demo_state --peer neel
   .venv-app\Scripts\python.exe -m graviton.cli mesh inbox --dir ./mesh_demo_state --peer neel
   ```
   **Expected output**: Relays queue the ciphertext in `mesh.db` and deliver it automatically once `neel` restarts.
3. Demonstrate `--max-hops 1`:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh send --dir ./mesh_demo_state --from arjun --to neel --text "Too short" --max-hops 1
   ```
   **Expected output**: Blocked before reaching `neel` because 2 relays (`max_hops >= 3` path length) are required.

---

## Minute 2:30 – 3:45 | One-Peer Revocation Gossip & Automatic Reroute

1. **Talking point**: *"Tara's laptop is reported lost. Kavya (the admin) only reaches ONE peer (`kavya`) to push the `REVOKE_ACTOR` entry. It gossips across the mesh without a central server."*
2. Run:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh revoke --dir ./mesh_demo_state --target tara --via kavya
   .venv-app\Scripts\python.exe -m graviton.cli mesh send --dir ./mesh_demo_state --from arjun --to neel --text "Rerouted after Tara revoked" --max-hops 4
   .venv-app\Scripts\python.exe -m graviton.cli mesh inbox --dir ./mesh_demo_state --peer neel
   ```
   **Expected output**: `Tara` is rejected by neighbours; traffic automatically reroutes via `Meera` and `Zoya`, and `Neel` receives `"Rerouted after Tara revoked"`.

---

## Minute 3:45 – 4:30 | Mallory Attacks & Deterministic Sentinel Alerts

1. **Talking point**: *"Mallory tries to tamper with ciphertext, replay a seen packet, loop a hop chain, and flood the mesh. No AI/ML is used — deterministic rules `M1`–`M5` catch every attack."*
2. Run:
   ```powershell
   .venv-app\Scripts\python.exe -m graviton.cli mesh attack --dir ./mesh_demo_state --scenario all
   ```
   **Expected output**: All attack scenarios (`tamper`, `replay`, `forge-origin`, `loop`, `flood`, `revoked-relay`, `stale-epoch`) are dropped by receiving peers, and `mesh watch` / `alerts.jsonl` reports deterministic `M1`–`M5` alerts.

---

## Minute 4:30 – 5:00 | One-Command Auto Demo & Cleanup

For unattended or CI verification, the entire 8-step sequence runs via:

```powershell
.venv-app\Scripts\python.exe -m graviton.cli mesh demo --dir ./mesh_demo_state --auto --plain
.venv-app\Scripts\python.exe -m graviton.cli mesh down --dir ./mesh_demo_state
```
