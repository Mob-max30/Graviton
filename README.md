# Graviton

**Post-quantum zero trust policy governance, tamper evident audit logging, and governed workplace relay messaging.**

![Graviton Post-Quantum Zero-Trust Mesh](docs/images/graviton-hero.jpg)

Graviton secures group communication and access control against both classical adversaries and future quantum computers. It pairs `ML-DSA-65` identity and policy signatures with `ML-KEM-768` and `AES-256-GCM` end to end encryption, deterministic Sentinel anomaly detection, and a governed peer relay mesh inspired by BitChat style relaying for workplace environments.

---

## Core Capabilities

| Capability | Implementation |
| --- | --- |
| **Post-Quantum Policy Feed** | `ML-DSA-65` signed, hash chained policy entries (`REGISTER_KEY`, `ROTATE_KEY`, `REVOKE_DEVICE`, `REVOKE_ACTOR`) replicated across independent nodes. |
| **End to End Encrypted Data Plane** | Ephemeral `ML-KEM-768` key encapsulation combined with `HKDF-SHA-256` and `AES-256-GCM` authenticated encryption. Relays and storage nodes hold opaque ciphertext only. |
| **Governed Workplace Relay Mesh** | Eight separate OS peer processes communicating over authenticated TCP sockets, using `ML-DSA-65` hop chains, SQLite WAL store and forward outboxes, and one peer revocation gossip. |
| **Tamper Evident Audit & Detection** | Hash chained SQLite `audit.db` protected by abort triggers, paired with deterministic rule, graph, and clock skew Sentinel detection (`M1` through `M5`, with zero AI or ML). |
| **Encrypted Key Lifecycle** | `scrypt` plus `AES-256-GCM` encrypted keystores, crash safe key rotation write ahead logs, and `ML-DSA-65` signed key backups. |

---

## Cryptographic and Relay Pipeline

![Graviton Cryptographic Pipeline](docs/images/graviton-pipeline.jpg)

1. **Sender Encryption**: The origin member (`Arjun`) seals the message payload with a one time `ML-KEM-768` prekey and `AES-256-GCM`, then signs the outer envelope header (`mesh-origin`) using `ML-DSA-65`.
2. **Signed Hop Chain**: Each authorized relay (`Tara`, `Dev`, `Meera`, or `Zoya`) verifies the neighbour, the origin signature, the epoch stamp, and every prior hop before appending its own `ML-DSA-65` hop signature (`mesh-hop`).
3. **Ciphertext Only Storage**: Intermediate relays store queued packets in `mesh.db` (`outbox` and `seen` tables) strictly as ciphertext. A copy of a relay database contains zero plaintext and zero decryption keys.
4. **Recipient Delivery and Sentinel Audit**: The destination (`Neel`) verifies the full chain, decrypts the payload, and stores it locally. Meanwhile, the deterministic Sentinel evaluates audit events across peers to catch tampering, replays, loops, floods, and revoked relays.

---

## Quick Start

### 1. Core Environment (`pqcrypto==0.4.0` only)

Use this environment for the Track 4 adapter, core policy engine, and unit tests:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install --no-deps .
.venv/bin/python -m unittest discover -s tests -v
```

### 2. Full Engine Environment (`pqcrypto==0.4.0` + `cryptography==50.0.2`)

Use this environment for `AES-256-GCM` data plane encryption, multi-process node clusters, and the governed workplace relay mesh:

```bash
python3 -m venv .venv-app
.venv-app/bin/python -m pip install -r requirements.txt cryptography==50.0.2
.venv-app/bin/python -m pip install --no-deps .
.venv-app/bin/graviton doctor
```

*(On Windows PowerShell, replace `.venv-app/bin/` with `.venv-app\Scripts\`.)*

---

## Workplace Relay Mesh Demo

You can launch an eight peer workplace mesh (`Kavya` as admin, `Arjun` as origin, `Neel` as destination, `Tara`, `Dev`, `Meera`, `Zoya` as relays, and `Mallory` as a malicious insider relay) with a single command:

```powershell
$env:GRAVITON_MESH_PASSPHRASE = "workplace-mesh-demo-passphrase"
.venv-app\Scripts\python.exe -m graviton.cli mesh demo --dir ./mesh_demo_state --auto --plain
```

To step through the live interactive controls yourself (starting peers, watching live hop traces, testing offline store and forward, revoking `Tara` via a single peer, and running `Mallory` attack scenarios), follow [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

---

## Verification Commands

| Check | Command |
| --- | --- |
| **Core Unit Suite** | `.venv/bin/python -m unittest discover -s tests -v` |
| **Track 4 Toolkit Validator** | `python ../Track-4-Toolkit/validate.py --entry track4_service.py` |
| **Phase 12 Mesh Suite** | `.venv-app/bin/python -m unittest tests/mesh/test_stage_m1_core.py tests/mesh/test_stage_m2_peers.py tests/mesh/test_stage_m3_m4_m5.py -v` |
| **Three Node Engine Demo** | `.venv-app/bin/python -m graviton.demo` |
| **Detection Evaluation** | `.venv-app/bin/python -m graviton detect-eval --out build/detect-metrics.json` |
| **Performance Benchmarks** | `.venv-app/bin/python bench/benchmark.py` |
| **Red Team Suite (Loopback)** | `.venv-app/bin/graviton redteam all --target 127.0.0.1:<PORT>` |

Measured outputs are written to `build/` rather than hard coded in documentation.

---

## Documentation Index

| Document | Purpose |
| --- | --- |
| [docs/MESH_DESIGN.md](docs/MESH_DESIGN.md) | Workplace relay mesh wire format, topology, revocation rules, and limits |
| [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) | Five minute live walkthrough for the eight peer workplace mesh |
| [docs/ENGINE_DESIGN.md](docs/ENGINE_DESIGN.md) | Node daemon protocol, SQLite schemas, and crash recovery |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Protected assets, threat actors, trust assumptions, and honest limits |
| [docs/DATA_MAP.md](docs/DATA_MAP.md) | Complete inventory of files, databases, and keys on disk |
| [docs/COMPLIANCE_MATRIX.md](docs/COMPLIANCE_MATRIX.md) | Track 4 objectives mapped to source code, tests, and evidence |
| [docs/EVIDENCE_SHEET.md](docs/EVIDENCE_SHEET.md) | Artifact and verification inventory |
| [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md) | Environmental and trust boundary assumptions |

---

## Honest Scope and Limitations

* **Emulated Radio Range**: Mesh peer reachability is emulated using `topology.json` over local loopback TCP (`127.0.0.1`). Bluetooth hardware is not used.
* **Metadata Visibility**: Relays cannot read message contents, but they can observe `origin`, `destination`, packet sizes, and timing. Graviton does not implement onion routing or traffic anonymity.
* **Flooding and Availability**: Controlled flooding grows with peer count and out degree, and a malicious relay can drop or delay packets before revocation converges.
* **Epoch Lag and Prekeys**: Mesh hop verification enforces `MAX_EPOCH_LAG = 8`, rejecting historical envelopes older than eight epochs behind a peer's applied feed. One time `ML-KEM-768` prekeys can be exhausted under sustained offline bursts, and there is no Double Ratchet.
* **Local Loopback Prototype**: Multi-process clusters and mesh topologies are tested on local loopback (`127.0.0.1`) rather than across physical machines. Windows timer granularity affects sub 15 millisecond latency measurements. Python code is not guaranteed constant time, and this research prototype has not undergone an independent security audit.
* **Track 4 Adapter Scope**: In the minimal `pqcrypto` only adapter (`track4_service.py`), `adapter_state.json` protects contents with `k_state` HMAC integrity rather than encryption, and a host root attacker with access to both state and key directories can forge MACs.

---

*UX inspired by the author's earlier project Pandora's Veil; no code reused. Practice detection fixtures are attributed in [fixtures/ATTRIBUTION.md](fixtures/ATTRIBUTION.md) to `ScalerOpenSourceLabs/Track-4-Toolkit` v1.0.0.*
