# Graviton

Post-quantum zero-trust group policy, tamper-evident audit logging, and end-to-end encrypted messaging over untrusted storage (`ML-DSA-65` + `ML-KEM-768` + `AES-256-GCM`).

Graviton is a terminal application. An admin creates a group, members join by invitation, and messages and files are stored only as ciphertext by the node that relays them. It is a research prototype and has **not been independently audited**.

**Contents:** [Architecture](#system-architecture) · [Quick start](#quick-start) · [Use it yourself](#use-it-yourself) · [Relay mesh](#relay-mesh) · [Testing](#testing) · [Project layout](#project-layout) · [Limits](#security-status-and-limits) · [Docs](#documentation)

## System Architecture

How the admin, nodes, members and Sentinel talk to each other:

```mermaid
flowchart TD
    Admin["Group Admin\nML-DSA-65 in scrypt Keystore"] -->|"FEED_PUSH / INVITE_CREATE / JOIN_RESOLVE"| Hub["Hub Node Daemon\ngraviton node run\nML-DSA-65 + SQLite"]
    Hub -->|"FEED_PULL (sync loop)"| Rep1["Replica Node 1\nIndependent Verification"]
    Hub -->|"FEED_PULL (sync loop)"| Rep2["Replica Node 2\nIndependent Verification"]

    MemberA["Member A\nDevice Key in scrypt Keystore"] -->|"Signed REQUEST (ML-DSA-65)\nCiphertext Envelopes & Chunks"| Hub
    MemberB["Member B\nDevice Key in scrypt Keystore"] -->|"Signed REQUEST (ML-DSA-65)\nLIST_INBOX / FETCH / ACK"| Hub
    Attacker["Host / DB Attacker\nSQLite Copy / Replay / Tamper"] -.->|"Denied & Audited"| Hub

    Sentinel["Sentinel\ngraviton sentinel run"] -->|"AUDIT_PULL"| Hub
    Sentinel -->|"AUDIT_PULL"| Rep1
    Sentinel -->|"AUDIT_PULL"| Rep2
    Sentinel -->|"JSON Lines"| Alerts["alerts.jsonl\ngraviton alerts"]
```

How a message or file is protected:

```mermaid
flowchart LR
    P["Plaintext Message or File"] --> HS["Ephemeral ML-KEM-768\n+ ML-DSA-65 Handshake"]
    HS --> SK["Session Key (HKDF)\nEphemeral Secret Deleted"]
    SK --> ENC["AES-256-GCM\nAAD: recipient, sender, session, counter"]
    ENC -->|"Optional Chunking"| DB[("Node SQLite\nrelay_vault.db\nCiphertext Only")]
    DB -->|"Burn After Reading:\nDELETE ... RETURNING"| RX["Recipient Verify & Decrypt\nReplay Cache + ChunkedReceiver"]
    DB -.->|"Stolen DB Copy / Tampered Row"| ATK["No Plaintext or Keys\nTampering Rejected"]
```

## Quick start

You need Linux, Python 3.12 or newer, and Git. Run every command from the repository root. Windows users should use WSL.

```bash
git clone https://github.com/Mob-max30/Graviton.git
cd Graviton
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt cryptography==50.0.2
pip install --no-deps .

graviton doctor   # checks your machine
graviton demo     # runs the whole system end to end
```

The demo starts real node processes and walks through joining, encrypted messaging, key rotation, revocation, backup corruption, red-team checks and audit verification. Each step prints `PASS` or `FAIL`.

## Use it yourself

This runs one admin and two members (`meera` and `rohan`) on one machine. Open **three terminals** in the repository root. Each role needs its own `GRAVITON_HOME`, otherwise they overwrite each other's state.

Each command that opens a keystore asks for that role's passphrase.

### 1. Admin: create the group and start three nodes (terminal 1)

```bash
source .venv/bin/activate
export DEMO="$HOME/graviton-demo"
export GRAVITON_HOME="$DEMO/admin"
mkdir -p "$DEMO"

graviton admin init --group demo
graviton cluster up --nodes 3 --dir "$DEMO/cluster"

# register the three running nodes with the admin
for ep in $(python -c "import json,os; [print(f\"{n['host']}:{n['port']}\") for n in json.load(open(os.environ['DEMO']+'/cluster/cluster.json'))['nodes']]"); do
  graviton admin add-node "$ep"
done

graviton admin invite meera --out "$DEMO/meera.invite"
graviton admin invite rohan --out "$DEMO/rohan.invite"
```

Invites are single-use and expire after 15 minutes (change with `--ttl`).

### 2. Members: join (terminals 2 and 3)

Terminal 2:

```bash
source .venv/bin/activate
export DEMO="$HOME/graviton-demo"
export GRAVITON_HOME="$DEMO/meera"
graviton init --handle meera
graviton join "$DEMO/meera.invite"
```

Terminal 3:

```bash
source .venv/bin/activate
export DEMO="$HOME/graviton-demo"
export GRAVITON_HOME="$DEMO/rohan"
graviton init --handle rohan
graviton join "$DEMO/rohan.invite"
```

`join` shows the admin's fingerprint. Compare it with the one printed by `admin init`, then type `y`.

### 3. Admin: approve (terminal 1)

```bash
graviton admin pending
graviton admin approve meera   # compare the device fingerprint, then type y
graviton admin approve rohan
graviton admin status          # all nodes should show the same epoch
```

### 4. Send messages and files

The **first** message to someone needs a key handshake, so it is queued. Run these in order:

| Step | Terminal | Command | What happens |
|---|---|---|---|
| 1 | meera | `graviton send rohan "hello rohan"` | Handshake starts, message is queued |
| 2 | rohan | `graviton inbox` | Rohan answers the handshake (inbox looks empty) |
| 3 | meera | `graviton inbox` | Queued message is sent |
| 4 | rohan | `graviton inbox` | Message is listed with its ID |
| 5 | rohan | `graviton read <ID>` | Message is decrypted |

After that, messages send directly. Files work the same way:

```bash
# meera
echo "secret report" > report.txt
graviton send rohan --file report.txt

# rohan
graviton inbox
graviton read <ID> --out received.txt
```

Add `--burn` to delete a message after it is read, or `--ttl` to change its lifetime (default `1h`). For an interactive session use `graviton chat <handle>` or `graviton shell`.

### 5. Revoke, monitor, verify (terminal 1)

```bash
graviton admin revoke rohan
graviton sentinel run --once
cat "$GRAVITON_HOME/alerts.jsonl"
graviton audit verify --cluster-dir "$DEMO/cluster"
graviton probe revocation --cluster-dir "$DEMO/cluster" --runs 30
```

Sending to `rohan` now fails, and his own requests are denied.

### 6. Shut down

```bash
graviton cluster down --dir "$DEMO/cluster"
```

To start over, also run `rm -rf "$DEMO"`.

## Relay mesh

An 8-peer store-and-forward mesh: messages hop between peers, relays hold only ciphertext, and a revocation made at one peer spreads to the others. Radio range is emulated on one machine; no Bluetooth is used.

Scripted tour (delivery, replay, offline delivery, hop limit, revocation, attacks):

```bash
GRAVITON_PASSPHRASE='demo-only-passphrase' python -m graviton.cli mesh demo --auto --plain
```

Or drive it by hand:

```bash
export GRAVITON_PASSPHRASE='demo-only-passphrase'
graviton mesh init --dir state/mesh --demo-bootstrap
graviton mesh up --dir state/mesh
graviton mesh status --dir state/mesh
graviton mesh send arjun neel "hi" --dir state/mesh
graviton mesh inbox neel --dir state/mesh
graviton mesh revoke dev --via tara --dir state/mesh
graviton mesh down --dir state/mesh
unset GRAVITON_PASSPHRASE
```

Run `graviton mesh --help` for link failures, stopping peers, probes and attacks. Design: [docs/MESH_DESIGN.md](docs/MESH_DESIGN.md).

## Testing

```bash
python -m unittest discover -s tests -v                        # unit and engine tests
python -m graviton.harness --scenario all --nodes 5 --delay-ms 0:50 --seed 1
python -m graviton detect-eval --out build/detect-metrics.json # detector evaluation
python bench/benchmark.py                                      # writes build/bench.json
```

Core and Track 4 adapter only (`pqcrypto`, no `cryptography`), in a separate environment:

```bash
python3 -m venv .venv-core
.venv-core/bin/pip install -r requirements.txt
.venv-core/bin/pip install --no-deps .
.venv-core/bin/python -m unittest discover -s tests -v
```

Run the official Track 4 validator against the adapter:

```bash
git clone https://github.com/ScalerOpenSourceLabs/Track-4-Toolkit ../Track-4-Toolkit
python ../Track-4-Toolkit/validate.py --entry track4_service.py
```

Without `cryptography`, the messaging commands are unavailable and the tests that need it are skipped.

Measured results are written to `build/` and are not hard-coded in this document.

Detector scores come from synthetic, generated held-out and practice data. They do not show how it performs on real traffic.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Member has not joined a group` | Check `GRAVITON_HOME`, then run `graviton join` |
| `FEED_PULL denied` | The member is not approved yet, or has been revoked |
| `Connection refused` | The nodes are not running. Start a fresh demo (remove `$DEMO` first) |
| `No pending join request` | Run `graviton join` as that member before approving |
| `graviton` not found | Activate the environment: `source .venv/bin/activate` |

`GRAVITON_PASSPHRASE` skips the passphrase prompt. Use it only for throwaway demos, because other processes and shell history can expose it.

### Known issues

- `graviton alerts` crashes when there are alerts to print. Read `alerts.jsonl` directly, as in step 5.
- `graviton redteam` only runs `oversized` and `forged-feed` from the command line; most other scenarios need test keys and fail with `AssertionError`. `graviton demo` runs the full set.
- Sentinel raises false alarms on the manual setup above even when nobody is attacking: denied requests from the two replica nodes and from not-yet-approved members, and `lateral_movement` for normal member traffic. The detector scores under Testing do not cover this.

## Project layout

| Path | Contents |
|---|---|
| `graviton/` | Engine: crypto, policy feed, nodes, messaging, audit, detection, mesh, CLI |
| `track4_service.py`, `graviton_app.py` | Track 4 adapter and its security engine |
| `tests/` | Unit, adapter, engine and mesh tests |
| `bench/` | Performance benchmarks |
| `docs/` | Design, threat model and compliance documents |
| `fixtures/` | Practice dataset ([attribution](fixtures/ATTRIBUTION.md)) |

## Security status and limits

### What is real

- Post-quantum `ML-KEM-768` and `ML-DSA-65` via `pqcrypto==0.4.0`
- `AES-256-GCM` and `scrypt` via `cryptography==50.0.2`
- Key separation (`TRACK4_KEY_DIR` vs `TRACK4_STATE_DIR`), HMAC-authenticated state, anti-rollback `.head.json`, hash-chained + MAC'd adapter audit log, single-use `request_id`, bounded exclusive file locks
- Multi-process TCP node daemons
- 8-peer multi-hop store-and-forward workplace relay mesh with `ML-DSA-65` hop chains and one-peer revocation gossip
- Deterministic rule/graph/clock-skew Sentinel (zero AI/ML)

### What is not protected

- Plaintext TCP by default (optional classical `--tls-cert`/`--tls-key`)
- Metadata (handles, timestamps, sizes, and in the mesh `origin`/`destination`/timing) is visible to network, nodes, and relays (not onion routing)
- Mesh radio range is emulated via `topology.json` (Bluetooth is not used)
- Flooding grows with peer count
- Relays can drop or delay packets
- Mesh epoch stamp rule enforces `MAX_EPOCH_LAG = 8`
- One-time prekeys can run out and there is no Double Ratchet
- Single-hub `relay`/`vault` data plane in v1
- Admin `ML-DSA-65` key and admin machine are trusted single points of failure
- Track 4 adapter `adapter_state.json` stores contents in plaintext (integrity-protected by HMAC, not encrypted) and a host-root attacker with both state and key dirs can forge MACs
- Local single-host loopback clusters only (multi-machine not tested)
- Windows timer granularity affects sub-15ms timings
- Python code is not guaranteed constant-time
- Research prototype not independently audited

## Documentation

- [Threat model](docs/THREAT_MODEL.md) and [assumptions](docs/ASSUMPTIONS.md)
- [Engine design](docs/ENGINE_DESIGN.md): wire protocol, SQLite schemas, crash recovery
- [Mesh design](docs/MESH_DESIGN.md) and [mesh walkthrough](docs/DEMO_SCRIPT.md)
- [Data map](docs/DATA_MAP.md): files created, keys, attacker impact
- [Track 4 compliance matrix](docs/COMPLIANCE_MATRIX.md) and [evidence sheet](docs/EVIDENCE_SHEET.md)

## License

[GNU AGPL v3](LICENSE).
