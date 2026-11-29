# Graviton Governed Workplace Relay Mesh — Design Document (Stage M0)

> **Scope & Emulation Disclosure**: Radio range is **emulated** via a JSON topology allowlist (`arjun-tara`, `tara-dev`, etc.). Bluetooth is **not** used, and we do not claim it. Peers are separate OS processes talking over local loopback TCP (`127.0.0.1`) using the Phase 11 signed `REQUEST`/`RESPONSE` protocol. Relays see origin, destination, hop count, and timing (not anonymity or onion routing).

---

## 1. Prerequisite Gate & Reuse Inventory

### Reused Phase 11 Modules (No Duplication)
- `graviton/net/protocol.py` & `graviton/net/client.py`: Binary length-prefixed framing (`DEFAULT_MAX_FRAME_BYTES = 1_048_576`), `HelloMessage` (`server_nonce`), signed `RequestMessage` (`REQUEST_SIGN_DOMAIN`), signed `ResponseMessage` (`RESPONSE_SIGN_DOMAIN`), `FEED_PUSH`, `FEED_PULL`, `AUDIT_PULL`.
- `graviton/daemon/node.py`: `NodeDaemon` TCP server, per-source/per-identity rate limiters, upstream sync loop (`--sync-interval`), `AuditLog` persistence. A mesh peer runs as `graviton node run --mesh --as HANDLE --topology FILE` (or thin wrapper over `NodeDaemon`).
- `graviton/nodes/node.py`: `Node` policy state machine. Requires one small read-only helper `was_key_revoked_at_epoch(actor, device_id, key_version, epoch) -> bool` replaying `applied_entries[:epoch]` (`O(epoch)` time).
- `graviton/feed/encoding.py`: Strict length-prefixed `Reader`, `enc_u8`, `enc_u32`, `enc_u64`, `enc_id`, `enc_bytes`.
- `graviton/crypto/`: `ML-KEM-768`, `ML-DSA-65` (domain-separated), `HKDF-SHA256`, `AES-256-GCM` (`cryptography` extra, fail-closed if absent), `scrypt` keystore.
- `graviton/audit/log.py` & `graviton/detect/`: `AuditLog`, `order_events` (`MAX_SKEW_MS`, `MAX_DELAY_MS`, `order_uncertain`), `DetectionEngine`, `SentinelRunner`.

### Sessionless E2EE Decision (Prekey Bundles)
`graviton/comms/session.py` (`establish_session`) requires a live 2-message handshake (`session_init` -> `session_resp`). Because Arjun must encrypt to Neel across multiple hops even when Neel is offline, we add **signed one-time `ML-KEM-768` prekey bundles** (`PREKEY_ANNOUNCE`) and reuse `graviton/crypto` + `graviton/comms` (`ReplayCache` concepts, chunking for large payloads).

---

## 2. Wire Operations & Exact Byte Layouts

### New Operations (`graviton/net/protocol.py`, service = `"mesh"`)
| Op Code | Name | Service | Caller |
| --- | --- | --- | --- |
| `40` | `OP_MESH_FORWARD` | `mesh` | Authenticated, unrevoked neighbour in allowlist |
| `41` | `OP_PREKEY_ANNOUNCE` | `mesh` | Authenticated, unrevoked neighbour in allowlist |
| `42` | `OP_MESH_LINK` | `admin` | Operator (`kavya`/`admin`) to toggle link `up`/`down` |

### Outer Header (`domain = b"mesh-origin"`)
```
version        : u8 (1)
feed_id        : enc_id(str)
message_id     : 16 raw bytes
origin         : enc_id(str)
origin_dev_id  : enc_id(str)
origin_key_ver : u32
destination    : enc_id(str)
max_hops       : u8 (1 <= max_hops <= MAX_HOPS_CEILING)
created_at     : u64 (unix seconds)
expires_at     : u64 (unix seconds)
payload_hash   : 32 raw bytes (SHA-256 of inner_payload)
```
Signed with origin's `ML-DSA-65` secret key over the canonical bytes above (`origin_sig`, 3309 bytes).

### Hop Record (`domain = b"mesh-hop"`)
Each relay appends one hop record:
```
hop_index      : u8 (1, 2, 3, ...)
relay_handle   : enc_id(str)
relay_dev_id   : enc_id(str)
relay_key_ver  : u32
relay_epoch    : u64 (feed epoch applied on that relay)
prev_link_hash : 32 raw bytes
hop_sig        : enc_bytes(ML-DSA-65 signature, 3309 bytes)
```
- `prev_link_hash` chaining:
  - Hop `1`: `SHA256(origin_sig)`
  - Hop `k > 1`: `SHA256(prev_link_hash_{k-1} || wire_bytes(hop_{k-1}))`
- `hop_sig` signs: `message_id (16B) || enc_u8(hop_index) || enc_id(relay_handle) || enc_id(relay_dev_id) || enc_u32(relay_key_ver) || enc_u64(relay_epoch) || prev_link_hash (32B) || payload_hash (32B)`.

### `PREKEY_ANNOUNCE` Bundle (`domain = b"prekey"`)
```
version        : u8 (1)
owner          : enc_id(str)
device_id      : enc_id(str)
key_version    : u32
created_at     : u64
expires_at     : u64
count          : u16
items          : [enc_id(prekey_id) + enc_bytes(kem_pk[1184B])] * count
bundle_sig     : enc_bytes(ML-DSA-65 signature, 3309B)
```

### Inner E2EE Payload (Opaque to Relays)
```
prekey_id      : enc_id(str)
kem_ct         : enc_bytes(ML-KEM-768 ciphertext, 1088B)
nonce          : 12 raw bytes (AES-256-GCM)
ciphertext     : enc_bytes(AES-256-GCM(key=HKDF(ss, info=b"graviton-mesh-e2ee-v1"), pt, aad))
```
`aad` = `enc_id(origin) + enc_id(destination) + raw_16B(message_id) + enc_id(prekey_id) + enc_u32(counter)`.
On receipt, destination atomically deletes the used one-time prekey secret from its local encrypted keystore store (forward secrecy + replay rejection).

---

## 3. Size & Verification Cost Budget

- Origin signature: `3,309 B`; per-hop record: `~3,400 B`.
- `MAX_HOPS_CEILING = 8` (default, configurable): max header + hop-chain overhead `≈ 3.3 KB + 8 * 3.4 KB ≈ 30.5 KB`.
- `MAX_INNER_PAYLOAD = 262_144` (256 KiB): max total mesh frame `≈ 293 KB`, well inside Phase 11's `DEFAULT_MAX_FRAME_BYTES = 1_048_576` (1 MiB) — no frame limit increase required.
- Verification cost: `1 + k` `ML-DSA-65` verifications per hop (`O(k)`), measured in Stage M1.

---

## 4. Relay Algorithm & Epoch Stamp Rule

On receiving `OP_MESH_FORWARD` from neighbour `N`:
1. Authenticate `N` (signed `REQUEST`); verify `N` is in this peer's active `neighbours` allowlist and unrevoked in feed; apply rate limit for `N`.
2. Cheap checks first: sizes, `version == 1`, `expires_at + clock_skew_tol_s >= now`, `len(hops) < max_hops`, `max_hops <= MAX_HOPS_CEILING`, `SHA256(inner_payload) == payload_hash`. Look up `(origin, message_id)` in `seen`: if present, drop (`DUPLICATE`) and audit.
3. Verify `origin_sig` against origin's registered key at `origin_key_ver`; origin must be unrevoked.
4. Verify full hop chain: sequential `hop_index` (`1..k`), valid `prev_link_hash` chaining, valid `hop_sig` for each relay, no duplicate relay handle (loop), and if `k > 0`, `hops[-1].relay_handle == N` (if `k == 0`, `origin == N`).
5. Revocation rule:
   - Last hop (if `k > 0`) must be unrevoked at this peer's **current** epoch.
   - Earlier hops `i < k`: reject if `was_key_revoked_at_epoch(..., hops[i].relay_epoch)` is True; if revoked later, accept and audit `SINCE_REVOKED_RELAY_ON_PATH`.
   - Epoch lag check: `hops[i].relay_epoch >= current_epoch - MAX_EPOCH_LAG` (`MAX_EPOCH_LAG = 8`, configurable), preventing an attacker from stamping an ancient epoch to bypass revocation.
6. **Only after steps 1–5 pass**: insert `(origin, message_id)` into `seen`.
7. If `destination == self.handle`: decrypt inner payload, delete one-time prekey secret atomically, seal plaintext into local `inbox` (`AES-256-GCM` under per-device local storage key), audit `MESH_DELIVER`. Stop forwarding.
8. Else: append this peer's signed hop record and forward to every active neighbour not already in the hop chain and `!= N`. If a neighbour is unreachable/down, insert into `outbox` and retry with exponential backoff `[0.25, 0.5, 1.0, 2.0, 4.0]`s until `expires_at`.
9. Audit every decision (`MESH_FORWARD`, `MESH_DELIVER`, `MESH_QUEUE`, `MESH_RETRY`, `MESH_DROP`) with internal reason; return opaque `STATUS_OK` / `STATUS_DENIED` to peer.

---

## 5. SQLite `mesh.db` Schemas & PRAGMAs

`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;`
- `seen(origin TEXT, message_id TEXT, first_seen INTEGER, expires_at INTEGER, PRIMARY KEY (origin, message_id))`
- `outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT, message_id TEXT, neighbour TEXT, message_bytes BLOB, attempts INTEGER, next_try REAL, expires_at INTEGER)` — quotas: `MAX_OUTBOX_TOTAL = 200`, `MAX_OUTBOX_PER_ORIGIN = 50`.
- `inbox(message_id TEXT PRIMARY KEY, origin TEXT, received_at INTEGER, sealed_plaintext TEXT)` — sealed under per-device local storage key; relay-only peers never write `inbox`.
- `prekeys(owner TEXT, prekey_id TEXT, kem_pk_b64 TEXT, expires_at INTEGER, bundle_json TEXT, PRIMARY KEY (owner, prekey_id))`

---

## 6. Detection Rules (`M1`–`M5`) & Honest Limits

- **M1**: Revoked relay attempting to forward or connect.
- **M2**: New relay edge (valid member forwarding for an origin or onto an edge absent from baseline).
- **M3**: Chain anomalies (loop, duplicate relay, bad `prev_link_hash`, `hop_count > max_hops`, stale epoch `< current - MAX_EPOCH_LAG`).
- **M4**: Origin/relay burst above configured rate limit.
- **M5**: Payload hash mismatch or bad signature (blames authenticated neighbour `N` that delivered the bad frame).

**Explicitly NOT Protected**:
- Radio range is emulated via topology JSON (no Bluetooth).
- Relays see origin, destination, hop count, and timing (not onion routing or anonymity).
- Flooding bandwidth grows with peer count; relays can drop/delay frames.
- One-time prekeys can exhaust (clear failure, no post-compromise ratchet).
- Local multi-process on `127.0.0.1` unless multi-machine is explicitly tested; Windows timer granularity affects sub-15ms timings.
