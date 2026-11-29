"""Pure mesh wire encoding, origin/hop chain verification, and prekey E2EE (no sockets)."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import secrets
import struct
from typing import Callable

from graviton.crypto.aead import AeadUnavailableError, aead_available, open_sealed, seal
from graviton.crypto.kdf import hkdf
from graviton.crypto.kem import decapsulate, encapsulate, generate_kem_keypair

KEM_PUBLIC_KEY_SIZE = 1184
KEM_CIPHERTEXT_SIZE = 1088
from graviton.crypto.signatures import DSA_SIGNATURE_SIZE, sign_message, verify_signature
from graviton.feed.encoding import (
    FeedFormatError,
    Reader,
    enc_bytes,
    enc_id,
    enc_u8,
    enc_u32,
    enc_u64,
)

MESH_PROTO_VERSION = 1
MAX_HOPS_CEILING = 8
MAX_EPOCH_LAG = 8
MAX_INNER_PAYLOAD = 262_144  # 256 KiB

# Public domain separation constants (non-secret by design)
MESH_ORIGIN_DOMAIN = b"mesh-origin"
MESH_HOP_DOMAIN = b"mesh-hop"
PREKEY_BUNDLE_DOMAIN = b"prekey"
MESH_E2EE_INFO = b"graviton-mesh-e2ee-v1"


class MeshFormatError(ValueError):
    """Raised on malformed, truncated, oversized, or trailing-byte mesh frames."""


class MeshVerificationError(ValueError):
    """Raised on signature, chain, loop, hop-limit, expiry, or revocation failure."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class MeshHeader:
    version: int
    feed_id: str
    message_id: bytes  # 16 bytes
    origin: str
    origin_device_id: str
    origin_key_version: int
    destination: str
    max_hops: int
    created_at: int
    expires_at: int
    payload_hash: bytes  # 32 bytes


@dataclass(frozen=True)
class HopRecord:
    hop_index: int
    relay_handle: str
    relay_device_id: str
    relay_key_version: int
    relay_epoch: int
    prev_link_hash: bytes  # 32 bytes
    hop_sig: bytes  # DSA_SIGNATURE_SIZE


@dataclass(frozen=True)
class MeshEnvelope:
    header: MeshHeader
    origin_sig: bytes
    inner_payload: bytes
    hops: tuple[HopRecord, ...]


@dataclass(frozen=True)
class PrekeyItem:
    prekey_id: str
    kem_pk: bytes


@dataclass(frozen=True)
class PrekeyBundle:
    version: int
    owner: str
    device_id: str
    key_version: int
    created_at: int
    expires_at: int
    items: tuple[PrekeyItem, ...]
    bundle_sig: bytes


def _enc_u16(val: int) -> bytes:
    if not (0 <= val <= 0xFFFF):
        raise MeshFormatError("u16 out of range")
    return struct.pack(">H", val)


def _read_u16(r: Reader) -> int:
    raw = r._take(2)
    return struct.unpack(">H", raw)[0]


def encode_header_bytes(h: MeshHeader) -> bytes:
    if h.version != MESH_PROTO_VERSION:
        raise MeshFormatError(f"Unsupported mesh version {h.version}")
    if len(h.message_id) != 16:
        raise MeshFormatError("message_id must be 16 bytes")
    if len(h.payload_hash) != 32:
        raise MeshFormatError("payload_hash must be 32 bytes")
    if not (1 <= h.max_hops <= MAX_HOPS_CEILING):
        raise MeshFormatError(f"max_hops must be in 1..{MAX_HOPS_CEILING}")
    try:
        return (
            enc_u8(h.version)
            + enc_id(h.feed_id)
            + h.message_id
            + enc_id(h.origin)
            + enc_id(h.origin_device_id)
            + enc_u32(h.origin_key_version)
            + enc_id(h.destination)
            + enc_u8(h.max_hops)
            + enc_u64(h.created_at)
            + enc_u64(h.expires_at)
            + h.payload_hash
        )
    except FeedFormatError as exc:
        raise MeshFormatError(str(exc)) from exc


def hop_signing_bytes(
    message_id: bytes,
    hop_index: int,
    relay_handle: str,
    relay_device_id: str,
    relay_key_version: int,
    relay_epoch: int,
    prev_link_hash: bytes,
    payload_hash: bytes,
) -> bytes:
    return (
        message_id
        + enc_u8(hop_index)
        + enc_id(relay_handle)
        + enc_id(relay_device_id)
        + enc_u32(relay_key_version)
        + enc_u64(relay_epoch)
        + prev_link_hash
        + payload_hash
    )


def encode_hop_record(hop: HopRecord) -> bytes:
    if len(hop.prev_link_hash) != 32:
        raise MeshFormatError("prev_link_hash must be 32 bytes")
    if len(hop.hop_sig) != DSA_SIGNATURE_SIZE:
        raise MeshFormatError("Invalid hop_sig size")
    try:
        return (
            enc_u8(hop.hop_index)
            + enc_id(hop.relay_handle)
            + enc_id(hop.relay_device_id)
            + enc_u32(hop.relay_key_version)
            + enc_u64(hop.relay_epoch)
            + hop.prev_link_hash
            + enc_bytes(hop.hop_sig)
        )
    except FeedFormatError as exc:
        raise MeshFormatError(str(exc)) from exc


def encode_mesh_envelope(env: MeshEnvelope) -> bytes:
    if len(env.origin_sig) != DSA_SIGNATURE_SIZE:
        raise MeshFormatError("Invalid origin_sig size")
    if len(env.inner_payload) > MAX_INNER_PAYLOAD:
        raise MeshFormatError("inner_payload exceeds MAX_INNER_PAYLOAD")
    if len(env.hops) > MAX_HOPS_CEILING:
        raise MeshFormatError("hops exceed MAX_HOPS_CEILING")
    out = bytearray(encode_header_bytes(env.header))
    out.extend(enc_bytes(env.origin_sig))
    out.extend(enc_bytes(env.inner_payload))
    out.extend(enc_u8(len(env.hops)))
    for hop in env.hops:
        out.extend(encode_hop_record(hop))
    return bytes(out)


def decode_mesh_envelope(raw: bytes) -> MeshEnvelope:
    try:
        r = Reader(raw)
        version = r.read_u8()
        if version != MESH_PROTO_VERSION:
            raise MeshFormatError(f"Unsupported mesh version {version}")
        feed_id = r.read_id()
        message_id = r._take(16)
        origin = r.read_id()
        origin_device_id = r.read_id()
        origin_key_version = r.read_u32()
        destination = r.read_id()
        max_hops = r.read_u8()
        if not (1 <= max_hops <= MAX_HOPS_CEILING):
            raise MeshFormatError(f"max_hops out of bounds: {max_hops}")
        created_at = r.read_u64()
        expires_at = r.read_u64()
        payload_hash = r._take(32)
        header = MeshHeader(
            version=version,
            feed_id=feed_id,
            message_id=message_id,
            origin=origin,
            origin_device_id=origin_device_id,
            origin_key_version=origin_key_version,
            destination=destination,
            max_hops=max_hops,
            created_at=created_at,
            expires_at=expires_at,
            payload_hash=payload_hash,
        )
        origin_sig = r.read_bytes(max_len=DSA_SIGNATURE_SIZE)
        if len(origin_sig) != DSA_SIGNATURE_SIZE:
            raise MeshFormatError("Invalid origin_sig length")
        inner_payload = r.read_bytes(max_len=MAX_INNER_PAYLOAD)
        hop_count = r.read_u8()
        if hop_count > MAX_HOPS_CEILING:
            raise MeshFormatError("hop_count exceeds MAX_HOPS_CEILING")
        hops: list[HopRecord] = []
        for _ in range(hop_count):
            hop_index = r.read_u8()
            relay_handle = r.read_id()
            relay_device_id = r.read_id()
            relay_key_version = r.read_u32()
            relay_epoch = r.read_u64()
            prev_link_hash = r._take(32)
            hop_sig = r.read_bytes(max_len=DSA_SIGNATURE_SIZE)
            if len(hop_sig) != DSA_SIGNATURE_SIZE:
                raise MeshFormatError("Invalid hop_sig length")
            hops.append(
                HopRecord(
                    hop_index=hop_index,
                    relay_handle=relay_handle,
                    relay_device_id=relay_device_id,
                    relay_key_version=relay_key_version,
                    relay_epoch=relay_epoch,
                    prev_link_hash=prev_link_hash,
                    hop_sig=hop_sig,
                )
            )
        if r.remaining != 0:
            raise MeshFormatError("Trailing bytes")
        return MeshEnvelope(header=header, origin_sig=origin_sig, inner_payload=inner_payload, hops=tuple(hops))
    except FeedFormatError as exc:
        raise MeshFormatError(str(exc)) from exc


def create_origin_envelope(
    *,
    feed_id: str,
    origin: str,
    origin_device_id: str,
    origin_key_version: int,
    origin_sk: bytes,
    destination: str,
    inner_payload: bytes,
    max_hops: int = 3,
    created_at: int,
    expires_at: int,
    message_id: bytes | None = None,
) -> MeshEnvelope:
    if len(inner_payload) > MAX_INNER_PAYLOAD:
        raise MeshFormatError("inner_payload exceeds MAX_INNER_PAYLOAD")
    mid = message_id if message_id is not None else secrets.token_bytes(16)
    phash = hashlib.sha256(inner_payload).digest()
    header = MeshHeader(
        version=MESH_PROTO_VERSION,
        feed_id=feed_id,
        message_id=mid,
        origin=origin,
        origin_device_id=origin_device_id,
        origin_key_version=origin_key_version,
        destination=destination,
        max_hops=max_hops,
        created_at=created_at,
        expires_at=expires_at,
        payload_hash=phash,
    )
    sig = sign_message(origin_sk, encode_header_bytes(header), domain=MESH_ORIGIN_DOMAIN)
    return MeshEnvelope(header=header, origin_sig=sig, inner_payload=inner_payload, hops=())


def append_hop_record(
    env: MeshEnvelope,
    *,
    relay_handle: str,
    relay_device_id: str,
    relay_key_version: int,
    relay_epoch: int,
    relay_sk: bytes,
) -> MeshEnvelope:
    if len(env.hops) >= env.header.max_hops:
        raise MeshVerificationError("HOP_LIMIT_EXCEEDED", "Message reached max_hops")
    hop_index = len(env.hops) + 1
    if hop_index == 1:
        prev_link_hash = hashlib.sha256(env.origin_sig).digest()
    else:
        last_hop = env.hops[-1]
        prev_link_hash = hashlib.sha256(last_hop.prev_link_hash + encode_hop_record(last_hop)).digest()
    msg = hop_signing_bytes(
        env.header.message_id,
        hop_index,
        relay_handle,
        relay_device_id,
        relay_key_version,
        relay_epoch,
        prev_link_hash,
        env.header.payload_hash,
    )
    sig = sign_message(relay_sk, msg, domain=MESH_HOP_DOMAIN)
    hop = HopRecord(
        hop_index=hop_index,
        relay_handle=relay_handle,
        relay_device_id=relay_device_id,
        relay_key_version=relay_key_version,
        relay_epoch=relay_epoch,
        prev_link_hash=prev_link_hash,
        hop_sig=sig,
    )
    return MeshEnvelope(
        header=env.header,
        origin_sig=env.origin_sig,
        inner_payload=env.inner_payload,
        hops=env.hops + (hop,),
    )


def verify_mesh_envelope(
    env: MeshEnvelope,
    *,
    expected_feed_id: str,
    authenticated_neighbour: str,
    now: int,
    current_epoch: int,
    resolve_key_fn: Callable[[str, str, int], bytes | None],
    is_revoked_now_fn: Callable[[str, str, int], bool],
    is_revoked_at_epoch_fn: Callable[[str, str, int, int], bool],
    clock_skew_tol_s: int = 5,
    max_epoch_lag: int = MAX_EPOCH_LAG,
    for_delivery: bool = False,
) -> list[str]:
    """Verify cheap invariants, origin sig, full hop chain, loop & revocation rules.

    Returns audit notes (e.g. ['SINCE_REVOKED_RELAY_ON_PATH']) on success.
    """
    notes: list[str] = []
    h = env.header
    if h.version != MESH_PROTO_VERSION:
        raise MeshVerificationError("BAD_VERSION", "Unsupported mesh version")
    if h.feed_id != expected_feed_id:
        raise MeshVerificationError("FEED_MISMATCH", "Feed ID mismatch")
    if h.max_hops > MAX_HOPS_CEILING or h.max_hops < 1:
        raise MeshVerificationError("HOP_CEILING", "max_hops outside ceiling")
    if not for_delivery and len(env.hops) > h.max_hops:
        raise MeshVerificationError("HOP_LIMIT_EXCEEDED", "Too many hops")
    if for_delivery and len(env.hops) > h.max_hops:
        raise MeshVerificationError("HOP_LIMIT_EXCEEDED", "Too many hops")
    if h.expires_at + clock_skew_tol_s < now:
        raise MeshVerificationError("EXPIRED", "Message expired")
    if hashlib.sha256(env.inner_payload).digest() != h.payload_hash:
        raise MeshVerificationError("PAYLOAD_HASH_MISMATCH", "Inner payload hash mismatch")

    # Verify origin
    if is_revoked_now_fn(h.origin, h.origin_device_id, h.origin_key_version):
        raise MeshVerificationError("ORIGIN_REVOKED", "Origin key is revoked")
    origin_pk = resolve_key_fn(h.origin, h.origin_device_id, h.origin_key_version)
    if origin_pk is None:
        raise MeshVerificationError("UNKNOWN_ORIGIN", "Unknown origin key")
    if not verify_signature(origin_pk, encode_header_bytes(h), env.origin_sig, domain=MESH_ORIGIN_DOMAIN):
        raise MeshVerificationError("BAD_ORIGIN_SIG", "Origin signature invalid")

    # Verify hop chain
    if env.hops:
        if env.hops[-1].relay_handle != authenticated_neighbour:
            raise MeshVerificationError("NEIGHBOUR_MISMATCH", "Last hop relay != authenticated neighbour")
    elif h.origin != authenticated_neighbour:
        raise MeshVerificationError("NEIGHBOUR_MISMATCH", "Zero-hop origin != authenticated neighbour")

    seen_relays: set[str] = {h.origin}
    expected_prev = hashlib.sha256(env.origin_sig).digest()
    min_epoch = max(0, current_epoch - max_epoch_lag)

    for idx, hop in enumerate(env.hops, start=1):
        if hop.hop_index != idx:
            raise MeshVerificationError("BAD_HOP_INDEX", f"Expected hop_index {idx}, got {hop.hop_index}")
        if hop.relay_handle in seen_relays:
            raise MeshVerificationError("LOOP_DETECTED", f"Duplicate relay {hop.relay_handle}")
        seen_relays.add(hop.relay_handle)
        if not hmac.compare_digest(hop.prev_link_hash, expected_prev):
            raise MeshVerificationError("BROKEN_CHAIN", "prev_link_hash mismatch")
        if hop.relay_epoch < min_epoch:
            raise MeshVerificationError("STALE_EPOCH_STAMP", "Relay epoch older than MAX_EPOCH_LAG")

        relay_pk = resolve_key_fn(hop.relay_handle, hop.relay_device_id, hop.relay_key_version)
        if relay_pk is None:
            raise MeshVerificationError("UNKNOWN_RELAY", f"Unknown relay key {hop.relay_handle}")
        msg = hop_signing_bytes(
            h.message_id,
            hop.hop_index,
            hop.relay_handle,
            hop.relay_device_id,
            hop.relay_key_version,
            hop.relay_epoch,
            hop.prev_link_hash,
            h.payload_hash,
        )
        if not verify_signature(relay_pk, msg, hop.hop_sig, domain=MESH_HOP_DOMAIN):
            raise MeshVerificationError("BAD_HOP_SIG", f"Invalid hop signature at hop {idx}")

        is_last = idx == len(env.hops)
        if is_last:
            if is_revoked_now_fn(hop.relay_handle, hop.relay_device_id, hop.relay_key_version):
                raise MeshVerificationError("RELAY_REVOKED", f"Last relay {hop.relay_handle} is revoked")
        else:
            if is_revoked_at_epoch_fn(hop.relay_handle, hop.relay_device_id, hop.relay_key_version, hop.relay_epoch):
                raise MeshVerificationError("RELAY_REVOKED_AT_STAMP", f"Relay {hop.relay_handle} revoked at epoch {hop.relay_epoch}")
            if is_revoked_now_fn(hop.relay_handle, hop.relay_device_id, hop.relay_key_version):
                notes.append("SINCE_REVOKED_RELAY_ON_PATH")

        expected_prev = hashlib.sha256(hop.prev_link_hash + encode_hop_record(hop)).digest()

    return notes


# --- Prekey Bundles & Sessionless E2EE ---


def _prekey_signing_bytes(
    version: int,
    owner: str,
    device_id: str,
    key_version: int,
    created_at: int,
    expires_at: int,
    items: tuple[PrekeyItem, ...],
) -> bytes:
    buf = bytearray(
        enc_u8(version)
        + enc_id(owner)
        + enc_id(device_id)
        + enc_u32(key_version)
        + enc_u64(created_at)
        + enc_u64(expires_at)
        + _enc_u16(len(items))
    )
    for it in items:
        buf.extend(enc_id(it.prekey_id))
        buf.extend(enc_bytes(it.kem_pk))
    return bytes(buf)


def create_prekey_bundle(
    *,
    owner: str,
    device_id: str,
    key_version: int,
    signing_sk: bytes,
    created_at: int,
    expires_at: int,
    count: int = 8,
) -> tuple[PrekeyBundle, dict[str, bytes]]:
    items: list[PrekeyItem] = []
    secret_map: dict[str, bytes] = {}
    for _ in range(count):
        pk, sk = generate_kem_keypair()
        pid = secrets.token_hex(8)
        items.append(PrekeyItem(prekey_id=pid, kem_pk=pk))
        secret_map[pid] = sk
    tup = tuple(items)
    msg = _prekey_signing_bytes(1, owner, device_id, key_version, created_at, expires_at, tup)
    sig = sign_message(signing_sk, msg, domain=PREKEY_BUNDLE_DOMAIN)
    return PrekeyBundle(1, owner, device_id, key_version, created_at, expires_at, tup, sig), secret_map


def encode_prekey_bundle(bundle: PrekeyBundle) -> bytes:
    return (
        _prekey_signing_bytes(
            bundle.version,
            bundle.owner,
            bundle.device_id,
            bundle.key_version,
            bundle.created_at,
            bundle.expires_at,
            bundle.items,
        )
        + enc_bytes(bundle.bundle_sig)
    )


def decode_prekey_bundle(raw: bytes) -> PrekeyBundle:
    try:
        r = Reader(raw)
        ver = r.read_u8()
        if ver != 1:
            raise MeshFormatError(f"Unsupported prekey version {ver}")
        owner = r.read_id()
        device_id = r.read_id()
        key_version = r.read_u32()
        created_at = r.read_u64()
        expires_at = r.read_u64()
        cnt = _read_u16(r)
        if cnt < 1 or cnt > 64:
            raise MeshFormatError("Invalid prekey bundle count")
        items: list[PrekeyItem] = []
        for _ in range(cnt):
            pid = r.read_id()
            kpk = r.read_bytes(max_len=KEM_PUBLIC_KEY_SIZE)
            if len(kpk) != KEM_PUBLIC_KEY_SIZE:
                raise MeshFormatError("Invalid KEM public key size")
            items.append(PrekeyItem(prekey_id=pid, kem_pk=kpk))
        sig = r.read_bytes(max_len=DSA_SIGNATURE_SIZE)
        if len(sig) != DSA_SIGNATURE_SIZE:
            raise MeshFormatError("Invalid bundle_sig size")
        if r.remaining != 0:
            raise MeshFormatError("Trailing bytes")
        return PrekeyBundle(ver, owner, device_id, key_version, created_at, expires_at, tuple(items), sig)
    except FeedFormatError as exc:
        raise MeshFormatError(str(exc)) from exc


def verify_prekey_bundle(bundle: PrekeyBundle, owner_pk: bytes, *, now: int) -> None:
    if bundle.expires_at < now:
        raise MeshVerificationError("EXPIRED_PREKEY", "Prekey bundle expired")
    msg = _prekey_signing_bytes(
        bundle.version,
        bundle.owner,
        bundle.device_id,
        bundle.key_version,
        bundle.created_at,
        bundle.expires_at,
        bundle.items,
    )
    if not verify_signature(owner_pk, msg, bundle.bundle_sig, domain=PREKEY_BUNDLE_DOMAIN):
        raise MeshVerificationError("BAD_PREKEY_SIG", "Prekey bundle signature invalid")


def _mesh_e2ee_aad(origin: str, destination: str, message_id: bytes, prekey_id: str, counter: int) -> bytes:
    return enc_id(origin) + enc_id(destination) + message_id + enc_id(prekey_id) + enc_u32(counter)


def seal_mesh_payload(
    *,
    origin: str,
    destination: str,
    message_id: bytes,
    prekey: PrekeyItem,
    plaintext: bytes,
    counter: int = 0,
) -> bytes:
    if not aead_available():
        raise AeadUnavailableError("Mesh E2EE requires the 'app' extra ('cryptography')")
    kem_ct, ss = encapsulate(prekey.kem_pk)
    key = hkdf(message_id, ss, MESH_E2EE_INFO, 32)
    del ss
    aad = _mesh_e2ee_aad(origin, destination, message_id, prekey.prekey_id, counter)
    nonce, ct = seal(key, plaintext, aad)
    del key
    return enc_id(prekey.prekey_id) + enc_bytes(kem_ct) + nonce + enc_u32(counter) + enc_bytes(ct)


def open_mesh_payload(
    *,
    origin: str,
    destination: str,
    message_id: bytes,
    inner_payload: bytes,
    consume_prekey_sk_fn: Callable[[str], bytes | None],
) -> bytes:
    if not aead_available():
        raise AeadUnavailableError("Mesh E2EE requires the 'app' extra ('cryptography')")
    try:
        r = Reader(inner_payload)
        prekey_id = r.read_id()
        kem_ct = r.read_bytes(max_len=KEM_CIPHERTEXT_SIZE)
        if len(kem_ct) != KEM_CIPHERTEXT_SIZE:
            raise MeshFormatError("Invalid KEM ciphertext length")
        nonce = r._take(12)
        counter = r.read_u32()
        ct = r.read_bytes(max_len=MAX_INNER_PAYLOAD)
        if r.remaining != 0:
            raise MeshFormatError("Trailing bytes")
    except FeedFormatError as exc:
        raise MeshFormatError(str(exc)) from exc

    sk = consume_prekey_sk_fn(prekey_id)
    if sk is None:
        raise MeshVerificationError("UNKNOWN_OR_USED_PREKEY", "One-time prekey missing or already consumed")
    ss = decapsulate(sk, kem_ct)
    del sk
    key = hkdf(message_id, ss, MESH_E2EE_INFO, 32)
    del ss
    aad = _mesh_e2ee_aad(origin, destination, message_id, prekey_id, counter)
    try:
        return open_sealed(key, nonce, ct, aad)
    except Exception as exc:
        raise MeshVerificationError("DECRYPT_FAILED", f"AEAD verification failed: {exc}") from exc
