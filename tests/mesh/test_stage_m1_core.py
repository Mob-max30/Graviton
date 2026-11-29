"""Stage M1: Pure mesh core tests (encoding, signing, chain tamper, loops, prekeys, cost)."""
from __future__ import annotations

import secrets
import time
import unittest

from graviton.crypto.aead import aead_available
from graviton.crypto.signatures import generate_signing_keypair
from graviton.mesh import (
    MAX_HOPS_CEILING,
    MeshFormatError,
    MeshVerificationError,
    append_hop_record,
    create_origin_envelope,
    create_prekey_bundle,
    decode_mesh_envelope,
    decode_prekey_bundle,
    encode_mesh_envelope,
    encode_prekey_bundle,
    open_mesh_payload,
    seal_mesh_payload,
    verify_mesh_envelope,
    verify_prekey_bundle,
)


class StageM1MeshCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.feed_id = "mesh-feed-1"
        self.keys: dict[str, tuple[str, int, bytes, bytes]] = {}
        for handle in ("arjun", "tara", "dev", "neel", "meera", "zoya", "kavya", "mallory", "extra1", "extra2"):
            pk, sk = generate_signing_keypair()
            self.keys[handle] = (f"{handle}-dev", 1, pk, sk)
        self.revoked: set[tuple[str, int]] = set()  # (handle, revoked_at_epoch)

    def _resolve(self, actor: str, dev: str, ver: int) -> bytes | None:
        info = self.keys.get(actor)
        if info and info[0] == dev and info[1] == ver:
            return info[2]
        return None

    def _rev_now(self, actor: str, _dev: str, _ver: int) -> bool:
        return any(a == actor for a, _ in self.revoked)

    def _rev_at(self, actor: str, _dev: str, _ver: int, epoch: int) -> bool:
        return any(a == actor and e <= epoch for a, e in self.revoked)

    def test_01_round_trip_and_verification_cost_by_hop_count(self) -> None:
        now = 1_770_000_000
        _, _, _, arjun_sk = self.keys["arjun"]
        env = create_origin_envelope(
            feed_id=self.feed_id,
            origin="arjun",
            origin_device_id="arjun-dev",
            origin_key_version=1,
            origin_sk=arjun_sk,
            destination="neel",
            inner_payload=b"opaque-ciphertext",
            max_hops=MAX_HOPS_CEILING,
            created_at=now,
            expires_at=now + 60,
        )
        relays = ["tara", "dev", "meera", "zoya", "kavya", "mallory", "extra1", "extra2"]
        timings_ms: dict[int, float] = {}
        cur = env
        for idx, r in enumerate(relays, start=1):
            _, _, _, r_sk = self.keys[r]
            cur = append_hop_record(
                cur,
                relay_handle=r,
                relay_device_id=f"{r}-dev",
                relay_key_version=1,
                relay_epoch=10,
                relay_sk=r_sk,
            )
            raw = encode_mesh_envelope(cur)
            dec = decode_mesh_envelope(raw)
            t0 = time.perf_counter()
            notes = verify_mesh_envelope(
                dec,
                expected_feed_id=self.feed_id,
                authenticated_neighbour=r,
                now=now,
                current_epoch=10,
                resolve_key_fn=self._resolve,
                is_revoked_now_fn=self._rev_now,
                is_revoked_at_epoch_fn=self._rev_at,
                for_delivery=True,
            )
            timings_ms[idx] = round((time.perf_counter() - t0) * 1000.0, 3)
            self.assertEqual(notes, [])
        print("M1 verify cost (ms) by hops 1..8:", timings_ms)

    def test_02_tamper_loop_expiry_ceiling_trailing_and_revocation_stamp(self) -> None:
        now = 1_770_000_000
        _, _, _, arjun_sk = self.keys["arjun"]
        _, _, _, tara_sk = self.keys["tara"]
        _, _, _, dev_sk = self.keys["dev"]

        env = create_origin_envelope(
            feed_id=self.feed_id,
            origin="arjun",
            origin_device_id="arjun-dev",
            origin_key_version=1,
            origin_sk=arjun_sk,
            destination="neel",
            inner_payload=b"cipher",
            max_hops=3,
            created_at=now,
            expires_at=now + 60,
        )
        h1 = append_hop_record(env, relay_handle="tara", relay_device_id="tara-dev", relay_key_version=1, relay_epoch=10, relay_sk=tara_sk)
        h2 = append_hop_record(h1, relay_handle="dev", relay_device_id="dev-dev", relay_key_version=1, relay_epoch=10, relay_sk=dev_sk)

        # Trailing bytes & ceiling
        raw = encode_mesh_envelope(h2)
        with self.assertRaises(MeshFormatError):
            decode_mesh_envelope(raw + b"\x00")
        with self.assertRaises(MeshFormatError):
            create_origin_envelope(
                feed_id=self.feed_id, origin="arjun", origin_device_id="arjun-dev", origin_key_version=1,
                origin_sk=arjun_sk, destination="neel", inner_payload=b"x", max_hops=MAX_HOPS_CEILING + 1,
                created_at=now, expires_at=now + 60,
            )

        # Payload swapped
        swapped = type(h2)(header=h2.header, origin_sig=h2.origin_sig, inner_payload=b"evil!!", hops=h2.hops)
        with self.assertRaises(MeshVerificationError):
            verify_mesh_envelope(swapped, expected_feed_id=self.feed_id, authenticated_neighbour="dev", now=now, current_epoch=10, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)

        # Hop removed / reordered / duplicated (loop)
        reordered = type(h2)(header=h2.header, origin_sig=h2.origin_sig, inner_payload=h2.inner_payload, hops=(h2.hops[1], h2.hops[0]))
        with self.assertRaises(MeshVerificationError):
            verify_mesh_envelope(reordered, expected_feed_id=self.feed_id, authenticated_neighbour="tara", now=now, current_epoch=10, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)

        loop_env = append_hop_record(h2, relay_handle="tara", relay_device_id="tara-dev", relay_key_version=1, relay_epoch=10, relay_sk=tara_sk)
        with self.assertRaises(MeshVerificationError):
            verify_mesh_envelope(loop_env, expected_feed_id=self.feed_id, authenticated_neighbour="tara", now=now, current_epoch=10, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)

        # Expired
        with self.assertRaises(MeshVerificationError):
            verify_mesh_envelope(h2, expected_feed_id=self.feed_id, authenticated_neighbour="dev", now=now + 100, current_epoch=10, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)

        # Stale epoch stamp (> MAX_EPOCH_LAG)
        with self.assertRaises(MeshVerificationError):
            verify_mesh_envelope(h2, expected_feed_id=self.feed_id, authenticated_neighbour="dev", now=now, current_epoch=30, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)

        # Earlier hop revoked AFTER it stamped epoch 10 -> accepted with audit note
        self.revoked.add(("tara", 11))
        notes = verify_mesh_envelope(h2, expected_feed_id=self.feed_id, authenticated_neighbour="dev", now=now, current_epoch=12, resolve_key_fn=self._resolve, is_revoked_now_fn=self._rev_now, is_revoked_at_epoch_fn=self._rev_at)
        self.assertIn("SINCE_REVOKED_RELAY_ON_PATH", notes)

    @unittest.skipUnless(aead_available(), "Prekey E2EE requires the 'app' extra (cryptography)")
    def test_03_prekey_bundle_and_one_time_e2ee_replay_rejection(self) -> None:
        now = 1_770_000_000
        _, _, neel_pk, neel_sk = self.keys["neel"]
        bundle, sk_map = create_prekey_bundle(
            owner="neel", device_id="neel-dev", key_version=1, signing_sk=neel_sk,
            created_at=now, expires_at=now + 300, count=4,
        )
        dec_b = decode_prekey_bundle(encode_prekey_bundle(bundle))
        verify_prekey_bundle(dec_b, neel_pk, now=now)
        with self.assertRaises(MeshVerificationError):
            verify_prekey_bundle(dec_b, neel_pk, now=now + 400)

        mid = secrets.token_bytes(16)
        ct_payload = seal_mesh_payload(
            origin="arjun", destination="neel", message_id=mid, prekey=dec_b.items[0], plaintext=b"hello neel"
        )
        pt = open_mesh_payload(
            origin="arjun", destination="neel", message_id=mid, inner_payload=ct_payload,
            consume_prekey_sk_fn=lambda pid: sk_map.pop(pid, None),
        )
        self.assertEqual(pt, b"hello neel")
        # Replay fails because one-time prekey was atomically deleted
        with self.assertRaises(MeshVerificationError):
            open_mesh_payload(
                origin="arjun", destination="neel", message_id=mid, inner_payload=ct_payload,
                consume_prekey_sk_fn=lambda pid: sk_map.pop(pid, None),
            )


if __name__ == "__main__":
    unittest.main()
