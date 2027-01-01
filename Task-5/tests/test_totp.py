"""Unit tests for RFC 6238 TOTP check, skew, replay blocking, and lockout."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from totp_check import TOTPVerifier, decode_base32_secret, generate_totp

# Official RFC 6238 Appendix B test seeds
RFC_SECRET_SHA1 = b"12345678901234567890"
RFC_SECRET_SHA256 = b"12345678901234567890123456789012"
RFC_SECRET_SHA512 = b"1234567890123456789012345678901234567890123456789012345678901234"

# Official RFC 6238 Appendix B test vectors: (timestamp, sha1_8, sha256_8, sha512_8)
RFC_6238_VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


class RFC6238TOTPTests(unittest.TestCase):
    def test_rfc6238_appendix_b_vectors_8_and_6_digits(self) -> None:
        for ts, exp_sha1, exp_sha256, exp_sha512 in RFC_6238_VECTORS:
            self.assertEqual(generate_totp(RFC_SECRET_SHA1, ts, digits=8, algorithm="SHA1"), exp_sha1)
            self.assertEqual(generate_totp(RFC_SECRET_SHA256, ts, digits=8, algorithm="SHA256"), exp_sha256)
            self.assertEqual(generate_totp(RFC_SECRET_SHA512, ts, digits=8, algorithm="SHA512"), exp_sha512)
            # 6-digit truncation matches last 6 digits of the 8-digit RFC vector
            self.assertEqual(generate_totp(RFC_SECRET_SHA1, ts, digits=6, algorithm="SHA1"), exp_sha1[-6:])

    def test_clock_drift_window_accepts_plus_minus_one_step(self) -> None:
        verifier = TOTPVerifier(digits=6, skew_steps=1)
        # Window at ts=1111111111 has step=37037037; previous step is ts=1111111081, next is ts=1111111141
        code_prev = generate_totp(RFC_SECRET_SHA1, 1111111081, digits=6)
        code_next = generate_totp(RFC_SECRET_SHA1, 1111111141, digits=6)
        code_too_old = generate_totp(RFC_SECRET_SHA1, 1111111051, digits=6)  # -2 steps

        self.assertEqual(verifier.verify("GCL001", RFC_SECRET_SHA1, code_too_old, 1111111111).status, "WRONG_CODE")
        res_prev = verifier.verify("GCL001", RFC_SECRET_SHA1, code_prev, 1111111111)
        self.assertTrue(res_prev.accepted)
        self.assertEqual(res_prev.status, "OK")

        # Next-step code accepted on fresh user
        res_next = verifier.verify("GCL002", RFC_SECRET_SHA1, code_next, 1111111111)
        self.assertTrue(res_next.accepted)

    def test_replay_protection_refuses_reused_and_older_codes(self) -> None:
        verifier = TOTPVerifier(digits=6, skew_steps=1)
        ts = 1234567890
        code_now = generate_totp(RFC_SECRET_SHA1, ts, digits=6)
        code_prev = generate_totp(RFC_SECRET_SHA1, ts - 30, digits=6)

        first = verifier.verify("GCL010", RFC_SECRET_SHA1, code_now, ts)
        self.assertTrue(first.accepted)

        # Submitting exact same code again within same step must fail
        second = verifier.verify("GCL010", RFC_SECRET_SHA1, code_now, ts + 5)
        self.assertFalse(second.accepted)
        self.assertEqual(second.status, "REPLAY_REJECTED")

        # Submitting a code from an older step inside skew window must also fail
        older = verifier.verify("GCL010", RFC_SECRET_SHA1, code_prev, ts + 5)
        self.assertFalse(older.accepted)
        self.assertEqual(older.status, "REPLAY_REJECTED")

    def test_rate_limit_locks_out_after_too_many_tries(self) -> None:
        verifier = TOTPVerifier(digits=6, max_attempts=5, lockout_seconds=300)
        ts = 2000000000
        valid_code = generate_totp(RFC_SECRET_SHA1, ts, digits=6)
        wrong_code = "000000" if valid_code != "000000" else "999999"

        for i in range(4):
            res = verifier.verify("GCL020", RFC_SECRET_SHA1, wrong_code, ts + i)
            self.assertFalse(res.accepted)
            self.assertEqual(res.status, "WRONG_CODE")

        # 5th failed try triggers lockout
        fifth = verifier.verify("GCL020", RFC_SECRET_SHA1, wrong_code, ts + 4)
        self.assertFalse(fifth.accepted)
        self.assertEqual(fifth.status, "LOCKED_OUT")

        # Even submitting the valid code during lockout window is refused
        during_lockout = verifier.verify("GCL020", RFC_SECRET_SHA1, valid_code, ts + 10)
        self.assertFalse(during_lockout.accepted)
        self.assertEqual(during_lockout.status, "LOCKED_OUT")

        # After 300s lockout expires, valid code succeeds
        later_ts = ts + 305
        later_valid = generate_totp(RFC_SECRET_SHA1, later_ts, digits=6)
        recovered = verifier.verify("GCL020", RFC_SECRET_SHA1, later_valid, later_ts)
        self.assertTrue(recovered.accepted)
        self.assertEqual(recovered.status, "OK")

    def test_base32_helper(self) -> None:
        # "12345678901234567890" in Base32 is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        self.assertEqual(
            decode_base32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"),
            RFC_SECRET_SHA1,
        )


if __name__ == "__main__":
    unittest.main()
