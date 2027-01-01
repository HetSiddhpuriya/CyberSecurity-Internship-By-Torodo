"""RFC 6238 6-digit (and 8-digit) TOTP verification module for Ghatpath Coach Lines.

Provides RFC 6238 time-based one-time password generation and stateful
verification supporting:
- SHA-1 (default), SHA-256, and SHA-512 HMAC algorithms
- Clock-skew tolerance (default +/- 1 time step = +/- 30 seconds)
- Strict single-use replay rejection (same code or older counter refused)
- Per-account brute-force lockout after consecutive failed attempts
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass, field

_ALGOS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def generate_totp(
    secret: bytes,
    timestamp: int,
    *,
    step_seconds: int = 30,
    t0: int = 0,
    digits: int = 6,
    algorithm: str = "SHA1",
) -> str:
    """Compute an RFC 6238 TOTP code for ``secret`` at Unix ``timestamp``."""
    if step_seconds <= 0:
        raise ValueError("step_seconds must be positive")
    if digits not in (6, 7, 8):
        raise ValueError("digits must be 6, 7, or 8")
    algo_fn = _ALGOS.get(algorithm.upper())
    if algo_fn is None:
        raise ValueError(f"Unsupported algorithm: {algorithm!r}")

    counter = (timestamp - t0) // step_seconds
    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(secret, counter_bytes, algo_fn).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    otp = binary % (10**digits)
    return str(otp).zfill(digits)


def decode_base32_secret(secret_b32: str) -> bytes:
    """Decode a Base32 TOTP seed (ignoring spaces and case)."""
    normalized = secret_b32.replace(" ", "").upper()
    padding = (-len(normalized)) % 8
    return base64.b32decode(normalized + ("=" * padding))


@dataclass
class AccountTOTPState:
    last_used_step: int | None = None
    failed_attempts: int = 0
    locked_until: int = 0


@dataclass(frozen=True)
class VerifyResult:
    accepted: bool
    status: str  # OK | INVALID_FORMAT | WRONG_CODE | REPLAY_REJECTED | LOCKED_OUT
    matched_step: int | None = None


@dataclass
class TOTPVerifier:
    """Stateful RFC 6238 code verifier with replay and brute-force protection."""

    step_seconds: int = 30
    t0: int = 0
    digits: int = 6
    algorithm: str = "SHA1"
    skew_steps: int = 1
    max_attempts: int = 5
    lockout_seconds: int = 300
    _states: dict[str, AccountTOTPState] = field(default_factory=dict)

    def verify(
        self,
        account: str,
        secret: bytes,
        code: str,
        timestamp: int,
    ) -> VerifyResult:
        """Verify a submitted TOTP code for ``account`` at ``timestamp``."""
        state = self._states.setdefault(account, AccountTOTPState())

        # Check active rate-limit lockout before evaluating code.
        if timestamp < state.locked_until:
            return VerifyResult(accepted=False, status="LOCKED_OUT")

        # Reset expired lockout counter when lockout window has passed.
        if state.locked_until and timestamp >= state.locked_until:
            state.failed_attempts = 0
            state.locked_until = 0

        if not (isinstance(code, str) and len(code) == self.digits and code.isdigit()):
            self._record_failure(state, timestamp)
            return VerifyResult(accepted=False, status="INVALID_FORMAT")

        current_step = (timestamp - self.t0) // self.step_seconds

        for offset in range(-self.skew_steps, self.skew_steps + 1):
            candidate_step = current_step + offset
            if candidate_step < 0:
                continue
            expected = generate_totp(
                secret,
                self.t0 + candidate_step * self.step_seconds,
                step_seconds=self.step_seconds,
                t0=self.t0,
                digits=self.digits,
                algorithm=self.algorithm,
            )
            if hmac.compare_digest(code, expected):
                # Reject code reuse or older counter step (RFC 6238 Section 5.2).
                if state.last_used_step is not None and candidate_step <= state.last_used_step:
                    self._record_failure(state, timestamp)
                    return VerifyResult(
                        accepted=False,
                        status="REPLAY_REJECTED",
                        matched_step=candidate_step,
                    )
                state.last_used_step = candidate_step
                state.failed_attempts = 0
                state.locked_until = 0
                return VerifyResult(
                    accepted=True,
                    status="OK",
                    matched_step=candidate_step,
                )

        self._record_failure(state, timestamp)
        if state.locked_until > timestamp:
            return VerifyResult(accepted=False, status="LOCKED_OUT")
        return VerifyResult(accepted=False, status="WRONG_CODE")

    def _record_failure(self, state: AccountTOTPState, timestamp: int) -> None:
        state.failed_attempts += 1
        if state.failed_attempts >= self.max_attempts:
            state.locked_until = timestamp + self.lockout_seconds
