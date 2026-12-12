#!/usr/bin/env python3
"""Print the current TOTP code for a base32 secret: standalone, stdlib only.

It exists so the orchestrator can compute a code on its own machine during a gate run without
importing ``stackhull``. The secret is read from stdin and never echoed.

    printf '%s' "$SECRET" | python3 tests/gate/totp_code.py
    printf '%s' "$SECRET" | python3 tests/gate/totp_code.py --at 1234567890

RFC 6238 over RFC 4226: HMAC-SHA1, 6 digits, a 30-second step, T0 = 0.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import sys
import time

STEP, DIGITS = 30, 6


def decode(secret: str) -> bytes:
    """Decode the base32 secret, tolerating spaces, lower case and missing padding."""
    text = "".join(secret.split()).upper().rstrip("=")
    return base64.b32decode(text + "=" * (-len(text) % 8))


def code_for(secret: str, step: int) -> str:
    """Return the 6-digit code of one step (RFC 4226 section 5.3, dynamic truncation)."""
    mac = hmac.new(decode(secret), int(step).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFF_FFFF
    return f"{value % 10 ** DIGITS:0{DIGITS}d}"


def main(argv: list[str]) -> int:
    """Print one code; ``--at`` pins the unix time the step is taken from."""
    moment = time.time()
    if len(argv) == 2 and argv[0] == "--at":
        try:
            moment = float(argv[1])
        except ValueError:
            print("usage: totp_code.py [--at <unix-seconds>]", file=sys.stderr)
            return 2
    elif argv:
        print("usage: totp_code.py [--at <unix-seconds>]", file=sys.stderr)
        return 2
    secret = sys.stdin.read().strip()
    if not secret:
        print("no secret on stdin", file=sys.stderr)
        return 2
    try:
        print(code_for(secret, int(moment) // STEP))
    except ValueError:
        print("the secret is not base32", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
