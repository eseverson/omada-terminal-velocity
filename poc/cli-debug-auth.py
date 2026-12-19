#!/usr/bin/env python3
"""Answer the TL-SG2210MP v1 (fw 1.0.9) `debug shell authorized` challenge.

The switch prints `Authorized code: <32 hex>` = RSA_public_encrypt(buf, RSA_NO_PADDING)
with the 128-bit key in /tplink/exe/data/verify_pub.key; buf holds 6 lowercase letters.
The modulus factors instantly, so decrypt with the derived private exponent.
Usage: cli-debug-auth.py <authorized-code-hex>
"""
import sys

N = 0xCB0568DA548CB0CB4532D6438E10D5A7
P, Q = 15976766420956698167, 16890862905973195793
E = 65537
assert P * Q == N
D = pow(E, -1, (P - 1) * (Q - 1))


def answer(code_hex: str) -> tuple[bytes, str]:
    c = int(code_hex.strip(), 16)
    m = pow(c, D, N)
    raw = m.to_bytes(16, "big")
    letters = "".join(chr(b) for b in raw if 0x61 <= b <= 0x7A)
    return raw, letters


if __name__ == "__main__":
    raw, letters = answer(sys.argv[1])
    print("plaintext bytes:", raw.hex())
    print("answer:", letters)
