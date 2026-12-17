#!/usr/bin/env python3
"""Authenticated symmetric envelope helper (CIENV1)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys

PREFIX = "CIENV1."
KDF_ITERATIONS = 200_000
SALT_LEN = 16
IV_LEN = 16
TAG_LEN = 32


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.strip().encode("utf-8"),
        salt,
        KDF_ITERATIONS,
        dklen=64,
    )
    return material[:32], material[32:]


def _aes_cbc(key: bytes, iv: bytes, data: bytes, decrypt: bool) -> bytes:
    args = [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-d" if decrypt else "-e",
        "-K",
        key.hex(),
        "-iv",
        iv.hex(),
    ]
    proc = subprocess.run(args, input=data, capture_output=True, check=False)
    if proc.returncode != 0:
        raise ValueError("cipher operation failed")
    return proc.stdout


def seal_bytes(plaintext: bytes, passphrase: str) -> str:
    if not passphrase or not passphrase.strip():
        raise ValueError("empty passphrase")
    salt = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    ciphertext = _aes_cbc(enc_key, iv, plaintext, decrypt=False)
    body = salt + iv + ciphertext
    tag = hmac.new(mac_key, b"CIENV1|" + body, hashlib.sha256).digest()
    return PREFIX + _b64e(body + tag)


def open_bytes(token: str, passphrase: str) -> bytes:
    if not passphrase or not passphrase.strip():
        raise ValueError("empty passphrase")
    if not isinstance(token, str) or not token.startswith(PREFIX):
        raise ValueError("invalid envelope prefix")
    raw = _b64d(token[len(PREFIX) :])
    min_len = SALT_LEN + IV_LEN + TAG_LEN + 1
    if len(raw) < min_len:
        raise ValueError("envelope too short")
    body = raw[:-TAG_LEN]
    tag = raw[-TAG_LEN:]
    salt = body[:SALT_LEN]
    iv = body[SALT_LEN : SALT_LEN + IV_LEN]
    ciphertext = body[SALT_LEN + IV_LEN :]
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected = hmac.new(mac_key, b"CIENV1|" + body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("envelope authentication failed")
    return _aes_cbc(enc_key, iv, ciphertext, decrypt=True)


def seal_json(payload: dict, passphrase: str) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return seal_bytes(raw, passphrase)


def open_json(token: str, passphrase: str) -> dict:
    raw = open_bytes(token, passphrase)
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("envelope payload must be an object")
    return obj


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    key = os.environ.get("DISPATCH_PAYLOAD_KEY", "").strip()
    if mode == "seal":
        sys.stdout.write(seal_bytes(sys.stdin.buffer.read(), key))
    elif mode == "open":
        sys.stdout.buffer.write(open_bytes(sys.stdin.read().strip(), key))
    else:
        sys.exit(2)
