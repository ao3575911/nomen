#!/usr/bin/env python3
"""Independent v2/DID/reference and RFC 9180 HPKE interoperability vectors.

Uses Python cryptography for Ed25519/X25519/ChaCha20-Poly1305 and stdlib HKDF.
All fixed private keys are PUBLIC TEST MATERIAL. Never use them in production.
"""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import struct
import argparse
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import zlib

ROOT = Path(__file__).resolve().parent.parent
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RECIPIENT = bytes(range(32))
EPHEMERAL = bytes(range(32, 64))


def base58(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number, result = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        result = alphabet[digit] + result
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + result


def hkdf_expand(prk, info, length):
    output = block = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha256")
        output += block
    return output[:length]


def labeled_extract(suite, salt, label, ikm):
    return hmac.digest(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, "sha256")


def labeled_expand(suite, prk, label, info, length):
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def hpke_seal(plaintext, info, aad):
    recipient = x25519.X25519PrivateKey.from_private_bytes(RECIPIENT)
    ephemeral = x25519.X25519PrivateKey.from_private_bytes(EPHEMERAL)
    enc = ephemeral.public_key().public_bytes_raw()
    dh = ephemeral.exchange(recipient.public_key())
    kem_suite = b"KEM\x00\x20"
    eae_prk = labeled_extract(kem_suite, b"", b"eae_prk", dh)
    shared = labeled_expand(kem_suite, eae_prk, b"shared_secret", enc + recipient.public_key().public_bytes_raw(), 32)
    suite = b"HPKE\x00\x20\x00\x01\x00\x03"
    context = b"\x00" + labeled_extract(suite, b"", b"psk_id_hash", b"") + labeled_extract(suite, b"", b"info_hash", info)
    secret = labeled_extract(suite, shared, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", context, 32)
    nonce = labeled_expand(suite, secret, b"base_nonce", context, 12)
    return enc + ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def generate():
    signing = ed25519.Ed25519PrivateKey.from_private_bytes(SEED)
    public = signing.public_key().public_bytes_raw()
    identifier = "did:key:z" + base58(b"\xed\x01" + public)
    content = b"Nomen interoperability file\n"
    vectors = []
    for version, identity, reference, signed, encrypted in [
        (1, False, False, False, True), (1, False, False, True, True),
        (2, True, False, True, False), (2, False, True, False, False),
        (2, False, True, True, False), (2, True, True, True, False),
        (2, False, True, False, True), (2, True, True, True, True),
    ]:
        human, extension = "report", "txt"
        payload = b'{"job":7}' if not reference else json.dumps({"notes": "external context " * 32}, separators=(",", ":")).encode()
        flags = int(reference) | int(identity) * 2
        identity_bytes = public if identity else b""
        length = len(identity_bytes) + (32 if reference else len(payload) + 48 * encrypted)
        header = struct.pack(">6BH", version, flags, 1, int(signed), int(encrypted), 1, length) + hashlib.sha256(content).digest()
        binding = struct.pack(">H", len(human)) + human.encode() + struct.pack(">H", len(extension)) + extension.encode()
        prefix = f"Nomen/v{version}/".encode()
        blob = hpke_seal(payload, prefix + (b"reference\0" if reference else b"recipient\0"), prefix + b"aad\0" + binding + header + identity_bytes) if encrypted else payload
        body = header + identity_bytes + (hashlib.sha256(blob).digest() if reference else blob)
        if signed:
            body += signing.sign(prefix + b"signature\0" + binding + body)
        wire = body + struct.pack(">I", zlib.crc32(body))
        token = base64.urlsafe_b64encode(wire).decode().rstrip("=")
        filename = f"{human}--nm{version}--{token}.{extension}"
        assert len(filename) <= 255
        vectors.append(dict(version=version, did=identity, reference=reference, signed=signed, encrypted=encrypted,
                            human=human, extension=extension, content_hex=content.hex(), payload_hex=payload.hex(),
                            envelope_hex=wire.hex(), blob_hex=blob.hex() if reference else None, filename=filename))
    return dict(generator="Independent Python cryptography + RFC 9180 labeled HKDF + stdlib encoding",
                test_signing_seed_hex=SEED.hex(), test_recipient_secret_hex=RECIPIENT.hex(),
                test_public_key_hex=public.hex(), did=identifier, vectors=vectors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "tests/vectors-v2.json"
    encoded = json.dumps(generate(), indent=2) + "\n"
    if args.check:
        if path.read_bytes() != encoded.encode():
            raise SystemExit("v2 fixtures changed")
    else:
        path.write_text(encoded)
