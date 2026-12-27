#!/usr/bin/env python3
"""Independent Nomen v1 vectors using Python's stdlib and OpenSSL Ed25519.

Run from the repository root: python3 scripts/generate_vectors.py
The RFC 8032 test seed below is PUBLIC TEST MATERIAL, never a production key.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent.parent
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def generate():
    vectors = []
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        key = directory / "key.der"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + SEED)
        public = subprocess.check_output([
            "openssl", "pkey", "-inform", "DER", "-in", str(key), "-pubout", "-outform", "DER"
        ])[-32:]
        assert public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        cases = [
            ("binary-empty", b"", b"", 0, False, "empty", ""),
            ("binary", b"abc\x00\xff", bytes(range(16)), 0, False, "sample", "bin"),
            ("json-signed", b"Nomen test document\n", b'{"job":7}', 1, True, "report", "txt"),
        ]
        for label, content, payload, fmt, signed, human, extension in cases:
            header = struct.pack(">6BH", 1, 0, 1, int(signed), 0, fmt, len(payload)) + hashlib.sha256(content).digest()
            body = header + payload
            if signed:
                binding = struct.pack(">H", len(human)) + human.encode() + struct.pack(">H", len(extension)) + extension.encode()
                message = b"Nomen/v1/signature\0" + binding + body
                message_path = directory / "message.bin"
                message_path.write_bytes(message)
                signature = subprocess.check_output([
                    "openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER",
                    "-inkey", str(key), "-in", str(message_path)
                ])
                assert len(signature) == 64
                body += signature
            wire = body + struct.pack(">I", zlib.crc32(body))
            filename = human + "--nm1--" + b64(wire) + ("." + extension if extension else "")
            vectors.append(dict(label=label, content_hex=content.hex(), payload_hex=payload.hex(),
                                human=human, extension=extension, format=fmt, signed=signed,
                                envelope_hex=wire.hex(), filename=filename))
    return dict(generator="Python hashlib/zlib/struct/base64 + OpenSSL Ed25519",
                test_signing_seed_hex=SEED.hex(), test_public_key_hex=public.hex(), vectors=vectors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "tests/vectors.json"
    encoded = json.dumps(generate(), indent=2) + "\n"
    if args.check:
        if path.read_bytes() != encoded.encode():
            raise SystemExit("v1 fixtures changed")
    else:
        path.write_text(encoded)
