# Nomen filename protocols v1 and v2 (draft)

CLI v0.3.0 implements both draft versions. Independent security review remains pending.
“MUST” and “MUST NOT” below are interoperability requirements. No network is used.

The first sections specify v1. The [v2 extensions](#v2-extensions) change only the
marker, version, flags, stored body, budgets and authentication inputs described there.
A v2 implementation must continue to decode v1 without reinterpretation.

## Filename grammar and limits

`<human>--nm1--<token>[.<extension>]`

The complete filename component MUST be at most 255 ASCII bytes. `human` begins with an
ASCII alphanumeric character, followed by ASCII alphanumerics, `-`, `_`, or `.`. It MUST
NOT end in `.`, contain `..` or `--nm`, or have a first dot-separated segment equal
(case-insensitively) to `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, or `LPT1`–`LPT9`.
Extensions are optional; when present they contain one or more nonempty ASCII
alphanumeric segments separated by dots. These deliberately strict rules exclude path
separators, whitespace, control characters and Unicode ambiguity.

`token` is RFC 4648 base64url of the envelope, **without padding**, with zero unused
trailing bits. Case MUST be preserved. Parse at the first `--nm1--`, then the first dot
after it. A token itself can contain a marker-like substring; do not split it again.
There is no empty trailing extension delimiter. Unknown markers fail.

Most common filesystems accept these components, but arbitrary filesystems, sync
services and applications may impose stricter limits. Implementations MUST fail on
filesystem errors, never truncate, overwrite, or silently store externally.
Case-insensitive filesystems can treat distinct base64url names as collisions; atomic
no-replace operations MUST reject such collisions.

## Binary envelope

All integers are unsigned, big-endian. Maximum decoded envelope size: 185 bytes. No
optional unlisted fields, trailing bytes or alternate representations are valid.

| Offset |   Bytes | Meaning                                                      |
| ------ | ------: | ------------------------------------------------------------ |
| 0      |       1 | Version, exactly `1`                                         |
| 1      |       1 | Reserved flags, exactly `0`                                  |
| 2      |       1 | Digest algorithm, `1` = full SHA-256                         |
| 3      |       1 | Signature algorithm, `0` = absent, `1` = Ed25519             |
| 4      |       1 | Encryption suite, `0` = plaintext, `1` = HPKE suite below    |
| 5      |       1 | Payload format, `0` = binary, `1` = UTF-8 JSON               |
| 6      |       2 | Length `L` of stored payload (including encryption overhead) |
| 8      |      32 | SHA-256 digest of exact file contents                        |
| 40     |       L | Stored payload                                               |
| 40+L   | 0 or 64 | Ed25519 signature, according to byte 3                       |
| end−4  |       4 | CRC-32/ISO-HDLC of all preceding envelope bytes              |

Unknown flags, algorithms and formats MUST be rejected. CRC uses the standard reflected
polynomial 0xedb88320, initial/final XOR 0xffffffff (the algorithm used by Python
`zlib.crc32`). CRC detects accidental corruption; it provides no security. The SHA-256
digest serves as the content identity. No separate ID consumes space.

JSON is valid UTF-8 JSON with its **exact original bytes preserved**. It is not JSON
canonicalization: whitespace, number spellings, key order and duplicate keys are not
normalized. The envelope itself has one canonical binary encoding. JSON applications
must define their own claim schema and duplicate-key policy. Inspect returns JSON
payload text as a string to avoid silently changing its interpretation. Plaintext JSON
MUST be validated on decode; encrypted JSON after successful decryption. Binary payloads
may be empty or contain arbitrary bytes. JSON is bounded to the same tiny payload
budget; implementations may additionally bound JSON nesting.

## Name binding and Ed25519

Define `B = u16be(len(human)) || human || u16be(len(extension)) || extension`, using
ASCII bytes and omitting the dot before an extension. The directory is excluded, so
moving an intact filename between directories does not invalidate authentication.

The Ed25519 message is:

`ASCII("Nomen/v1/signature") || 00 || B || header[0..40] || stored_payload`

Use ordinary Ed25519 (not Ed25519ph). Verify strictly, rejecting weak/small-order keys
and noncanonical signatures. The signature and CRC are excluded from the message. All
algorithm IDs, the content digest, metadata, human name, and extension are covered.
Signed encrypted envelopes sign ciphertext (encrypt then sign).

No public key or key identifier is carried in the envelope. A recipient supplies a
public key via a trusted channel. A valid signature proves control of that key, not a
person's identity, authority, claim truth, timestamp, or revocation status. Consumers
that require provenance MUST require a signature independently of the untrusted
filename. Otherwise an attacker could replace it with an unsigned envelope.

## Recipient encryption

Suite `1` is RFC 9180 HPKE Base mode with:

- KEM `0x0020`: DHKEM(X25519, HKDF-SHA256).
- KDF `0x0001`: HKDF-SHA256.
- AEAD `0x0003`: ChaCha20Poly1305.
- `info = ASCII("Nomen/v1/recipient") || 00`.
- `aad = ASCII("Nomen/v1/aad") || 00 || B || header[0..40]`.

Use a fresh sender context and one seal operation (sequence zero) per envelope. Stored
payload is `enc[32] || ciphertext || tag[16]`; HPKE derives its nonce, so no nonce field
is stored. Header length includes all 48 overhead bytes. Refuse invalid/low-order
recipient keys via the HPKE implementation. On any decryption failure, release no
plaintext. The visible name, algorithm fields and digest are authenticated by AEAD;
adding/removing a signature flag also invalidates AEAD.

HPKE Base does **not** authenticate a sender: anyone with the recipient public key can
encrypt new claims. Use the separate Ed25519 signature when provenance matters. The
digest, names, algorithms, encrypted length, and signature presence remain public.
Recipient compromise can expose captured past metadata. AAD is not encrypted.

## Exact payload budget

Let `C = 255 − len(human) − 7 − (0 if no extension else 1+len(extension))`. Maximum
plaintext bytes are `floor(3*C/4) − 44 − 64*S − 48*E`, where `S` and `E` are 1 when
signing/encryption are enabled. A negative result means even an empty payload cannot
fit. No truncation is permitted. For `report` and `pdf`:

| Mode                          | Maximum plaintext bytes |
| ----------------------------- | ----------------------: |
| Portable, with content digest |                     134 |
| Signed                        |                      70 |
| Encrypted                     |                      86 |
| Signed and encrypted          |                      22 |

Use `nomen budget` for exact values. JSON whitespace consumes this budget. Compression,
references, DID fields, multi-recipient encryption, expiry semantics, and automatic
workflow enforcement are not defined in v1.

## V2 extensions

Parse the first `--nm` sequence in a component. Only `--nm1--` and `--nm2--` are
defined. The marker version MUST equal header byte 0. A v2 header uses version 2 and one
or both of these flags in byte 1. Zero flags and unknown bits MUST fail.

| Bit  | Meaning              | Stored bytes                               |
| ---- | -------------------- | ------------------------------------------ |
| 0x01 | External reference   | 32-byte SHA-256 of the exact external blob |
| 0x02 | Embedded signing DID | 32-byte raw Ed25519 public key             |

The v1 header offsets, algorithm IDs, digest of the file, optional 64-byte signature and
final CRC are unchanged. The body starting at offset 40 is `I || P`. Header bytes 6–7
encode the total length of this body, excluding signature and CRC.

- `I` is empty unless bit 0x02 is set. When present, it contains the signing public key.
  The signature algorithm MUST be Ed25519. Reject malformed, noncanonical and
  small-order keys. The embedded key MUST match the trusted verification key.
- Without bit 0x01, `P` contains the inline stored payload. With bit 0x01,
  `P = SHA256(blob)` and the body length MUST be exactly 32 or 64 bytes according to the
  presence of `I`. No locator, path, length or other bytes follow the address.
- Plaintext blobs are the exact metadata bytes, up to 1,048,576 bytes. Encrypted blobs
  are `enc[32] || ciphertext || tag[16]`, length 48 through 1,048,624 inclusive. JSON
  validation applies to plaintext, including after decryption.
- The v1 budget formula deducts an additional 32 bytes for a DID. For references replace
  the variable inline payload and HPKE overhead with a fixed 32-byte address. The name
  still MUST fit. Inline encrypted DID envelopes cannot fit even with empty metadata. Do
  not fall back to reference mode.

### Authentication inputs

Use the v1 name binding `B` and algorithm suites. The exact v2 byte sequences are

```text
signed message = ASCII("Nomen/v2/signature") || 00 || B || header[0..40] || I || P
aad            = ASCII("Nomen/v2/aad")       || 00 || B || header[0..40] || I
reference info = ASCII("Nomen/v2/reference") || 00
```

Here `00` denotes one zero byte. Encrypt the metadata with the final header and identity
before computing the reference address. The digest of the ciphertext is thus covered by
the signature. The address is excluded from AAD. Never reuse v1 domain strings for v2.

### Offline DID profile

The [did:key method](https://w3c-ccg.github.io/did-key-spec/) profile accepts only
`did:key:z` followed by canonical base58btc of `ed 01 || Ed25519PublicKey[32]`. The two
prefix bytes are the unsigned varint for multicodec 0xed. Require an exact round trip.
Reject fragments, paths, queries, other methods and other codecs. `did resolve` expands
a signature-only Multikey document with method ID `<did>#<multibase>`. It does not
derive an encryption key or fetch contexts. An independently pinned DID can identify the
verifying key for either version, including envelopes with no embedded identity.

### Reference storage

The CLI maps the address to `<lowercase hex SHA-256>.nmb` under an explicitly selected
local directory. Only regular, non-symlink objects are read. Check the mode-specific
length and full SHA-256 before use. Reject missing or mismatched objects. Do not fetch
anything during inspection or plain stripping. When explicitly requested, verification
runs before stripping. An existing object can be reused only when its bytes match
exactly. Publication precedes rename and does not replace an existing object. Stripping
never deletes a blob.

## Verification and extraction contract

Inspection decodes syntax and CRC only, without reading contents or trusting claims.
Verification recomputes full SHA-256 and, when signed, requires and verifies an explicit
trusted public key or trusted signing DID. Supplying either or `--require-signature`
rejects unsigned input. References also require a validated blob, even when the
recipient secret is unavailable. A digest match on an unsigned envelope provides
consistency only. Encrypted data is authenticated only when a recipient key is supplied;
otherwise report encryption as `not-checked`, never valid. Extraction first verifies
content and required signatures, then decrypts if necessary, then emits exact payload
bytes.

## Key files

One ASCII line: `nomen-<kind>-v1:<base64url-32-byte-key>` with an optional single LF.
Kinds: `ed25519-secret`, `ed25519-public`, `x25519-secret`, `x25519-public`. Ed25519
secret material is its 32-byte seed. X25519 keys use HPKE serialization. Wrong kinds,
extra whitespace, padding, malformed encodings and wrong lengths fail. Trust is never
inferred from the filename or resolved over the network.

## Conformance

See `tests/vectors.json` and `tests/vectors-v2.json`, independently generated by
`scripts/generate_vectors.py` and `scripts/generate_v2_vectors.py`. The second fixture
also exercises HPKE for v1. Rust tests check byte-for-byte reproduction and signature
verification, malformed inputs, downgrade attempts and limits.

Primitive references: [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648),
[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), and
[RFC 9180](https://www.rfc-editor.org/rfc/rfc9180).
