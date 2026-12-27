# Nomen 0.3.0 validation

Local Linux x86-64 release checks on 2026-12-16 used Rust and Cargo 1.99.1 with
Cargo.lock, Prettier 3.10.2 and the OpenSSL and Python fixture generators. The Rust
builds and tests run offline with a populated dependency cache.

| Check                                                          | Result                                                                         |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| rustfmt, Prettier, Clippy for all targets with warnings denied | Passed                                                                         |
| Debug and optimized Rust tests                                 | 34 CLI/filesystem and 17 protocol/crypto tests passed in each profile          |
| Independent v1 and v2 vectors                                  | Both sets reproduced byte for byte                                             |
| Cargo Audit 0.23.0                                             | No findings for 83 locked dependencies against 1,651 cached RustSec advisories |
| Optimized CLI with empty PATH                                  | 22 complete handoffs passed                                                    |

## Coverage

The suite exercises 10,000 deterministic malformed inputs, single-bit v2 mutations with
recomputed checksums, bad lengths and algorithms, noncanonical encodings, signing and
encryption keys, DID pins, downgrade rejection and HPKE authentication. Independent
fixtures use public test keys. Never use those keys for real data.

Filesystem checks cover file identity, collisions, symlinks, FIFOs, permissions,
restrictive umasks, concurrent publishers, ambiguous paths and source changes. Store
tests include missing, corrupt, oversized and symlinked blobs, deduplication, dry runs,
moves and stripping. Failure cases check for unintended output.

CLI tests exercise command help, exclusive options, size comparisons, bounded stdin,
literal dash paths, keypair preflight, ambiguous names, control characters and batch
verification. Checked stripping and JSON extraction share the same verification steps.
Both paths reject missing trust inputs and fail closed on invalid data.

`scripts/smoke.py` uses fresh keys and a 1 MiB source file. It crosses JSON and binary
payloads with unsigned, signed and DID-bound signing, encryption on or off and inline or
external storage. It tests every feasible mode at its exact limit, rejects one byte
over, and checks both impossible inline DID/encryption combinations. Every successful
handoff preserves file bytes and inode. Reference metadata reaches 1 MiB before HPKE
overhead. Each handoff also exercises discovery by plain name, exact capacity previews,
both raw and JSON extraction, and verification before stripping. Run the script against
a built or unpacked executable.

## Local packaging

Run the [development checks](../README.md#development), including the release build.
Also run `cargo test --release --locked` and `cargo audit`. On Linux x86-64, use
`cargo fetch --locked` to populate the cache, then `python3 scripts/package.py` from the
source tree. It verifies the Cargo package, smoke-tests the staged binary, includes
third-party license texts and writes the following files under `dist/0.3.0/`. It refuses
to overwrite that directory.

- `nomen-0.3.0-linux-x86_64.tar.gz` contains the binary, docs and licenses.
- `nomen-0.3.0.crate` contains Rust source, lockfile, tests, fixtures and scripts.
- `SHA256SUMS` covers both artifacts. Run `sha256sum --check SHA256SUMS` there.

These are local, unsigned artifacts. Cargo registry publication remains disabled. The
binary links the platform C runtime and libgcc. The local tests cover this host only.
Remote CI, independent protocol and cryptographic review, a sustained fuzzing campaign
and broader platform validation remain outstanding. A dependency scan cannot establish
security. See the [security model](SECURITY.md).
