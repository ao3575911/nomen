# Nomen implementation guide

## Goal and scope

Build a local-first Rust CLI and open filename-envelope protocol. Never change file
contents. v0.1 includes bounded JSON/binary metadata, SHA-256 content binding, Ed25519
signatures, optional recipient encryption, safe rename/strip, inspection, and
adversarial tests. Current authorized work: stabilize/simulate the existing CLI first,
apply Prettier to supported text formats and rustfmt to Rust, then add explicit
reference mode and DID integration. Compression and automatic networking remain out of
scope. No telemetry.

## Working rules

- Update this file after each stage: decisions, validation and remaining work.
- Read docs/PROTOCOL.md and docs/SECURITY.md before altering trust or wire semantics.
- Never overwrite destinations; fail if atomic no-replace rename is unavailable.
- Bound reads and allocations; reject unknown/noncanonical encodings and algorithms.
- Use established crypto libraries and user-provided trusted public keys.
- Inspection is not verification. Unsigned hashes do not establish provenance.
- Keep metadata directories (.git/.agents/.codex/.aws) untouched.

## Current stage

Local v0.3.0 CLI upgrade complete (2026-12-16) and sibling native Rust TUI (`tui/`,
`nomen-tui` 0.1.0) added (2026-12-27) without altering the core CLI crate, wire
versions, fixtures or `dist/0.3.0/`. The core CLI passed 51 tests, 22 empty-PATH smoke
handoffs, 41 simulated edge-case runs, `rustfmt`, Prettier and strict Clippy. The TUI
passed 5 unit/integration/`TestBackend` tests, `rustfmt`, Prettier, strict Clippy and
release build (`tui/target/release/nomen-tui`, 1.6 MiB).

Use the absolute project binary or prepend `$PWD/target/release` to PATH for local
walkthroughs. A different application named `nomen` is installed in the user Cargo bin
directory. Keep it untouched.

Workspace initially empty, with no initialized Git history. Rust/Cargo 1.99.1 available.
Ownership repaired; files are in /home/krav/nomen. Note: `/tmp/nomen-cargo` was empty on
2026-12-27; offline builds/tests succeeded using the default Cargo cache at
`~/.cargo/registry/cache` with `--offline --locked`. Prettier is installed from the
local cache; run `npm run format` / `npm run format:check`. Its exact dependency and
integrity are pinned in package-lock.json. A clean offline npm install worked with the
default cache. Node is development-only; the CLI and TUI remain Rust executables.

## v2 wire decisions

- Marker --nm2--; header version 2; flag 0x01 means reference, 0x02 means Ed25519
  did:key.
- v2 requires at least one defined flag; unknown bits and unsigned DID envelopes fail.
- DID identity is 32 raw public-key bytes before the inline payload/reference digest.
- Reference address is exactly 32 SHA-256 bytes; referenced blob is explicit external
  data.
- Blob is metadata or HPKE ciphertext; maximum plaintext 1 MiB. Encryption overhead
  lives in the blob for reference mode, allowing signed+encrypted+DID names to fit.
- v2 signature/AAD/HPKE domains are separate from v1; identity is included in AAD.
- --did is a trusted identity pin on verify/extract; an embedded DID is never
  auto-trusted.
- Stores are explicitly selected local directories. Missing/corrupt blobs fail
  verification and extraction; inspect never fetches. A failed rename may leave a
  reusable orphan blob.

## Decisions

- Filename uses --nm1-- or --nm2-- between the human stem and base64url token. The full
  component with optional extension is at most 255 ASCII bytes.
- Exact base64url case must survive transport; padding is forbidden.
- Full SHA-256 digest in every envelope; CRC32 only detects accidental corruption.
- Ed25519 signatures cover the header, content digest, payload, human name and
  extension.
- Recipient encryption: RFC 9180 HPKE Base, X25519/HKDF-SHA256/ChaCha20-Poly1305.
- Encryption and signing keys are separate. Encryption alone authenticates no sender.
- Linux initial CLI target; other platforms fail safely for filesystem mutations.
- No silent truncation, reference-mode fallback or metadata compression.
- Metadata JSON preserves exact bytes (not JCS); applications own schema/duplicate-key
  policy.
- Mutations require an owned parent directory without group/other write permission.
- Same-user malicious concurrent writers and ACL-writable directories are outside the
  threat model.
- Keygen public/secret pair is not a transaction; recover public output with
  `public-key`.
- Signed verify/extract require --key or --did. Both pins and --require-signature reject
  unsigned input.
- Inspect is filename-only. Extract verifies contents/signatures before emitting any
  payload.

## CLI decisions for v0.3

- Preserve single-file defaults, raw extraction, explicit stores and signer pins. Plain
  stripping remains unchecked. Any check option on strip runs verification first.
- List and locate parse only filenames of regular directory entries. No recursion,
  implicit trust, blob access or automatic choice among duplicates. List at most 4096
  matches. Batch verification accepts up to 256 files with shared options and reports
  success only after every check passes.
- Metadata from a literal dash is bounded stdin. Use `./-` for a file named dash. Avoid
  `--data` for secrets. The budget comparison is size only, dry-run validates.
- Keygen prefix outputs retain existing preflight and no-replace publication. Public key
  recovery infers a typed secret when no explicit kind is supplied. Only senders can use
  `--include-did` to derive an embedded identity from a signing secret.

## Code map

- src/protocol.rs: filename rules, binary wire format, canonical decoding and budget.
- src/crypto.rs: Ed25519, HPKE, typed keys and OS randomness.
- src/filesystem.rs: Linux descriptor-relative operations, bounded reads, atomic output.
- src/did.rs and src/store.rs implement the offline DID profile and explicit references.
- src/cli.rs and src/cli/: command routing, discovery, embedding and budgets, key
  management and shared receiving checks.
- tui/: standalone `nomen-tui` crate (ratatui 0.30.2 + crossterm 0.29.0, zero unsafe)
  calling the `nomen` library directly with separate `Cargo.toml`/`Cargo.lock` so the
  core CLI's 83-dependency audit boundary and `dist/0.3.0/` remain untouched.
- tests/protocol.rs, tests/cli.rs: 51 tests; scripts/generate_vectors.py generates
  independent v1 fixtures with OpenSSL. scripts/generate_v2_vectors.py uses Python
  cryptography. The CLI has no Python dependency.
- README.md: build/use examples; docs/PROTOCOL.md and docs/SECURITY.md are
  authoritative.

## Follow-up scope and compatibility

- Independent protocol/security review, continued dependency advisory checks and
  structured fuzzing.
- Remote CI execution after the user initializes/connects a Git repository.
- Additional filesystem/platform validation before broadening platform claims.
- Reference and DID extensions use nm2. Preserve all v1 semantics and golden vectors.
- DID scope: offline Ed25519 did:key, explicit trusted DID pinning; never trust an
  embedded identity solely because it verifies its own signature.
- Reference scope: explicit local content-addressed external store, full SHA-256
  address, bounded blob reads, mandatory validation on retrieval, no implicit fetches.
- Optional compression remains future work.
- Keep v1 binary/name/authentication semantics stable; do not silently reinterpret IDs.

## Validation

2026-12-16, Linux x86-64, Rust 1.99.1. Both debug and release suites passed all 51
tests. The verified source package also passed all 51 tests. The cached Cargo Audit scan
found no issues for 83 dependencies against 1,651 advisories. Prettier 3.10.2, rustfmt,
strict Clippy and byte-exact independent vector checks passed. The empty-PATH simulation
made 22 successful handoffs including 1 MiB references and verified content and inode
preservation. The README walkthrough passed against the unpacked binary. Archive entries
use normalized ownership and modes independent of the build umask.

The binary, source crate and SHA256SUMS are under dist/0.3.0/. Both SHA-256 checks
passed. Run `python3 scripts/package.py` in a clean source tree with a populated cache
to rebuild. Existing distribution directories are protected. Cargo warns that no
repository/homepage/documentation URL was supplied. Do not invent release URLs. Registry
publication remains disabled. No remote CI, independent security review or sustained
fuzzing was performed. See docs/VALIDATION.md. No external publication or workspace Git
changes were requested or made.

2026-12-27 follow-up review and TUI build (Linux x86-64, Rust 1.99.1, default Cargo
cache offline): core `nomen` passed 51 tests, `scripts/smoke.py` (22 handoffs), strict
Clippy, `rustfmt`, Prettier and a 41-case CLI edge-case simulation. `tui/` (`nomen-tui`
0.1.0) passed 5 tests (end-to-end v1/v2 DID+encrypted+reference, mixed batch
verification, budget edge cases, key permission checks, terminal escape sanitization and
`TestBackend` rendering at 80×24 and 120×36), strict Clippy, `rustfmt`, Prettier and
release build (`tui/target/release/nomen-tui`, 1.6 MiB).
