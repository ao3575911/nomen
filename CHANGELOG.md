# Changelog

## 0.3.0 — 2026-12-16

Experimental Linux CLI update. The nm1 and nm2 formats and typed keys are unchanged.

- Added `list` and `locate` for finding files by their plain names without reading file
  contents.
- Added metadata from `--data` and bounded stdin (`-`). Use `./-` to name a literal dash
  file.
- Added `budget FILE -m PATH`, size comparisons, blob paths and more informative
  previews.
- Added prefix-based keypair creation, JSON key reports, public key type detection and
  `embed --include-did`.
- Added batch verification, `extract --json` and opt-in checks before stripping.
- Updated help, examples, errors and human reports. Existing single-file JSON reports
  gain fields.

## 0.2.0 — 2026-12-16

Experimental Linux release draft.

- Added offline Ed25519 `did:key` creation, document expansion and trusted signer pins.
- Added explicit local SHA-256 references for up to 1 MiB of plaintext metadata,
  including signed and encrypted handoffs.
- Added nm2 envelopes, independent interoperability fixtures and release simulations.
  Existing nm1 filenames and key files retain their original encoding.
- Hardened path handling, dry runs, bounded reads, key publication and private output
  permissions. Inspection now reports the mode, reference and unverified signer DID.
- Added locked Prettier tooling and CI checks for both vector sets and packaging.

## 0.1.0 — 2026-12-15

Initial experimental Linux implementation.

- Canonical v1 filename envelopes with bounded JSON/binary payloads and CRC32.
- Full SHA-256 content binding, strict Ed25519 signatures and HPKE recipient encryption.
- Name/extension authentication, typed key generation and public-key recovery.
- Embed, inspect, verify, extract, strip, budget and JSON CLI output.
- Atomic no-replace renames/publication, private key/output permissions and dry runs.
- Protocol specification, explicit security boundaries, independent conformance vectors
  and adversarial/integration tests.

Reference mode, DID integration, compression and non-Linux CLI operations remain future
work. This release has not received independent security review.
