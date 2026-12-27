# Nomen

Nomen attaches metadata to a file by renaming it. The file bytes stay unchanged.
Recipients can inspect the name, check the file's SHA-256 digest, verify an Ed25519
signature, and decrypt metadata with their own recipient key. All operations run
locally. There is no telemetry or automatic network access.

```text
report--nm1--<base64url-envelope>.pdf
report--nm2--<base64url-envelope>.pdf
```

**v0.3.0 is an experimental Linux release.** The protocol has not received independent
security review. Use an independently trusted public key or DID for provenance.
Inspection alone establishes no trust.

| Goal                             | Start here                                                      |
| -------------------------------- | --------------------------------------------------------------- |
| Check the size before renaming   | `nomen budget report.txt -m job.json`                           |
| Attach a small public tag        | `nomen embed report.txt --data '{"job":7}'`                     |
| Find a received file             | `nomen list inbox` then `file=$(nomen locate inbox/report.txt)` |
| See what the sender included     | `nomen inspect "$file"`                                         |
| Check a signed file              | `nomen verify "$file" --key signer.pub`                         |
| Save signed metadata             | `nomen extract "$file" --key signer.pub -o job.json`            |
| Preview restoring the plain name | `nomen strip "$file" --dry-run`                                 |

Run `nomen help COMMAND` for examples. For a first run, follow the
[handoff](#try-a-handoff) below.

## Install

With the Linux x86-64 archive and its accompanying checksums in the same directory,
verify the archive and try the binary. Obtain the checksum from a trusted source. The
packaged executable requires glibc 2.34 or newer and Linux atomic no-replace rename
support. It needs no Rust, Node, Python or companion process at runtime.

```bash
grep -F "  nomen-0.3.0-linux-x86_64.tar.gz" SHA256SUMS | sha256sum --check - || exit 1
tar -xzf nomen-0.3.0-linux-x86_64.tar.gz
export PATH="$PWD/nomen-0.3.0:$PATH"
nomen --version
```

To build from source, use Rust 1.99.1. The first build downloads Rust dependencies.
These commands select the local build for the current shell, even if another program is
already named `nomen`.

```bash
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
nomen --version  # nomen 0.3.0
```

## Try a handoff

Run these examples in order in one Bash session. Start with a sample in a private
directory. The `file` variable saves the new path so you never have to type the long
filename.

```bash
demo=$(mktemp -d)
cd "$demo" || exit 1
printf 'Example file\n' > report.txt
printf '{"job":7}' > metadata.json

nomen budget report.txt -m metadata.json
nomen embed report.txt metadata.json --dry-run --json
file=$(nomen embed report.txt --data '{"job":7}')
nomen list
nomen inspect "$file"
nomen verify "$file"
nomen extract "$file" -o recovered.json
cmp metadata.json recovered.json
nomen strip "$file" --verify
```

`report.txt` now has its plain name again. The example is unsigned. A matching digest
checks consistency only. Use the signing example below when the sender matters.

- **Choose one metadata source.** Give a file path, a short `--data` value, or `-` for
  stdin as in `printf '%s' '{"job":7}' | nomen embed report.txt -`. Stdin includes every
  byte through EOF, including a trailing newline. Use `./-` for a file named `-`. Shell
  history and process listings can expose `--data` even with encryption.
- **Keep the exact bytes.** JSON is the default. For arbitrary bytes use
  `--format binary`. Extraction adds no newline. Prefer `-o` for untrusted or binary
  data. Existing destinations are never overwritten.
- **Preview both renames.** `embed` and `strip` print an absolute path and accept
  `--dry-run` (`-n`) and `--json`. Previews reserve nothing. Each encrypted preview
  generates fresh randomness, so its name and any blob address will change. With
  `--name quarterly`, stripping restores `quarterly.txt`. The original stem is lost.
- **Check before stripping.** Plain `strip` skips verification and discards the
  envelope. `--verify` or any verification option enables the same checks as `verify`
  before renaming. Include `--decrypt` to authenticate encrypted metadata. Save metadata
  first if you need it later.

## Find a received file

`nomen list inbox` shows plain names and the claimed protection on each file.
`nomen locate inbox/report.txt` prints the absolute path of the single file that would
strip to `report.txt`. If multiple files match, use `nomen list inbox --json` and choose
the full path. Both commands examine one directory, skip symlinks, nonregular files and
malformed names, and leave file contents and stores unopened. Listings are sorted and
limited to 4,096 matches. Use `locate` for a specific name in a larger directory.
Neither command authenticates a file.

## Sign and verify

```bash
nomen keygen signer --kind signing
file=$(nomen embed report.txt metadata.json --sign signer.key)
nomen verify "$file" --key signer.pub
nomen extract "$file" --key signer.pub --output verified.json
nomen strip "$file" --key signer.pub
```

Exchange the public key through a trusted channel. Keep secret keys private. A signed
file requires a trusted `--key` or `--did` to verify or extract. Both options reject
unsigned input. `--require-signature` also rejects unsigned input and still requires a
trusted key for signed files. Unsigned digests only check consistency.

## Use an offline signing DID

```bash
did=$(nomen did from-key signer.pub)
nomen did resolve "$did"
file=$(nomen embed report.txt metadata.json --sign signer.key --include-did)
nomen inspect "$file"
nomen verify "$file" --did "$did"
nomen strip "$file" --did "$did"
```

A `did:key` identifies an Ed25519 public key. The signer can include it in a v2 filename
with `--include-did`. Use `--did "$did"` instead to require an exact match to the
signing secret. Recipients should pin a DID obtained independently. **Never use the DID
copied from an untrusted filename as the trust decision.** A trusted DID also works for
signed v1 files. Resolution produces a signature-only Multikey document offline. No
other DID methods, fragments, rotation, revocation checks or derived encryption keys are
supported.

## Send private metadata or larger payloads

```bash
nomen keygen recipient --kind recipient
mkdir -m 700 store
file=$(nomen embed report.txt metadata.json --reference --store store \
  --sign signer.key --did "$did" --encrypt recipient.pub)
nomen inspect "$file" --json
nomen verify "$file" --did "$did" --store store --decrypt recipient.key --json
nomen extract "$file" --did "$did" --store store --decrypt recipient.key -o private.json
cmp metadata.json private.json
nomen strip "$file" --did "$did" --store store --decrypt recipient.key
```

- Use `--encrypt recipient.pub` alone for small inline private metadata. Add
  `--sign signer.key` for sender authentication. Encryption alone authenticates no
  sender. File contents, names and hashes remain public.
- With `--reference --store DIR`, the filename carries the SHA-256 address of a local
  blob containing the metadata or its ciphertext. The directory must already exist. Send
  the renamed file **and** the matching `<64 lowercase hex digits>.nmb` from the store.
  Find the exact file in `embed --json` under `blob_path` or read `blob_name` from
  `inspect --json`. The recipient supplies their own store path. Missing or corrupt
  blobs fail verification and extraction. Inline files reject `--store`.
- Identical blobs can be shared. Stripping leaves them in place. A failed rename can
  leave an unused blob. Keep backups and check all references before deleting one.
- Keys are typed and unencrypted on disk. Generated files use mode 0600. Secret keys
  must be owned by you with no group or other permissions. Recover a public key with
  `nomen public-key signer.key -o another-signer.pub`. Add `--kind signing` to require
  that key type. For separate destinations use
  `nomen keygen --kind signing --secret alice.key --public alice.pub`. Generation saves
  the secret first. If publishing the public key fails, recover it from the saved
  secret.

## Fit the filename

The complete component must fit in 255 ASCII bytes. The CLI never truncates metadata or
switches to a store automatically.

| Mode for report.txt                                | Maximum plaintext bytes |
| -------------------------------------------------- | ----------------------: |
| Inline                                             |                     134 |
| Signed                                             |                      70 |
| Encrypted                                          |                      86 |
| Signed and encrypted                               |                      22 |
| Signed with embedded DID                           |                      38 |
| Reference, including signed and encrypted with DID |               1,048,576 |

An embedded DID plus encryption always requires reference mode. A signed reference with
a DID needs 237 bytes before the human name and extension. Check a proposed name before
embedding.

```bash
nomen budget report.txt --signed --encrypted -m metadata.json --json
nomen budget --name report --extension txt --signed --did --encrypted --reference
```

The CLI uses the last extension. Use a short ASCII stem beginning with a letter or
digit. Preserve token case exactly. Mutations require an owned parent directory without
group or other write access. File paths and resolved parents must be UTF-8. Symlinks at
file entries, nonregular files, unsafe names and nested envelopes are refused. Stop
writers before use.

## Automation

- `budget FILE -m PATH --json` reports `fits`, `remaining_bytes` and `over_by_bytes`. A
  size comparison succeeds even when `fits` is false. It checks size only. Use
  `embed --dry-run --json` for input validation, `filename_bytes`, `payload_bytes`,
  `max_payload_bytes`, `remaining_bytes` and `blob_path`.
- `keygen --json` reports output paths, kind and the signing DID when applicable. It
  omits private key material. Treat paths and resulting filenames as sensitive.
- `inspect --json` reads only the filename. Verification is always `not-checked`. Clear
  inline JSON is an exact string in `payload.data`. Binary data uses base64url.
  Encrypted and external payloads yield `payload: null`. External size is unknown
  (`payload_bytes: null`). Treat `signer_did` and `reference` as unverified claims.
- `verify --json` reports content, signature, encryption and reference status.
  `encryption: not-checked` means no recipient key was supplied. A valid reference
  confirms the stored blob hash even when ciphertext was not decrypted.
- Pass up to 256 files to `verify` with the same options. For example,
  `nomen verify "$first" "$second" --key signer.pub --json` returns an array in input
  order. A single file yields one object. Any failure stops the batch with no success
  report. A store option requires reference files throughout the batch.
- `strip --json` includes a `verification` report when checks ran, otherwise `null`.
- `extract --json` returns a verification report and a `payload` using the same
  encodings as inspection, including for decrypted data. Use this instead of `-o` only
  when your consumer can handle plaintext safely.
- `extract` verifies before releasing metadata. Encrypted extraction requires
  `--decrypt`. Success exits 0, runtime errors exit 1 and argument errors exit 2.

See the [wire protocol](docs/PROTOCOL.md), [security boundaries](docs/SECURITY.md) and
[validation record](docs/VALIDATION.md).

## Development

From the full workspace, use `npm ci --ignore-scripts` and `npm run format:check` for
Prettier. To reproduce the independent vectors, install OpenSSL and
`python3 -m pip install -r requirements-dev.txt` in a virtual environment.

```bash
cargo fmt --all --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
python3 scripts/generate_vectors.py --check
python3 scripts/generate_v2_vectors.py --check
cargo build --release --locked
python3 scripts/smoke.py target/release/nomen
cargo package --locked
```

License [MIT](LICENSE).
