# Security model and limitations

Nomen v0.3 is an experimental implementation, not an audited security product. Core
operations are entirely local. There is no telemetry, server, key discovery, remote
retrieval or automatic trust store. DID expansion is local.

## What is protected

Full SHA-256 detects content changes relative to the envelope. Ed25519 verifies the
entire envelope and visible filename against a supplied key. RFC 9180 HPKE protects
metadata for one recipient and authenticates the visible name/header as associated data.
Crypto uses maintained Rust libraries rather than custom primitives:
[ed25519-dalek](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/) with strict
verification and [hpke](https://docs.rs/hpke/0.15.3/hpke/), with only the required
X25519, HKDF-SHA256 and ChaCha20Poly1305 features enabled.

These properties do not prove a claim is true, a signer is authorized, or a file is safe
to open. Unsigned envelopes can be completely replaced by an attacker, including their
digests and CRC. Require an independently trusted signing key for provenance. Either
`--key` or `--did` implies a required signature; `--require-signature` rejects unsigned
input even before a key is supplied. Encryption alone gives no sender identity. Labels
such as confidential or expired never enforce access or expiry.

Filenames, hashes, names, algorithms and lengths remain visible to directory listings,
backups, logs and sync services. A public content hash can reveal a known file.
Encrypting metadata does not encrypt file contents or prevent copying. Loss of the
filename loses the metadata. Filename modifications break signatures and/or decryption.
Directory moves preserve authentication. There is no revocation or trusted time support.
Recipient key compromise can reveal archived ciphertext.

## Identities and external metadata

An embedded DID is a public, linkable key claim. An attacker can replace the file and
sign a new envelope with their own key. Pin a signer independently, even when inspection
shows a familiar name. The CLI compares the embedded identity to the pin and verifies
the signature. A DID document proves no ownership or authorization. Use a separate
X25519 recipient key.

References trade portability for capacity. Keep the blob alongside your backups and
transfer it explicitly with the file. A signed address binds the blob to the file and
visible name. Without a signature the address can be replaced. Even with a verified
address, ciphertext is only authenticated with `--decrypt`. Plaintext addresses disclose
equality and can allow guessing small metadata values. Use a private store, especially
for sensitive unencrypted data. Existing matching files retain their original
permissions. A missing blob prevents verification and extraction. A rename failure may
leave metadata in the store, and stripping does not erase it. Do not automatically
delete shared objects.

## Filesystem contract

The v0.3 CLI targets Linux and requires UTF-8 file paths, including resolved parent
paths, so printed/JSON output can represent destinations before mutation. Mutations use
descriptor-relative `renameat2` with `RENAME_NOREPLACE`, through safe Rust bindings in
rustix. If the kernel/filesystem does not support it, operations fail with no overwrite
fallback. Source files are opened using `O_NOFOLLOW|O_NONBLOCK` and must be regular
files; symlinks, FIFOs, devices and directories are refused. Reads are bounded for
payloads and keys; content hashing streams through a 64 KiB buffer.

Mutations require the immediate parent directory to be owned by the current user and
lack group/other write permissions. This excludes shared writable directories (including
`/tmp` itself; create a private subdirectory). Parent paths are resolved and directory
handles retained, reducing ancestor-renaming races. Source inode, device, length, mtime
and ctime are checked around operations to detect replacement or concurrent edits. File
bytes, inode, mode and hard links are preserved by rename; normal read/rename effects on
access/change/directory timestamps are possible.

**Threat boundary:** trusted local account, trusted path ancestors, kernel and
filesystem. Concurrent malicious processes under the same UID, root, ACL grants that
bypass the simple mode checks, unusual/network filesystems and writers using existing
descriptors or hard links are outside this boundary. Metadata checks detect ordinary
races but do not make an immutable snapshot or lock out all writers. Stop writers while
embedding/verifying; do not use shared ACL-writable directories. Integrity verification
is a statement about bytes observed during that operation.

Outputs are staged in randomly named mode-0600 files, synced, then atomically published
without replacing existing entries. Rename and output durability are best-effort after
successful publication; a directory-sync failure is reported as a warning because the
mutation already happened. A crash may leave a private temporary output file; there is
no crash-proof multi-file transaction. Keygen saves the secret before the public file;
if public publication fails, the secret is retained and `public-key` can recover its
public counterpart.

## Keys and untrusted input

Secret keys must be regular non-symlink files owned by the invoking user with no
group/other permission bits (normally 0600). Generated keys are unencrypted on disk. Use
OS permissions and an encrypted disk as needed. Key files are not SSH/PEM files; the
typed format prevents confusing signing and encryption keys. Sensitive buffers use
best-effort zeroization; no guarantee is made about swap, core dumps, compiler copies or
privileged memory inspection. OS randomness seeds fresh ephemeral keys.

Decoders bound the filename and binary envelope before allocation/crypto and reject
unknown fields, length inconsistencies, CRC errors and noncanonical base64url. Human
inspection escapes JSON text and encodes binary data to avoid terminal escape injection.
`extract` intentionally emits raw bytes; redirect untrusted binary output to a file.
Inspection never decrypts or marks claims verified. Discovery reads directory entries
only. Checked stripping performs verification first. Ordinary stripping has no
authentication requirement and can discard the only copy of inline metadata.

Literal `--data` values can appear in process listings and shell history. Use a private
file or a trusted stdin pipe for sensitive metadata. Stdin reads stop at the active
budget plus one byte. Unlike regular files, a pipe has no stable size or inode check.
Keep JSON reports private. Paths may contain clear metadata, and `extract --json` can
include decrypted plaintext.

JSON is preserved exactly, including duplicate keys and whitespace. Applications must
validate their claim schema, duplicate-key interpretation, expirations and authorization
policy after cryptographic verification. No arbitrary commands, URLs, files or network
endpoints are executed or fetched from embedded metadata.

## Release gates

Run formatting, strict clippy, conformance/adversarial tests and release build. Keep
dependency advisory scans current. Before a stable release, add independent
cryptographic/protocol review, structured fuzzing and validation on each advertised
filesystem and operating system. The current platform scope must not be described as
universal.
