//! Explicit external storage. No URLs, automatic discovery, or network requests.
use crate::{
    crypto::validate_reference,
    filesystem::{Source, hex, new_output_path, private_directory, write_new},
    protocol::{ENCRYPTION_OVERHEAD, Envelope, MAX_REFERENCE_PAYLOAD},
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub fn blob_path(store: &Path, digest: &[u8; 32]) -> PathBuf {
    store.join(format!("{}.nmb", hex(digest)))
}

pub fn publish(store: &Path, digest: &[u8; 32], bytes: &[u8]) -> Result<()> {
    publish_or_check(store, digest, bytes, false)
}

/// Dry runs check existing objects with the same rules as real writes.
pub fn publish_or_check(
    store: &Path,
    digest: &[u8; 32],
    bytes: &[u8],
    dry_run: bool,
) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_REFERENCE_PAYLOAD + ENCRYPTION_OVERHEAD,
        "reference blob exceeds limit"
    );
    ensure!(
        <[u8; 32]>::from(Sha256::digest(bytes)) == *digest,
        "reference digest does not match blob"
    );
    let store = private_directory(store)?;
    let path = blob_path(&store, digest);
    let result = if dry_run {
        new_output_path(&path).map(|_| ())
    } else {
        write_new(&path, bytes)
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            // Existing identical objects are reusable, including concurrent publishers.
            // Never overwrite or unlink a corrupt object: it may belong to another handoff.
            let existing = Source::open(&path)
                .and_then(|s| s.read_bounded(MAX_REFERENCE_PAYLOAD + ENCRYPTION_OVERHEAD, false));
            match existing.map(Zeroizing::new) {
                Ok(existing) if existing.as_slice() == bytes => Ok(()),
                _ => Err(error)
                    .context("cannot publish reference blob (existing object may be corrupt)"),
            }
        }
    }
}

pub fn load(store: &Path, envelope: &Envelope) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        !store.as_os_str().is_empty(),
        "store directory must be explicit"
    );
    let digest = envelope
        .reference_digest()
        .context("envelope is not in reference mode")?;
    let bytes = Zeroizing::new(
        Source::open(&blob_path(store, &digest))
            .with_context(|| {
                format!(
                    "referenced metadata is unavailable. Check for {}.nmb in the selected store",
                    hex(&digest)
                )
            })?
            .read_bounded(MAX_REFERENCE_PAYLOAD + ENCRYPTION_OVERHEAD, false)?,
    );
    validate_reference(envelope, &bytes)?;
    Ok(bytes)
}
