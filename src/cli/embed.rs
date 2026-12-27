use super::{
    keys::{key_bytes, signing_key},
    print_json, print_path, source,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use nomen::{
    crypto::{self, CreateOptions},
    did,
    filesystem::private_directory,
    protocol::{
        Filename, Format, MAX_FILENAME, MAX_REFERENCE_PAYLOAD, payload_budget_v2, validate_parts,
    },
    store,
};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, ValueEnum)]
enum PayloadFormat {
    Json,
    Binary,
}
impl From<PayloadFormat> for Format {
    fn from(value: PayloadFormat) -> Self {
        match value {
            PayloadFormat::Json => Self::Json,
            PayloadFormat::Binary => Self::Binary,
        }
    }
}

#[derive(Args)]
#[command(after_help = r#"Examples
  nomen budget report.txt --metadata job.json
  nomen budget report.txt --signed --encrypted
  nomen budget --name report --extension txt --signed --did --reference

This checks size only. Use 'nomen embed ... --dry-run' to validate a handoff."#)]
#[command(group(clap::ArgGroup::new("filename").required(true).multiple(true).args(["file","name"])))]
pub(super) struct Budget {
    /// Proposed file path. Only the name is used.
    file: Option<PathBuf>,
    /// Plain stem, or an override for FILE's stem.
    #[arg(long)]
    name: Option<String>,
    /// Extension without a leading dot when using --name alone.
    #[arg(long, conflicts_with = "file", requires = "name")]
    extension: Option<String>,
    /// Compare a regular metadata file's size with the limit.
    #[arg(long, short, value_name = "PATH")]
    metadata: Option<PathBuf>,
    /// Allow space for a signature.
    #[arg(long)]
    signed: bool,
    /// Allow space for recipient encryption.
    #[arg(long)]
    encrypted: bool,
    /// Include the signing DID in the filename.
    #[arg(long, requires = "signed")]
    did: bool,
    /// Check external storage capacity and address fit.
    #[arg(long)]
    reference: bool,
    /// Print limits and any size comparison as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[command(after_help = r#"Examples
  nomen embed report.txt --data '{"job":7}' --dry-run
  printf '%s' '{"job":7}' | nomen embed report.txt -
  nomen embed report.txt job.json --sign signer.key --include-did
  nomen embed report.txt notes.bin --format binary --encrypt inbox.pub --reference --store private

Prints the new absolute path. Use --json for sizes and any blob path.
Encryption protects metadata only. Each encrypted preview uses fresh randomness."#)]
#[command(group(clap::ArgGroup::new("input").required(true).args(["metadata","data"])))]
#[command(
    override_usage = "nomen embed [OPTIONS] <FILE> <METADATA>\n       nomen embed [OPTIONS] <FILE> --data <TEXT>"
)]
pub(super) struct Embed {
    /// Regular file to rename in a directory you own.
    file: PathBuf,
    /// Metadata file, or - to read exact bytes from stdin until EOF.
    metadata: Option<PathBuf>,
    /// Short literal text. Visible in shell history, so use a file or stdin for secrets.
    #[arg(long, value_name = "TEXT")]
    data: Option<String>,
    /// Replace the plain stem. Strip will restore this stem.
    #[arg(long)]
    name: Option<String>,
    /// Validate JSON or preserve arbitrary bytes.
    #[arg(long, value_enum, default_value = "json")]
    format: PayloadFormat,
    /// Sign the filename, metadata and file digest with a signing secret key.
    #[arg(long, value_name = "SECRET_KEY")]
    sign: Option<PathBuf>,
    /// Encrypt metadata for one recipient using their public key.
    #[arg(long, value_name = "RECIPIENT_PUBLIC_KEY")]
    encrypt: Option<PathBuf>,
    /// Include the public DID derived from --sign.
    #[arg(long, requires = "sign", conflicts_with = "did")]
    include_did: bool,
    /// Include this DID and check that it matches --sign.
    #[arg(long, requires = "sign")]
    did: Option<String>,
    /// Store up to 1 MiB externally and put its SHA-256 address in the filename.
    #[arg(long, requires = "store")]
    reference: bool,
    /// Existing private directory for .nmb blobs.
    #[arg(long, requires = "reference", value_name = "DIR")]
    store: Option<PathBuf>,
    /// Preview without writing a blob or renaming the file.
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Print the path, size budget and any external blob path as JSON.
    #[arg(long)]
    json: bool,
}

fn parts(file: &Path, name: Option<String>) -> Result<(String, String)> {
    let text = file.to_str().context("file paths must be UTF-8")?;
    ensure!(
        !text.ends_with('/') && !text.ends_with("/."),
        "expected a file path"
    );
    let original = Path::new(file.file_name().context("expected a filename")?);
    let leaf = original.to_str().context("invalid filename")?;
    ensure!(
        !leaf.contains("--nm"),
        "file already contains a Nomen marker. Inspect it before stripping or re-embedding"
    );
    ensure!(!leaf.ends_with('.'), "source has an empty extension");
    let human = name.unwrap_or_else(|| {
        original
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    let extension = original
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_owned();
    Ok((human, extension))
}

struct Plan {
    human: String,
    extension: String,
    signed: bool,
    encrypted: bool,
    did: bool,
    reference: bool,
}

impl Plan {
    fn capacity(&self) -> Result<usize> {
        validate_parts(&self.human, &self.extension).context(
            "use a short ASCII stem such as --name report and an alphanumeric extension",
        )?;
        if self.did && self.encrypted && !self.reference {
            anyhow::bail!(
                "an embedded DID plus encryption requires --reference (add --store DIR when embedding)"
            );
        }
        payload_budget_v2(
            &self.human,
            &self.extension,
            self.signed,
            self.encrypted,
            self.did,
            self.reference,
        )
        .context("shorten the filename with --name or use a shorter extension")
    }

    fn advice(&self, size: u64) -> &'static str {
        if self.reference || size > MAX_REFERENCE_PAYLOAD as u64 {
            "reduce metadata size. The external limit is 1 MiB"
        } else if payload_budget_v2(
            &self.human,
            &self.extension,
            self.signed,
            self.encrypted,
            self.did,
            true,
        )
        .is_ok()
        {
            "reduce metadata size or use --reference --store DIR with an existing private directory"
        } else {
            "reduce metadata size or shorten the stem with --name"
        }
    }
}

impl Budget {
    pub(super) fn run(self) -> Result<()> {
        let (human, extension) = if let Some(file) = self.file {
            parts(&file, self.name)?
        } else {
            (
                self.name.context("provide FILE or --name")?,
                self.extension.unwrap_or_default(),
            )
        };
        let plan = Plan {
            human,
            extension,
            signed: self.signed,
            encrypted: self.encrypted,
            did: self.did,
            reference: self.reference,
        };
        let limit = plan.capacity()?;
        let size = self
            .metadata
            .as_deref()
            .map(|path| source(path).map(|s| s.byte_len()))
            .transpose()?;
        if self.json {
            return print_json(&serde_json::json!({
                "human_name": plan.human, "extension": plan.extension,
                "max_payload_bytes": limit, "max_filename_bytes": MAX_FILENAME,
                "mode": if self.reference { "reference" } else { "embedded" },
                "payload_location": if self.reference { "external store" } else { "filename" },
                "payload_bytes": size, "fits": size.map(|n| n <= limit as u64),
                "remaining_bytes": size.map(|n| (limit as u64).saturating_sub(n)),
                "over_by_bytes": size.map(|n| n.saturating_sub(limit as u64))
            }));
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{limit} plaintext payload bytes ({})",
            if self.reference {
                "external store"
            } else {
                "filename"
            }
        )?;
        if let Some(size) = size {
            if size <= limit as u64 {
                writeln!(
                    out,
                    "Fits. {size} bytes used, {} available.",
                    limit as u64 - size
                )?;
            } else {
                writeln!(
                    out,
                    "Too large by {} bytes ({size} total). Try to {}.",
                    size - limit as u64,
                    plan.advice(size)
                )?;
            }
        }
        Ok(())
    }
}

fn read_metadata(
    path: Option<&Path>,
    data: Option<String>,
    plan: &Plan,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let check = |size: u64| -> Result<()> {
        ensure!(
            size <= limit as u64,
            "metadata exceeds the {limit}-byte budget by {} bytes. Try to {}",
            size - limit as u64,
            plan.advice(size)
        );
        Ok(())
    };
    if let Some(data) = data {
        let bytes = Zeroizing::new(data.into_bytes());
        check(bytes.len() as u64)?;
        return Ok(bytes);
    }
    let path = path.context("provide a metadata file, - for stdin or --data TEXT")?;
    if path.as_os_str() == "-" {
        let mut bytes = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .context("cannot read metadata from stdin")?;
        ensure!(
            bytes.len() <= limit,
            "stdin exceeds the {limit}-byte budget. Try to {}",
            plan.advice(bytes.len() as u64)
        );
        return Ok(bytes);
    }
    let metadata = source(path).context("cannot read metadata")?;
    check(metadata.byte_len())?;
    Ok(Zeroizing::new(metadata.read_bounded(limit, false)?))
}

impl Embed {
    pub(super) fn run(self) -> Result<()> {
        let mut source = source(&self.file)?;
        let (human, extension) = parts(&self.file, self.name)?;
        let plan = Plan {
            human,
            extension,
            signed: self.sign.is_some(),
            encrypted: self.encrypt.is_some(),
            did: self.include_did || self.did.is_some(),
            reference: self.reference,
        };
        let limit = plan.capacity()?;
        let store_path = self.store.as_deref().map(private_directory).transpose()?;
        let signing_key = self.sign.as_deref().map(signing_key).transpose()?;
        if let Some(identifier) = &self.did {
            ensure!(
                did::resolve(identifier)?
                    == signing_key
                        .as_ref()
                        .context("DID requires --sign")?
                        .verifying_key(),
                "DID does not match the signing key"
            );
        }
        let recipient = self
            .encrypt
            .as_deref()
            .map(|path| crypto::recipient_public(&*key_bytes(path, "x25519-public", false)?))
            .transpose()?;
        let payload = read_metadata(self.metadata.as_deref(), self.data, &plan, limit)?;
        let created = crypto::create_extended(
            &payload,
            CreateOptions {
                digest: source.digest()?,
                format: self.format.into(),
                human: &plan.human,
                extension: &plan.extension,
                signing_key: signing_key.as_ref(),
                recipient: recipient.as_ref(),
            },
            plan.did,
            plan.reference,
        )?;
        let reference_digest = created.envelope.reference_digest();
        let filename = Filename {
            human: plan.human,
            extension: plan.extension,
            envelope: created.envelope,
        }
        .encode()?;
        source.plan_rename(&filename)?;
        let blob_path = if let (Some(store), Some(blob), Some(digest)) =
            (&store_path, &created.external, reference_digest)
        {
            let path = store::blob_path(store, &digest);
            ensure!(
                source.path() != path,
                "cannot rename the blob this reference depends on"
            );
            store::publish_or_check(store, &digest, blob, self.dry_run)?;
            Some(path)
        } else {
            None
        };
        let path = source.rename(&filename, self.dry_run)?;
        if self.json {
            print_json(&serde_json::json!({
                "path": path, "dry_run": self.dry_run, "filename_bytes": filename.len(),
                "payload_bytes": payload.len(), "max_payload_bytes": limit,
                "remaining_bytes": limit - payload.len(), "blob_path": blob_path,
                "mode": if plan.reference { "reference" } else { "embedded" }
            }))
        } else {
            print_path(&path)
        }
    }
}
