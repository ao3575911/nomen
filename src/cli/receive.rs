use super::{format_label, keys::key_bytes, print_json, print_path, source};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Args;
use ed25519_dalek::VerifyingKey;
use nomen::{
    crypto, did,
    filesystem::{Source, hex, write_new},
    protocol::{Envelope, Filename, Format},
    store,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Args)]
struct Checks {
    /// Require a valid signature from this independently trusted signing public key.
    #[arg(long, value_name = "PUBLIC_KEY", conflicts_with = "did")]
    key: Option<PathBuf>,
    /// Require a signature from this independently trusted did:key.
    #[arg(long)]
    did: Option<String>,
    /// Directory holding the matching .nmb file for references.
    #[arg(long, value_name = "DIR")]
    store: Option<PathBuf>,
    /// Reject unsigned input. Signed input always needs --key or --did.
    #[arg(long)]
    require_signature: bool,
    /// Authenticate encrypted metadata using your recipient secret key.
    #[arg(long, value_name = "SECRET_KEY")]
    decrypt: Option<PathBuf>,
}

#[derive(Args)]
#[command(after_help = r#"Examples
  nomen verify "$file" --key signer.pub
  nomen verify "$file" --did "$trusted_did" --store inbox --decrypt inbox.key
  nomen verify ./*--nm1--* --key signer.pub --json

All files use the same options. Without --decrypt, encryption stays unchecked.
An unsigned match checks consistency only."#)]
pub(super) struct Verify {
    /// One or more Nomen files (up to 256).
    #[arg(required = true, num_args = 1..=256, value_name = "FILE")]
    files: Vec<PathBuf>,
    #[command(flatten)]
    checks: Checks,
    /// Print one report or an array for multiple files. Failures emit no report.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[command(after_help = r#"Examples
  nomen extract "$file" -o metadata.json
  nomen extract "$file" --key signer.pub --store inbox --decrypt inbox.key -o private.bin

Raw stdout has no added newline. Use -o for binary or untrusted data."#)]
pub(super) struct Extract {
    /// Nomen file to verify before releasing any metadata.
    file: PathBuf,
    #[command(flatten)]
    checks: Checks,
    /// Save exact bytes to a new private file. Existing files are never replaced.
    #[arg(short, long, value_name = "PATH", conflicts_with = "json")]
    output: Option<PathBuf>,
    /// Print a verification report and exact text or base64url data instead of raw bytes.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[command(after_help = r#"Examples
  nomen strip "$file" --dry-run
  nomen strip "$file" --verify --key signer.pub

Without check options, strip skips verification. Any check option enables it.
Supply --decrypt to check encrypted metadata. Stripping leaves external blobs in place."#)]
pub(super) struct Strip {
    /// Nomen file to rename. Extract first to keep its metadata.
    file: PathBuf,
    /// Check content, signature and references before stripping.
    #[arg(long)]
    verify: bool,
    #[command(flatten)]
    checks: Checks,
    /// Preview the path and check for conflicts without renaming.
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Print the path and any verification report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct Verification {
    content: &'static str,
    signature: &'static str,
    encryption: &'static str,
    sha256: String,
    reference: &'static str,
    signer_did: Option<String>,
}

fn verify(
    source: &mut Source,
    filename: &Filename,
    key: Option<&Path>,
    trusted_did: Option<&str>,
    require_signature: bool,
) -> Result<Verification> {
    ensure!(
        !require_signature || filename.envelope.is_signed(),
        "a signature is required, but this envelope is unsigned"
    );
    let public = if let Some(identifier) = trusted_did {
        Some(did::resolve(identifier)?)
    } else {
        key.map(|key| -> Result<VerifyingKey> {
            let bytes = key_bytes(key, "ed25519-public", false)?;
            VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
        })
        .transpose()?
    };
    let signature = if let Some(public) = &public {
        crypto::verify_signature(
            &filename.envelope,
            &filename.human,
            &filename.extension,
            public,
        )?;
        "valid"
    } else {
        ensure!(
            !filename.envelope.is_signed(),
            "signed envelope requires --key or --did with an independently trusted signer"
        );
        "absent"
    };
    ensure!(
        source.digest()? == filename.envelope.digest(),
        "file content does not match the embedded SHA-256 digest"
    );
    Ok(Verification {
        content: "matches",
        signature,
        encryption: if filename.envelope.is_encrypted() {
            "not-checked"
        } else {
            "absent"
        },
        sha256: hex(&filename.envelope.digest()),
        reference: if filename.envelope.is_reference() {
            "not-checked"
        } else {
            "absent"
        },
        signer_did: if filename.envelope.has_did() || trusted_did.is_some() {
            public.as_ref().map(did::from_public_key).transpose()?
        } else {
            None
        },
    })
}

fn external_payload(
    filename: &Filename,
    path: Option<&Path>,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if filename.envelope.is_reference() {
        Ok(Some(store::load(
            path.context("reference mode requires --store; metadata is external")?,
            &filename.envelope,
        )?))
    } else {
        ensure!(
            path.is_none(),
            "--store was supplied for an embedded payload"
        );
        Ok(None)
    }
}

fn decrypt(
    filename: &Filename,
    path: &Path,
    external: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let secret = crypto::recipient_secret(&*key_bytes(path, "x25519-secret", true)?)?;
    if filename.envelope.is_reference() {
        crypto::decrypt_reference(
            &filename.envelope,
            external.context("missing reference blob")?,
            &filename.human,
            &filename.extension,
            &secret,
        )
    } else {
        crypto::decrypt(
            &filename.envelope,
            &filename.human,
            &filename.extension,
            &secret,
        )
    }
}

impl Checks {
    fn requested(&self) -> bool {
        self.key.is_some()
            || self.did.is_some()
            || self.require_signature
            || self.store.is_some()
            || self.decrypt.is_some()
    }

    fn check(
        &self,
        source: &mut Source,
        filename: &Filename,
        extract: bool,
    ) -> Result<(Verification, Option<Zeroizing<Vec<u8>>>)> {
        let env = &filename.envelope;
        let mut missing = Vec::new();
        if env.is_signed() && self.key.is_none() && self.did.is_none() {
            missing.push("--key or --did with an independently trusted signer");
        }
        if env.is_reference() && self.store.is_none() {
            missing.push("--store DIR containing the .nmb blob");
        }
        if extract && env.is_encrypted() && self.decrypt.is_none() {
            missing.push("--decrypt with a recipient secret key");
        }
        ensure!(
            missing.is_empty(),
            "this envelope requires {}",
            missing.join(", plus ")
        );
        ensure!(
            env.is_encrypted() || self.decrypt.is_none(),
            "--decrypt was supplied for an unencrypted envelope"
        );
        let mut result = verify(
            source,
            filename,
            self.key.as_deref(),
            self.did.as_deref(),
            self.require_signature,
        )?;
        let external = external_payload(filename, self.store.as_deref())?;
        if external.is_some() {
            result.reference = "valid";
        }
        let payload = if let Some(key) = &self.decrypt {
            let plaintext = decrypt(filename, key, external.as_ref().map(|blob| blob.as_slice()))?;
            result.encryption = "valid";
            Some(plaintext)
        } else if extract {
            Some(external.unwrap_or_else(|| Zeroizing::new(env.payload().to_vec())))
        } else {
            None
        };
        source.check_stable()?;
        Ok((result, payload))
    }
}

fn encoded_payload(format: Format, bytes: &[u8]) -> Result<serde_json::Value> {
    // Keep exact JSON text, including whitespace, number spellings and duplicate keys.
    Ok(match format {
        Format::Json => {
            serde_json::json!({"encoding": "utf-8", "data": std::str::from_utf8(bytes)?})
        }
        Format::Binary => {
            serde_json::json!({"encoding": "base64url", "data": URL_SAFE_NO_PAD.encode(bytes)})
        }
    })
}

fn blob_name(env: &Envelope) -> Option<String> {
    env.reference_digest()
        .map(|digest| format!("{}.nmb", hex(&digest)))
}

pub(super) fn inspect(file: &Path, json: bool) -> Result<()> {
    let filename = Filename::parse(
        file.file_name()
            .and_then(|s| s.to_str())
            .context("invalid filename")?,
    )?;
    let env = &filename.envelope;
    let signer_did = env
        .signer_key()
        .map(|key| did::from_public_key(&did::validate_key(&key)?))
        .transpose()?;
    let reference = env
        .reference_digest()
        .map(|digest| format!("sha256:{}", hex(&digest)));
    let clear = !env.is_encrypted() && !env.is_reference();
    if json {
        let payload = clear
            .then(|| encoded_payload(env.format(), env.payload()))
            .transpose()?;
        return print_json(&serde_json::json!({
            "version": env.version(), "human_name": filename.human, "extension": filename.extension,
            "name": filename.conventional_name(), "format": env.format(), "sha256": hex(&env.digest()),
            "signed": env.is_signed(), "encrypted": env.is_encrypted(), "verification": "not-checked",
            "payload_bytes": (!env.is_reference()).then_some(env.payload().len()), "payload": payload,
            "mode": if env.is_reference() { "reference" } else { "embedded" },
            "reference": reference, "blob_name": blob_name(env), "signer_did": signer_did
        }));
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{}  (nm{}, {})",
        filename.conventional_name(),
        env.version(),
        format_label(env.format())
    )?;
    writeln!(out, "Verification: not checked (filename only)")?;
    writeln!(out, "SHA-256: {}", hex(&env.digest()))?;
    if let Some(identifier) = signer_did {
        writeln!(out, "Signer DID (unverified): {identifier}")?;
    }
    if let Some(blob) = blob_name(env) {
        writeln!(
            out,
            "External metadata: {blob} (supply its directory with --store)"
        )?;
    } else {
        writeln!(out, "Inline metadata: {} stored bytes", env.payload().len())?;
    }
    if clear {
        match env.format() {
            Format::Json => {
                let text = std::str::from_utf8(env.payload())?;
                let mut safe = String::new();
                for ch in text.chars() {
                    match ch {
                        '"' | '\\' | '\'' => safe.push(ch),
                        _ => safe.extend(ch.escape_debug()),
                    }
                }
                writeln!(out, "JSON (unverified): {safe}")?;
            }
            Format::Binary => writeln!(
                out,
                "Binary (base64url): {}",
                URL_SAFE_NO_PAD.encode(env.payload())
            )?,
        }
    }
    if env.is_signed() {
        writeln!(
            out,
            "Signed. Verify with --key or --did from an independent trusted source."
        )?;
    } else {
        writeln!(out, "Unsigned. Verification can check consistency only.")?;
    }
    if env.is_encrypted() {
        writeln!(
            out,
            "Encrypted. Use --decrypt with your recipient secret key to extract."
        )?;
    } else {
        writeln!(
            out,
            "Unencrypted. Use 'nomen extract FILE -o PATH' to save verified bytes."
        )?;
    }
    Ok(())
}

#[derive(Serialize)]
struct Report {
    path: PathBuf,
    name: String,
    #[serde(flatten)]
    verification: Verification,
}

impl Verify {
    fn one(&self, file: &Path) -> Result<Report> {
        let mut source = source(file)?;
        let filename = Filename::parse(source.name()?)?;
        let (verification, _) = self.checks.check(&mut source, &filename, false)?;
        Ok(Report {
            path: source.path(),
            name: filename.conventional_name(),
            verification,
        })
    }

    pub(super) fn run(self) -> Result<()> {
        // Do not emit a partial success report if any file fails.
        ensure!(self.files.len() <= 256, "verify accepts at most 256 files");
        let reports = self
            .files
            .iter()
            .map(|file| {
                if self.files.len() == 1 {
                    self.one(file)
                } else {
                    self.one(file)
                        .with_context(|| format!("verification failed for {file:?}"))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        if self.json {
            return if reports.len() == 1 {
                print_json(&reports[0])
            } else {
                print_json(&reports)
            };
        }
        let mut out = io::stdout().lock();
        for report in reports {
            let result = report.verification;
            writeln!(
                out,
                "{}\nContent: {}\nSignature: {}\nEncryption: {}\nReference: {}",
                report.name, result.content, result.signature, result.encryption, result.reference
            )?;
            if result.signature == "absent" {
                writeln!(out, "Unsigned. The sender's identity is unknown.")?;
            }
            if result.encryption == "not-checked" {
                writeln!(
                    out,
                    "Use --decrypt with your recipient secret key to authenticate the metadata."
                )?;
            }
        }
        Ok(())
    }
}

impl Extract {
    pub(super) fn run(self) -> Result<()> {
        let mut source = source(&self.file)?;
        let filename = Filename::parse(source.name()?)?;
        let (verification, payload) = self.checks.check(&mut source, &filename, true)?;
        let payload = payload.context("no verified metadata available")?;
        if self.json {
            let format = filename.envelope.format();
            print_json(&serde_json::json!({
                "verification": verification, "name": filename.conventional_name(), "format": format,
                "payload_bytes": payload.len(), "payload": encoded_payload(format, &payload)?
            }))
        } else if let Some(path) = self.output {
            write_new(&path, &payload).with_context(|| format!("cannot save metadata to {path:?}"))
        } else {
            io::stdout()
                .lock()
                .write_all(&payload)
                .context("cannot write extracted bytes")
        }
    }
}

impl Strip {
    pub(super) fn run(self) -> Result<()> {
        let mut source = source(&self.file)?;
        let filename = Filename::parse(source.name()?)?;
        let verification = if self.verify || self.checks.requested() {
            Some(self.checks.check(&mut source, &filename, false)?.0)
        } else {
            None
        };
        if !self.json
            && verification
                .as_ref()
                .is_some_and(|v| v.encryption == "not-checked")
        {
            eprintln!(
                "nomen: encryption not checked. Use --decrypt to authenticate encrypted metadata."
            );
        }
        let path = source.rename(&filename.conventional_name(), self.dry_run)?;
        if self.json {
            print_json(
                &serde_json::json!({"path": path, "dry_run": self.dry_run, "verification": verification}),
            )
        } else {
            print_path(&path)
        }
    }
}
