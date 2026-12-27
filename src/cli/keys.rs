use super::print_json;
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use hpke::{Kem, Serializable, kem::X25519HkdfSha256};
use nomen::{
    crypto, did,
    filesystem::{Source, new_output_path, write_new},
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, ValueEnum)]
enum KeyKind {
    Signing,
    Recipient,
}
impl KeyKind {
    fn secret(self) -> &'static str {
        match self {
            Self::Signing => "ed25519-secret",
            Self::Recipient => "x25519-secret",
        }
    }
    fn public(self) -> &'static str {
        match self {
            Self::Signing => "ed25519-public",
            Self::Recipient => "x25519-public",
        }
    }
}

#[derive(Args)]
#[command(
    after_help = "Examples\n  nomen keygen signer --kind signing\n  nomen keygen inbox --kind recipient --json\n\nKeep .key private. Share only .pub through a trusted channel."
)]
#[command(group(clap::ArgGroup::new("destination").required(true).args(["prefix","secret"])))]
#[command(
    override_usage = "nomen keygen --kind <KIND> <PREFIX> [--json]\n       nomen keygen --kind <KIND> --secret <SECRET> [--public <PUBLIC>] [--json]"
)]
pub(super) struct Keygen {
    /// Create PREFIX.key and PREFIX.pub. Both paths must be unused.
    prefix: Option<PathBuf>,
    /// Signing authenticates senders. Recipient keys protect private metadata.
    #[arg(long, value_enum)]
    kind: KeyKind,
    /// Explicit secret path instead of a prefix. Always keep it private.
    #[arg(long)]
    secret: Option<PathBuf>,
    /// Also save the public key at this path when using --secret.
    #[arg(long, requires = "secret", conflicts_with = "prefix")]
    public: Option<PathBuf>,
    /// Print paths, key type and, for signing keys, the public DID.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[command(after_help = "Example  nomen public-key signer.key -o recovered.pub")]
pub(super) struct PublicKey {
    /// Existing private Nomen key file.
    secret: PathBuf,
    /// Require this key type. Otherwise read it from the typed file.
    #[arg(long, value_enum)]
    kind: Option<KeyKind>,
    /// Write to a new file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(super) enum DidCommand {
    /// Derive a did:key identifier from a signing public key.
    #[command(after_help = "Example  nomen did from-key signer.pub")]
    FromKey {
        key: PathBuf,
        /// Print a JSON object instead of the identifier alone.
        #[arg(long)]
        json: bool,
    },
    /// Expand a did:key into its public document offline. This establishes no trust.
    #[command(after_help = "Example  nomen did resolve \"$did\" -o signer.json")]
    Resolve {
        identifier: String,
        /// Write to a new file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn read_key(path: &Path, secret: bool) -> Result<Zeroizing<Vec<u8>>> {
    Source::open(path)
        .and_then(|file| file.read_bounded(128, secret))
        .map(Zeroizing::new)
        .with_context(|| format!("cannot read key {path:?}"))
}

pub(super) fn key_bytes(path: &Path, kind: &str, secret: bool) -> Result<Zeroizing<[u8; 32]>> {
    crypto::decode_key(kind, &read_key(path, secret)?)
        .with_context(|| format!("expected a {kind} key in {path:?}"))
}

pub(super) fn signing_key(path: &Path) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&*key_bytes(
        path,
        "ed25519-secret",
        true,
    )?))
}

impl Keygen {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            kind,
            prefix,
            secret,
            public,
            json,
        } = self;
        let (secret, public) = if let Some(prefix) = prefix {
            let text = prefix.to_str().context("prefix must be UTF-8")?;
            ensure!(
                prefix.file_name().is_some() && !text.ends_with('/') && !text.ends_with("/."),
                "give a key name after the directory"
            );
            (
                PathBuf::from(format!("{text}.key")),
                Some(PathBuf::from(format!("{text}.pub"))),
            )
        } else {
            (secret.context("provide a prefix or --secret")?, public)
        };
        let secret = new_output_path(&secret).context("cannot create secret key")?;
        let public = public
            .as_deref()
            .map(new_output_path)
            .transpose()
            .context("cannot create public key")?;
        if let Some(path) = &public {
            ensure!(
                path != &secret,
                "public and secret destinations must differ"
            );
        }
        let (secret_bytes, public_bytes, identifier) = match kind {
            KeyKind::Signing => {
                let seed = crypto::random_seed()?;
                let public = SigningKey::from_bytes(&seed).verifying_key();
                (
                    seed,
                    public.to_bytes().to_vec(),
                    Some(did::from_public_key(&public)?),
                )
            }
            KeyKind::Recipient => {
                let (secret, public) = crypto::generate_recipient()?;
                (
                    Zeroizing::new(secret.to_bytes().into()),
                    public.to_bytes().to_vec(),
                    None,
                )
            }
        };
        write_new(
            &secret,
            crypto::encode_key(kind.secret(), &*secret_bytes).as_bytes(),
        )?;
        if let Some(path) = &public {
            write_new(path, crypto::encode_key(kind.public(), &public_bytes).as_bytes())
                .context("secret key saved. Recover the public key with 'nomen public-key SECRET -o NEW_PATH'")?;
        }
        if json {
            return print_json(
                &serde_json::json!({"secret": secret, "public": public, "did": identifier,
                "kind": match kind { KeyKind::Signing => "signing", KeyKind::Recipient => "recipient" }}),
            );
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Created {} key: {} (keep private)",
            kind.secret(),
            secret.display()
        )?;
        if let Some(path) = public {
            writeln!(out, "Public key: {}", path.display())?;
        } else {
            writeln!(
                out,
                "Use 'nomen public-key SECRET -o FILE' to save the public key."
            )?;
        }
        if let Some(identifier) = identifier {
            writeln!(out, "Signing DID: {identifier}")?;
        }
        Ok(())
    }
}

impl PublicKey {
    pub(super) fn run(self) -> Result<()> {
        let bytes = read_key(&self.secret, true)?;
        let kind = self.kind.unwrap_or_else(|| {
            if bytes.starts_with(b"nomen-x25519-secret-v1:") {
                KeyKind::Recipient
            } else {
                KeyKind::Signing
            }
        });
        let seed = crypto::decode_key(kind.secret(), &bytes)
            .context("expected a typed Nomen secret key")?;
        let public = match kind {
            KeyKind::Signing => SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            KeyKind::Recipient => X25519HkdfSha256::sk_to_pk(&crypto::recipient_secret(&seed)?)
                .to_bytes()
                .to_vec(),
        };
        let text = crypto::encode_key(kind.public(), &public);
        if let Some(path) = self.output {
            write_new(&path, text.as_bytes())?;
        } else {
            io::stdout().lock().write_all(text.as_bytes())?;
        }
        Ok(())
    }
}

impl DidCommand {
    pub(super) fn run(self) -> Result<()> {
        match self {
            DidCommand::FromKey { key, json } => {
                let bytes = key_bytes(&key, "ed25519-public", false)?;
                let identifier = did::from_public_key(&did::validate_key(&bytes)?)?;
                if json {
                    print_json(&serde_json::json!({"did": identifier}))?;
                } else {
                    writeln!(io::stdout().lock(), "{identifier}")?;
                }
            }
            DidCommand::Resolve { identifier, output } => {
                let document = did::document(&identifier)?;
                if let Some(output) = output {
                    let mut bytes = serde_json::to_vec_pretty(&document)?;
                    bytes.push(b'\n');
                    write_new(&output, &bytes)?;
                } else {
                    print_json(&document)?;
                }
            }
        }
        Ok(())
    }
}
