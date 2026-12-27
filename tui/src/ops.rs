//! Pure, UI-independent Nomen operations built directly on the `nomen` library.
//! Never shells out, never follows symlinks, never overwrites existing files,
//! and never auto-trusts embedded DIDs.
use crate::sanitize::{sanitize_inline_json, shell_quote};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hpke::{Kem, Serializable, kem::X25519HkdfSha256};
use nomen::{
    crypto::{self, CreateOptions},
    did,
    filesystem::{Source, hex, new_output_path, private_directory, write_new},
    protocol::{
        CHECKSUM_LEN, ENCRYPTION_OVERHEAD, Envelope, Filename, Format, HEADER_LEN, MARKER,
        MAX_FILENAME, MAX_REFERENCE_PAYLOAD, SIGNATURE_LEN, payload_budget_v2, validate_parts,
    },
    store,
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    ParentDir,
    Directory,
    Nomen(Box<NomenSummary>),
    PlainFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NomenSummary {
    pub plain_name: String,
    pub human: String,
    pub extension: String,
    pub version: u8,
    pub format: Format,
    pub signed: bool,
    pub encrypted: bool,
    pub is_reference: bool,
    pub has_did: bool,
    pub sha256: String,
    pub signer_did: Option<String>,
    pub blob_name: Option<String>,
    pub blob_present_in_store: Option<bool>,
    pub stored_bytes: Option<usize>,
    pub inline_preview: Option<String>,
    pub raw_filename: String,
}

#[derive(Clone, Debug)]
pub struct DirEntryInfo {
    pub display_name: String,
    pub path: PathBuf,
    pub size: u64,
    pub kind: EntryKind,
}

impl DirEntryInfo {
    pub fn nomen(&self) -> Option<&NomenSummary> {
        match &self.kind {
            EntryKind::Nomen(summary) => Some(summary),
            _ => None,
        }
    }

    pub fn is_plain_file(&self) -> bool {
        matches!(self.kind, EntryKind::PlainFile)
    }

    pub fn is_nomen(&self) -> bool {
        matches!(self.kind, EntryKind::Nomen(_))
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, EntryKind::Directory | EntryKind::ParentDir)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SessionConfig {
    pub work_dir: PathBuf,
    pub store_dir: Option<PathBuf>,
    pub trusted_key: Option<PathBuf>,
    pub trusted_did: Option<String>,
    pub require_signature: bool,
    pub sign_key: Option<PathBuf>,
    pub recipient_pub: Option<PathBuf>,
    pub decrypt_key: Option<PathBuf>,
}

impl SessionConfig {
    pub fn new(work_dir: PathBuf) -> Self {
        Self {
            work_dir,
            ..Self::default()
        }
    }

    pub fn validate_store(&self) -> (bool, String) {
        let Some(path) = &self.store_dir else {
            return (true, "unset".into());
        };
        match private_directory(path) {
            Ok(resolved) => {
                let blobs = fs::read_dir(&resolved)
                    .map(|iter| {
                        iter.filter_map(|e| e.ok())
                            .filter(|e| e.path().extension().is_some_and(|x| x == "nmb"))
                            .count()
                    })
                    .unwrap_or(0);
                (true, format!("ok ({blobs} .nmb blobs)"))
            }
            Err(err) => (false, format!("err: {err:#}")),
        }
    }

    pub fn validate_trusted_key(&self) -> (bool, String) {
        let Some(path) = &self.trusted_key else {
            return (true, "unset".into());
        };
        match read_key_bytes(path, "ed25519-public", false) {
            Ok(bytes) => match VerifyingKey::from_bytes(&bytes) {
                Ok(vk) => match did::from_public_key(&vk) {
                    Ok(id) => (true, format!("ok (ed25519-public, {id})")),
                    Err(e) => (false, format!("err: {e:#}")),
                },
                Err(e) => (false, format!("err: {e:#}")),
            },
            Err(e) => (false, format!("err: {e:#}")),
        }
    }

    pub fn validate_trusted_did(&self) -> (bool, String) {
        let Some(id) = &self.trusted_did else {
            return (true, "unset".into());
        };
        match did::resolve(id) {
            Ok(_) => (true, "ok (valid Ed25519 did:key)".into()),
            Err(e) => (false, format!("err: {e:#}")),
        }
    }

    pub fn validate_sign_key(&self) -> (bool, String) {
        let Some(path) = &self.sign_key else {
            return (true, "unset".into());
        };
        match read_signing_key(path) {
            Ok(sk) => match did::from_public_key(&sk.verifying_key()) {
                Ok(id) => (true, format!("ok (0600, {id})")),
                Err(e) => (false, format!("err: {e:#}")),
            },
            Err(e) => (false, format!("err: {e:#}")),
        }
    }

    pub fn validate_recipient_pub(&self) -> (bool, String) {
        let Some(path) = &self.recipient_pub else {
            return (true, "unset".into());
        };
        match read_key_bytes(path, "x25519-public", false)
            .and_then(|b| crypto::recipient_public(&b).map(|_| ()))
        {
            Ok(()) => (true, "ok (x25519-public)".into()),
            Err(e) => (false, format!("err: {e:#}")),
        }
    }

    pub fn validate_decrypt_key(&self) -> (bool, String) {
        let Some(path) = &self.decrypt_key else {
            return (true, "unset".into());
        };
        match read_key_bytes(path, "x25519-secret", true)
            .and_then(|b| crypto::recipient_secret(&b).map(|_| ()))
        {
            Ok(()) => (true, "ok (x25519-secret, private perms)".into()),
            Err(e) => (false, format!("err: {e:#}")),
        }
    }

    pub fn trust_summary(&self) -> String {
        if let Some(did) = &self.trusted_did {
            let short = if did.len() > 24 {
                format!("{}…{}", &did[..14], &did[did.len() - 6..])
            } else {
                did.clone()
            };
            format!("DID:{short}")
        } else if let Some(key) = &self.trusted_key {
            let name = key.file_name().and_then(|s| s.to_str()).unwrap_or("key");
            format!("KEY:{name}")
        } else if self.require_signature {
            "SIG-REQ (no pin)".into()
        } else {
            "no signer pin".into()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Valid,
    Matches,
    Absent,
    NotChecked,
}

impl CheckStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Matches => "matches",
            Self::Absent => "absent",
            Self::NotChecked => "not-checked",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerificationReport {
    pub path: PathBuf,
    pub name: String,
    pub content: CheckStatus,
    pub signature: CheckStatus,
    pub encryption: CheckStatus,
    pub reference: CheckStatus,
    pub sha256: String,
    pub signer_did: Option<String>,
    pub notes: Vec<String>,
}

impl VerificationReport {
    pub fn badge(&self) -> &'static str {
        if self.signature == CheckStatus::Valid && self.encryption == CheckStatus::NotChecked {
            "SIGNED (ENC UNCHECKED)"
        } else if self.signature == CheckStatus::Valid {
            "VERIFIED"
        } else if self.encryption == CheckStatus::NotChecked {
            "UNSIGNED (ENC UNCHECKED)"
        } else {
            "UNSIGNED MATCH"
        }
    }
}

#[derive(Clone, Debug)]
pub struct BatchRow {
    pub path: PathBuf,
    pub name: String,
    pub outcome: Result<VerificationReport, String>,
}

pub struct ExtractedPayload {
    pub verification: VerificationReport,
    pub format: Format,
    pub bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct KeyEntryInfo {
    pub name: String,
    pub path: PathBuf,
    pub kind_label: String,
    pub is_secret: bool,
    pub perms_octal: u32,
    pub perms_ok: bool,
    pub owner_ok: bool,
    pub did: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPairKind {
    Signing,
    Recipient,
}

impl KeyPairKind {
    pub fn secret_type(self) -> &'static str {
        match self {
            Self::Signing => "ed25519-secret",
            Self::Recipient => "x25519-secret",
        }
    }

    pub fn public_type(self) -> &'static str {
        match self {
            Self::Signing => "ed25519-public",
            Self::Recipient => "x25519-public",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Signing => "signing (Ed25519)",
            Self::Recipient => "recipient (X25519)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GeneratedKeys {
    pub kind: KeyPairKind,
    pub secret_path: PathBuf,
    pub public_path: PathBuf,
    pub did: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EmbedForm {
    pub source_file: String,
    pub stem_override: String,
    pub format: Format,
    pub sign: bool,
    pub include_did: bool,
    pub encrypt: bool,
    pub reference: bool,
    pub metadata_from_file: bool,
    pub metadata_text: String,
    pub metadata_file: String,
}

impl Default for EmbedForm {
    fn default() -> Self {
        Self {
            source_file: String::new(),
            stem_override: String::new(),
            format: Format::Json,
            sign: false,
            include_did: false,
            encrypt: false,
            reference: false,
            metadata_from_file: false,
            metadata_text: r#"{"note":"example"}"#.into(),
            metadata_file: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BudgetInfo {
    pub human: String,
    pub extension: String,
    pub max_payload_bytes: usize,
    pub used_bytes: usize,
    pub fits: bool,
    pub estimated_filename_bytes: usize,
    pub json_valid: Option<bool>,
    pub warning: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EmbedOutcome {
    pub source_path: PathBuf,
    pub destination_path: PathBuf,
    pub filename: String,
    pub filename_bytes: usize,
    pub payload_bytes: usize,
    pub max_payload_bytes: usize,
    pub blob_path: Option<PathBuf>,
    pub dry_run: bool,
    pub version: u8,
    pub signer_did: Option<String>,
}

fn read_raw_key(path: &Path, secret: bool) -> Result<Zeroizing<Vec<u8>>> {
    Source::open(path)
        .and_then(|file| file.read_bounded(128, secret))
        .map(Zeroizing::new)
        .with_context(|| format!("cannot read key {}", path.display()))
}

pub fn read_key_bytes(path: &Path, kind: &str, secret: bool) -> Result<Zeroizing<[u8; 32]>> {
    crypto::decode_key(kind, &read_raw_key(path, secret)?)
        .with_context(|| format!("expected a {kind} key in {}", path.display()))
}

pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&*read_key_bytes(
        path,
        "ed25519-secret",
        true,
    )?))
}

pub fn scan_directory(
    dir: &Path,
    store_dir: Option<&Path>,
) -> Result<(PathBuf, Vec<DirEntryInfo>)> {
    let canonical = dir.canonicalize().context("cannot resolve directory")?;
    ensure!(
        canonical.to_str().is_some(),
        "resolved directory path must be UTF-8"
    );
    let mut entries = Vec::new();
    if let Some(parent) = canonical.parent() {
        entries.push(DirEntryInfo {
            display_name: "..".into(),
            path: parent.to_path_buf(),
            size: 0,
            kind: EntryKind::ParentDir,
        });
    }
    let mut dirs = Vec::new();
    let mut nomen_files = Vec::new();
    let mut plain_files = Vec::new();

    for item in fs::read_dir(&canonical).context("cannot list directory")? {
        let Ok(item) = item else { continue };
        let Ok(ft) = item.file_type() else { continue };
        let leaf = item.file_name();
        let Some(name) = leaf.to_str() else {
            continue;
        };
        let path = item.path();
        if ft.is_dir() {
            dirs.push(DirEntryInfo {
                display_name: name.to_string(),
                path,
                size: 0,
                kind: EntryKind::Directory,
            });
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let size = item.metadata().map(|m| m.len()).unwrap_or(0);
        if name.contains("--nm")
            && let Ok(parsed) = Filename::parse(name)
        {
            let summary = summarize_nomen(&parsed, name, store_dir);
            nomen_files.push(DirEntryInfo {
                display_name: summary.plain_name.clone(),
                path,
                size,
                kind: EntryKind::Nomen(Box::new(summary)),
            });
            continue;
        }
        plain_files.push(DirEntryInfo {
            display_name: name.to_string(),
            path,
            size,
            kind: EntryKind::PlainFile,
        });
    }

    dirs.sort_unstable_by(|a, b| a.display_name.cmp(&b.display_name));
    nomen_files
        .sort_unstable_by(|a, b| (&a.display_name, &a.path).cmp(&(&b.display_name, &b.path)));
    plain_files.sort_unstable_by(|a, b| a.display_name.cmp(&b.display_name));

    entries.extend(dirs);
    entries.extend(nomen_files);
    entries.extend(plain_files);
    Ok((canonical, entries))
}

fn summarize_nomen(filename: &Filename, raw_name: &str, store_dir: Option<&Path>) -> NomenSummary {
    let env = &filename.envelope;
    let signer_did = env
        .signer_key()
        .and_then(|key| did::validate_key(&key).ok())
        .and_then(|vk| did::from_public_key(&vk).ok());
    let blob_name = env.reference_digest().map(|d| format!("{}.nmb", hex(&d)));
    let blob_present_in_store = match (env.reference_digest(), store_dir) {
        (Some(digest), Some(store)) => {
            let p = store::blob_path(store, &digest);
            Some(fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
        }
        _ => None,
    };
    let inline_preview = if !env.is_encrypted() && !env.is_reference() {
        Some(match env.format() {
            Format::Json => sanitize_inline_json(env.payload()),
            Format::Binary => URL_SAFE_NO_PAD.encode(env.payload()),
        })
    } else {
        None
    };
    NomenSummary {
        plain_name: filename.conventional_name(),
        human: filename.human.clone(),
        extension: filename.extension.clone(),
        version: env.version(),
        format: env.format(),
        signed: env.is_signed(),
        encrypted: env.is_encrypted(),
        is_reference: env.is_reference(),
        has_did: env.has_did(),
        sha256: hex(&env.digest()),
        signer_did,
        blob_name,
        blob_present_in_store,
        stored_bytes: (!env.is_reference()).then_some(env.payload().len()),
        inline_preview,
        raw_filename: raw_name.to_string(),
    }
}

pub fn scan_keys(dir: &Path) -> Result<Vec<KeyEntryInfo>> {
    let canonical = dir.canonicalize().context("cannot resolve directory")?;
    let euid = rustix::process::geteuid().as_raw();
    let mut keys = Vec::new();
    for item in fs::read_dir(&canonical).context("cannot list directory")? {
        let Ok(item) = item else { continue };
        let Ok(ft) = item.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let path = item.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "key" | "pub") {
            continue;
        }
        let Ok(meta) = item.metadata() else { continue };
        if meta.len() > 128 {
            continue;
        }
        let perms_octal = meta.mode() & 0o777;
        let owner_ok = meta.uid() == euid;
        let is_secret_ext = ext == "key";
        let perms_ok = !is_secret_ext || (owner_ok && (perms_octal & 0o077 == 0));

        // Peek only at the key type prefix and (for public keys) derive DID. Never retain secret bytes.
        let (kind_label, is_secret, did, error) = match Source::open(&path)
            .and_then(|s| s.read_bounded(128, false))
            .map(Zeroizing::new)
        {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).unwrap_or("");
                if text.starts_with("nomen-ed25519-secret-v1:") {
                    let valid = crypto::decode_key("ed25519-secret", &bytes);
                    match valid {
                        Ok(seed) => {
                            let vk = SigningKey::from_bytes(&seed).verifying_key();
                            let d = if perms_ok {
                                did::from_public_key(&vk).ok()
                            } else {
                                None
                            };
                            (
                                "ed25519-secret".into(),
                                true,
                                d,
                                (!perms_ok).then(|| format!("insecure perms {perms_octal:04o}")),
                            )
                        }
                        Err(e) => ("ed25519-secret".into(), true, None, Some(format!("{e:#}"))),
                    }
                } else if text.starts_with("nomen-x25519-secret-v1:") {
                    let valid = crypto::decode_key("x25519-secret", &bytes);
                    (
                        "x25519-secret".into(),
                        true,
                        None,
                        valid.err().map(|e| format!("{e:#}")).or_else(|| {
                            (!perms_ok).then(|| format!("insecure perms {perms_octal:04o}"))
                        }),
                    )
                } else if text.starts_with("nomen-ed25519-public-v1:") {
                    match crypto::decode_key("ed25519-public", &bytes)
                        .and_then(|b| did::validate_key(&b))
                        .and_then(|vk| did::from_public_key(&vk))
                    {
                        Ok(id) => ("ed25519-public".into(), false, Some(id), None),
                        Err(e) => ("ed25519-public".into(), false, None, Some(format!("{e:#}"))),
                    }
                } else if text.starts_with("nomen-x25519-public-v1:") {
                    match crypto::decode_key("x25519-public", &bytes)
                        .and_then(|b| crypto::recipient_public(&b).map(|_| ()))
                    {
                        Ok(()) => ("x25519-public".into(), false, None, None),
                        Err(e) => ("x25519-public".into(), false, None, Some(format!("{e:#}"))),
                    }
                } else {
                    continue;
                }
            }
            Err(e) => (
                "unreadable".into(),
                is_secret_ext,
                None,
                Some(format!("{e:#}")),
            ),
        };
        keys.push(KeyEntryInfo {
            name: name.to_string(),
            path,
            kind_label,
            is_secret,
            perms_octal,
            perms_ok,
            owner_ok,
            did,
            error,
        });
    }
    keys.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(keys)
}

fn check_file_internal(
    path: &Path,
    session: &SessionConfig,
    extract: bool,
    allow_optional_store: bool,
) -> Result<(VerificationReport, Option<ExtractedPayload>)> {
    let mut source =
        Source::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let filename = Filename::parse(source.name()?)?;
    let env = &filename.envelope;

    let mut missing = Vec::new();
    if env.is_signed() && session.trusted_key.is_none() && session.trusted_did.is_none() {
        missing.push("trusted signer key or DID (Session tab)");
    }
    if env.is_reference() && session.store_dir.is_none() {
        missing.push("store directory (Session tab)");
    }
    if extract && env.is_encrypted() && session.decrypt_key.is_none() {
        missing.push("recipient secret key (Session tab)");
    }
    ensure!(
        missing.is_empty(),
        "missing required {}",
        missing.join(" and ")
    );
    ensure!(
        !session.require_signature || env.is_signed(),
        "signature is required, but this envelope is unsigned"
    );
    ensure!(
        !(session.trusted_key.is_some() && session.trusted_did.is_some()),
        "pin either a trusted public key OR a trusted DID, not both"
    );
    ensure!(
        env.is_encrypted() || session.decrypt_key.is_none() || allow_optional_store,
        "recipient secret key was configured for an unencrypted envelope"
    );

    let public = if let Some(identifier) = &session.trusted_did {
        Some(did::resolve(identifier)?)
    } else if let Some(key_path) = &session.trusted_key {
        let bytes = read_key_bytes(key_path, "ed25519-public", false)?;
        Some(VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")?)
    } else {
        None
    };

    let signature = if let Some(vk) = &public {
        crypto::verify_signature(env, &filename.human, &filename.extension, vk)?;
        CheckStatus::Valid
    } else {
        CheckStatus::Absent
    };

    ensure!(
        source.digest()? == env.digest(),
        "file content does not match the embedded SHA-256 digest"
    );

    let external = if env.is_reference() {
        let store_path = session
            .store_dir
            .as_deref()
            .context("reference mode requires a store directory")?;
        Some(store::load(store_path, env)?)
    } else {
        if !allow_optional_store {
            ensure!(
                session.store_dir.is_none(),
                "store directory is set for an embedded payload"
            );
        }
        None
    };
    let reference = if external.is_some() {
        CheckStatus::Valid
    } else {
        CheckStatus::Absent
    };

    let mut encryption = if env.is_encrypted() {
        CheckStatus::NotChecked
    } else {
        CheckStatus::Absent
    };

    let payload_bytes = if let Some(dec_path) = &session.decrypt_key
        && env.is_encrypted()
    {
        let secret = crypto::recipient_secret(&*read_key_bytes(dec_path, "x25519-secret", true)?)?;
        let plaintext = if let Some(blob) = &external {
            crypto::decrypt_reference(env, blob, &filename.human, &filename.extension, &secret)?
        } else {
            crypto::decrypt(env, &filename.human, &filename.extension, &secret)?
        };
        encryption = CheckStatus::Valid;
        Some(plaintext)
    } else if extract {
        Some(external.unwrap_or_else(|| Zeroizing::new(env.payload().to_vec())))
    } else {
        None
    };

    source.check_stable()?;

    let signer_did = if env.has_did() || session.trusted_did.is_some() {
        public.as_ref().map(did::from_public_key).transpose()?
    } else {
        None
    };
    let mut notes = Vec::new();
    if signature == CheckStatus::Absent {
        notes.push("Unsigned: content digest checks consistency only, not sender identity.".into());
    }
    if encryption == CheckStatus::NotChecked {
        notes.push(
            "Encryption not checked: set a recipient secret key in Session to authenticate.".into(),
        );
    }
    if reference == CheckStatus::Valid && encryption == CheckStatus::NotChecked {
        notes.push(
            "Reference blob hash matches; ciphertext contents remain unauthenticated.".into(),
        );
    }

    let report = VerificationReport {
        path: source.path(),
        name: filename.conventional_name(),
        content: CheckStatus::Matches,
        signature,
        encryption,
        reference,
        sha256: hex(&env.digest()),
        signer_did,
        notes,
    };

    let extracted = payload_bytes.map(|bytes| ExtractedPayload {
        verification: report.clone(),
        format: env.format(),
        bytes,
    });
    Ok((report, extracted))
}

pub fn verify_file(path: &Path, session: &SessionConfig) -> Result<VerificationReport> {
    let (report, _) = check_file_internal(path, session, false, true)?;
    Ok(report)
}

pub fn batch_verify(entries: &[DirEntryInfo], session: &SessionConfig) -> Vec<BatchRow> {
    entries
        .iter()
        .filter(|e| e.is_nomen())
        .map(|entry| BatchRow {
            path: entry.path.clone(),
            name: entry.display_name.clone(),
            outcome: verify_file(&entry.path, session).map_err(|e| format!("{e:#}")),
        })
        .collect()
}

pub fn extract_file(path: &Path, session: &SessionConfig) -> Result<ExtractedPayload> {
    let (_, extracted) = check_file_internal(path, session, true, true)?;
    extracted.context("no verified metadata available")
}

pub fn save_extracted(path: &Path, payload: &ExtractedPayload) -> Result<PathBuf> {
    let resolved = new_output_path(path)?;
    write_new(&resolved, &payload.bytes)?;
    Ok(resolved)
}

pub fn run_strip(
    path: &Path,
    session: &SessionConfig,
    verify_first: bool,
    dry_run: bool,
) -> Result<(PathBuf, Option<VerificationReport>)> {
    let source = Source::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let filename = Filename::parse(source.name()?)?;
    let report = if verify_first {
        let (report, _) = check_file_internal(path, session, false, true)?;
        Some(report)
    } else {
        None
    };
    let dest = source.rename(&filename.conventional_name(), dry_run)?;
    Ok((dest, report))
}

fn split_source_parts(path: &str, stem_override: &str) -> Result<(String, String)> {
    ensure!(!path.trim().is_empty(), "select a source file");
    let p = Path::new(path.trim());
    let text = p.to_str().context("file paths must be UTF-8")?;
    ensure!(
        !text.ends_with('/') && !text.ends_with("/."),
        "expected a file path, not a directory"
    );
    let leaf = p
        .file_name()
        .and_then(|s| s.to_str())
        .context("expected a valid UTF-8 filename")?;
    ensure!(
        !leaf.contains("--nm"),
        "source already contains a Nomen marker; strip it first"
    );
    ensure!(!leaf.ends_with('.'), "source has an empty extension");
    let original = Path::new(leaf);
    let human = if stem_override.trim().is_empty() {
        original
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string()
    } else {
        stem_override.trim().to_string()
    };
    let extension = original
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    Ok((human, extension))
}

pub fn compute_budget(form: &EmbedForm) -> Result<BudgetInfo> {
    let (human, extension) = split_source_parts(&form.source_file, &form.stem_override)?;
    validate_parts(&human, &extension)
        .context("use an ASCII stem starting with a letter/digit and alphanumeric extension")?;
    let did_flag = form.sign && form.include_did;
    let used_bytes = if form.metadata_from_file {
        if form.metadata_file.trim().is_empty() {
            0
        } else {
            Source::open(Path::new(form.metadata_file.trim()))
                .map(|s| s.byte_len() as usize)
                .unwrap_or(0)
        }
    } else {
        form.metadata_text.len()
    };
    let json_valid = if form.format == Format::Json && !form.metadata_from_file {
        Some(serde_json::from_slice::<serde_json::Value>(form.metadata_text.as_bytes()).is_ok())
    } else {
        None
    };

    if did_flag && form.encrypt && !form.reference {
        return Ok(BudgetInfo {
            human,
            extension,
            max_payload_bytes: 0,
            used_bytes,
            fits: false,
            estimated_filename_bytes: MAX_FILENAME + 1,
            json_valid,
            warning: Some(
                "Embedded DID + Encryption requires Reference mode (press r to toggle).".into(),
            ),
        });
    }

    let max_payload_bytes = match payload_budget_v2(
        &human,
        &extension,
        form.sign,
        form.encrypt,
        did_flag,
        form.reference,
    ) {
        Ok(limit) => limit,
        Err(err) => {
            return Ok(BudgetInfo {
                human,
                extension,
                max_payload_bytes: 0,
                used_bytes,
                fits: false,
                estimated_filename_bytes: MAX_FILENAME + 1,
                json_valid,
                warning: Some(format!("{err:#}")),
            });
        }
    };

    let body_bytes = if form.reference {
        32
    } else {
        used_bytes + usize::from(form.encrypt) * ENCRYPTION_OVERHEAD
    } + usize::from(did_flag) * 32;
    let envelope_bytes =
        HEADER_LEN + body_bytes + usize::from(form.sign) * SIGNATURE_LEN + CHECKSUM_LEN;
    let b64_len = (envelope_bytes * 4).div_ceil(3);
    let suffix = extension.len() + usize::from(!extension.is_empty());
    let estimated_filename_bytes = human.len() + MARKER.len() + b64_len + suffix;

    let fits = used_bytes <= max_payload_bytes;
    let warning = if !fits {
        let over = used_bytes - max_payload_bytes;
        if !form.reference && used_bytes <= MAX_REFERENCE_PAYLOAD {
            Some(format!(
                "Over budget by {over} B — toggle Reference mode (r) or shorten stem/metadata."
            ))
        } else {
            Some(format!("Over budget by {over} B — maximum is 1 MiB."))
        }
    } else if json_valid == Some(false) {
        Some("Metadata is not valid JSON — fix syntax or switch format to Binary.".into())
    } else {
        None
    };

    Ok(BudgetInfo {
        human,
        extension,
        max_payload_bytes,
        used_bytes,
        fits,
        estimated_filename_bytes,
        json_valid,
        warning,
    })
}

pub fn run_embed(form: &EmbedForm, session: &SessionConfig, dry_run: bool) -> Result<EmbedOutcome> {
    let source_path = PathBuf::from(form.source_file.trim());
    let mut source = Source::open(&source_path)
        .with_context(|| format!("cannot open source {}", source_path.display()))?;
    let (human, extension) = split_source_parts(form.source_file.trim(), &form.stem_override)?;
    validate_parts(&human, &extension)?;
    let did_flag = form.sign && form.include_did;
    ensure!(
        !(did_flag && form.encrypt && !form.reference),
        "embedded DID + encryption requires Reference mode"
    );
    let limit = payload_budget_v2(
        &human,
        &extension,
        form.sign,
        form.encrypt,
        did_flag,
        form.reference,
    )?;

    let store_path = if form.reference {
        let s = session
            .store_dir
            .as_deref()
            .context("Reference mode requires a store directory (configure in Session tab)")?;
        Some(private_directory(s)?)
    } else {
        None
    };
    let signing_key = if form.sign {
        let k = session
            .sign_key
            .as_deref()
            .context("Signing requires a signing secret key (configure in Session tab)")?;
        Some(read_signing_key(k)?)
    } else {
        None
    };
    let recipient = if form.encrypt {
        let r = session
            .recipient_pub
            .as_deref()
            .context("Encryption requires a recipient public key (configure in Session tab)")?;
        Some(crypto::recipient_public(&*read_key_bytes(
            r,
            "x25519-public",
            false,
        )?)?)
    } else {
        None
    };

    let payload = if form.metadata_from_file {
        let mp = Path::new(form.metadata_file.trim());
        ensure!(
            !form.metadata_file.trim().is_empty(),
            "enter a metadata file path"
        );
        let meta =
            Source::open(mp).with_context(|| format!("cannot open metadata {}", mp.display()))?;
        ensure!(
            meta.byte_len() <= limit as u64,
            "metadata exceeds {limit}-byte budget ({} bytes)",
            meta.byte_len()
        );
        Zeroizing::new(meta.read_bounded(limit, false)?)
    } else {
        let bytes = Zeroizing::new(form.metadata_text.as_bytes().to_vec());
        ensure!(
            bytes.len() <= limit,
            "metadata exceeds {limit}-byte budget ({} bytes)",
            bytes.len()
        );
        bytes
    };

    let created = crypto::create_extended(
        &payload,
        CreateOptions {
            digest: source.digest()?,
            format: form.format,
            human: &human,
            extension: &extension,
            signing_key: signing_key.as_ref(),
            recipient: recipient.as_ref(),
        },
        did_flag,
        form.reference,
    )?;
    let version = created.envelope.version();
    let reference_digest = created.envelope.reference_digest();
    let signer_did = if did_flag {
        signing_key
            .as_ref()
            .map(|sk| did::from_public_key(&sk.verifying_key()))
            .transpose()?
    } else {
        None
    };
    let filename = Filename {
        human,
        extension,
        envelope: created.envelope,
    }
    .encode()?;
    source.plan_rename(&filename)?;
    let blob_path = if let (Some(store), Some(blob), Some(digest)) =
        (&store_path, &created.external, reference_digest)
    {
        let p = store::blob_path(store, &digest);
        ensure!(
            source.path() != p,
            "cannot rename the blob this reference depends on"
        );
        store::publish_or_check(store, &digest, blob, dry_run)?;
        Some(p)
    } else {
        None
    };
    let destination_path = source.rename(&filename, dry_run)?;
    Ok(EmbedOutcome {
        source_path,
        destination_path,
        filename_bytes: filename.len(),
        filename,
        payload_bytes: payload.len(),
        max_payload_bytes: limit,
        blob_path,
        dry_run,
        version,
        signer_did,
    })
}

pub fn generate_keypair(kind: KeyPairKind, prefix: &Path) -> Result<GeneratedKeys> {
    let text = prefix.to_str().context("prefix must be UTF-8")?;
    ensure!(
        !text.trim().is_empty()
            && prefix.file_name().is_some()
            && !text.ends_with('/')
            && !text.ends_with("/."),
        "provide a key prefix name (for example: signer)"
    );
    let secret_path =
        new_output_path(Path::new(&format!("{text}.key"))).context("cannot create secret key")?;
    let public_path =
        new_output_path(Path::new(&format!("{text}.pub"))).context("cannot create public key")?;
    ensure!(
        secret_path != public_path,
        "public and secret destinations must differ"
    );

    let (secret_bytes, public_bytes, identifier) = match kind {
        KeyPairKind::Signing => {
            let seed = crypto::random_seed()?;
            let public = SigningKey::from_bytes(&seed).verifying_key();
            (
                seed,
                public.to_bytes().to_vec(),
                Some(did::from_public_key(&public)?),
            )
        }
        KeyPairKind::Recipient => {
            let (secret, public) = crypto::generate_recipient()?;
            (
                Zeroizing::new(secret.to_bytes().into()),
                public.to_bytes().to_vec(),
                None,
            )
        }
    };
    write_new(
        &secret_path,
        crypto::encode_key(kind.secret_type(), &*secret_bytes).as_bytes(),
    )?;
    write_new(
        &public_path,
        crypto::encode_key(kind.public_type(), &public_bytes).as_bytes(),
    )
    .context("secret key saved; recover public key from Key tab")?;

    Ok(GeneratedKeys {
        kind,
        secret_path,
        public_path,
        did: identifier,
    })
}

pub fn recover_public_key(secret_path: &Path, output_path: &Path) -> Result<(PathBuf, String)> {
    let bytes = read_raw_key(secret_path, true)?;
    let kind = if bytes.starts_with(b"nomen-x25519-secret-v1:") {
        KeyPairKind::Recipient
    } else if bytes.starts_with(b"nomen-ed25519-secret-v1:") {
        KeyPairKind::Signing
    } else {
        anyhow::bail!("expected a typed Nomen secret key file");
    };
    let seed = crypto::decode_key(kind.secret_type(), &bytes)?;
    let public = match kind {
        KeyPairKind::Signing => SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        KeyPairKind::Recipient => X25519HkdfSha256::sk_to_pk(&crypto::recipient_secret(&seed)?)
            .to_bytes()
            .to_vec(),
    };
    let resolved = new_output_path(output_path)?;
    write_new(
        &resolved,
        crypto::encode_key(kind.public_type(), &public).as_bytes(),
    )?;
    Ok((resolved, kind.public_type().to_string()))
}

pub fn resolve_did_pretty(identifier: &str) -> Result<String> {
    let doc = did::document(identifier.trim())?;
    serde_json::to_string_pretty(&doc).context("cannot serialize DID document")
}

pub fn cli_verify_command(path: &Path, session: &SessionConfig) -> String {
    let mut parts = vec![
        "nomen".into(),
        "verify".into(),
        shell_quote(&path.display().to_string()),
    ];
    if let Some(id) = &session.trusted_did {
        parts.push("--did".into());
        parts.push(shell_quote(id));
    } else if let Some(key) = &session.trusted_key {
        parts.push("--key".into());
        parts.push(shell_quote(&key.display().to_string()));
    }
    if let Some(store) = &session.store_dir {
        parts.push("--store".into());
        parts.push(shell_quote(&store.display().to_string()));
    }
    if let Some(dec) = &session.decrypt_key {
        parts.push("--decrypt".into());
        parts.push(shell_quote(&dec.display().to_string()));
    }
    if session.require_signature {
        parts.push("--require-signature".into());
    }
    parts.join(" ")
}

pub fn cli_embed_command(form: &EmbedForm, session: &SessionConfig) -> String {
    let mut parts = vec![
        "nomen".into(),
        "embed".into(),
        shell_quote(form.source_file.trim()),
    ];
    if form.metadata_from_file {
        parts.push(shell_quote(form.metadata_file.trim()));
    } else {
        parts.push("--data".into());
        parts.push(shell_quote(&form.metadata_text));
    }
    if !form.stem_override.trim().is_empty() {
        parts.push("--name".into());
        parts.push(shell_quote(form.stem_override.trim()));
    }
    if form.format == Format::Binary {
        parts.push("--format".into());
        parts.push("binary".into());
    }
    if form.sign {
        parts.push("--sign".into());
        parts.push(
            session
                .sign_key
                .as_ref()
                .map(|p| shell_quote(&p.display().to_string()))
                .unwrap_or_else(|| "<SIGN_KEY>".into()),
        );
        if form.include_did {
            parts.push("--include-did".into());
        }
    }
    if form.encrypt {
        parts.push("--encrypt".into());
        parts.push(
            session
                .recipient_pub
                .as_ref()
                .map(|p| shell_quote(&p.display().to_string()))
                .unwrap_or_else(|| "<RECIPIENT_PUB>".into()),
        );
    }
    if form.reference {
        parts.push("--reference".into());
        parts.push("--store".into());
        parts.push(
            session
                .store_dir
                .as_ref()
                .map(|p| shell_quote(&p.display().to_string()))
                .unwrap_or_else(|| "<STORE_DIR>".into()),
        );
    }
    parts.join(" ")
}

pub fn inspect_envelope_direct(name: &str) -> Result<Envelope> {
    Ok(Filename::parse(name)?.envelope)
}
