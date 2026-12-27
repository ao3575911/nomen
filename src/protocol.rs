//! Canonical, bounded v1 and v2 encoding. All integer fields use network byte order.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;

pub const MARKER: &str = "--nm1--";
pub const MARKER_V2: &str = "--nm2--";
pub const REFERENCE: u8 = 1;
pub const DID: u8 = 2;
pub const MAX_REFERENCE_PAYLOAD: usize = 1024 * 1024;
pub const MAX_FILENAME: usize = 255;
pub const MAX_ENVELOPE: usize = 185;
pub const HEADER_LEN: usize = 40;
pub const SIGNATURE_LEN: usize = 64;
pub const ENCRYPTION_OVERHEAD: usize = 48;
pub const CHECKSUM_LEN: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Binary,
    Json,
}

impl Format {
    pub fn validate(self, payload: &[u8]) -> Result<()> {
        if self == Self::Json {
            let _: serde_json::Value = serde_json::from_slice(payload)
                .context("metadata is not valid JSON; use --format binary for arbitrary bytes")?;
        }
        Ok(())
    }
}

/// Fields are private so callers cannot bypass wire-format invariants.
#[derive(Clone, Debug)]
pub struct Envelope {
    header: [u8; HEADER_LEN],
    payload: Vec<u8>,
    signature: Option<[u8; SIGNATURE_LEN]>,
}

impl Envelope {
    pub(crate) fn header(
        digest: [u8; 32],
        format: Format,
        signed: bool,
        encrypted: bool,
        body_len: usize,
    ) -> Result<[u8; HEADER_LEN]> {
        let total = HEADER_LEN + body_len + CHECKSUM_LEN + usize::from(signed) * SIGNATURE_LEN;
        ensure!(
            total <= MAX_ENVELOPE,
            "envelope exceeds the filename payload budget ({total} bytes)"
        );
        let mut header = [0u8; HEADER_LEN];
        header[..6].copy_from_slice(&[
            1,
            0,
            1,
            u8::from(signed),
            u8::from(encrypted),
            u8::from(format == Format::Json),
        ]);
        header[6..8].copy_from_slice(&(body_len as u16).to_be_bytes());
        header[8..].copy_from_slice(&digest);
        Ok(header)
    }

    pub(crate) fn new(
        header: [u8; HEADER_LEN],
        payload: Vec<u8>,
        signature: Option<[u8; 64]>,
    ) -> Self {
        Self {
            header,
            payload,
            signature,
        }
    }

    pub fn digest(&self) -> [u8; 32] {
        self.header[8..].try_into().expect("fixed-size digest")
    }
    pub fn version(&self) -> u8 {
        self.header[0]
    }
    pub fn is_reference(&self) -> bool {
        self.header[0] == 2 && self.header[1] & REFERENCE != 0
    }
    pub fn has_did(&self) -> bool {
        self.header[0] == 2 && self.header[1] & DID != 0
    }
    pub fn signer_key(&self) -> Option<[u8; 32]> {
        self.has_did().then(|| {
            self.payload[..32]
                .try_into()
                .expect("validated identity length")
        })
    }
    pub fn reference_digest(&self) -> Option<[u8; 32]> {
        self.is_reference().then(|| {
            self.payload()
                .try_into()
                .expect("validated reference length")
        })
    }
    pub fn format(&self) -> Format {
        if self.header[5] == 1 {
            Format::Json
        } else {
            Format::Binary
        }
    }
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }
    pub fn is_encrypted(&self) -> bool {
        self.header[4] == 1
    }
    /// Inline stored bytes or the 32-byte address for a reference, excluding any DID.
    pub fn payload(&self) -> &[u8] {
        &self.payload[if self.has_did() { 32 } else { 0 }..]
    }
    pub(crate) fn header_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }
    pub(crate) fn signature(&self) -> Option<&[u8; 64]> {
        self.signature.as_ref()
    }

    pub(crate) fn unsigned_bytes(&self) -> Vec<u8> {
        let mut bytes = self.header.to_vec();
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.unsigned_bytes();
        if let Some(signature) = self.signature {
            bytes.extend_from_slice(&signature);
        }
        bytes.extend_from_slice(&crc32fast::hash(&bytes).to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            (HEADER_LEN + CHECKSUM_LEN..=MAX_ENVELOPE).contains(&bytes.len()),
            "invalid envelope length"
        );
        let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
        ensure!(
            crc32fast::hash(body).to_be_bytes() == checksum,
            "envelope checksum mismatch"
        );
        ensure!(matches!(body[0], 1 | 2), "unsupported envelope version");
        ensure!(
            if body[0] == 1 {
                body[1] == 0
            } else {
                body[1] != 0 && body[1] & !(REFERENCE | DID) == 0
            },
            "unsupported envelope flags"
        );
        ensure!(body[2] == 1, "unsupported hash algorithm");
        ensure!(body[3] <= 1, "unsupported signature algorithm");
        ensure!(body[4] <= 1, "unsupported encryption algorithm");
        ensure!(body[5] <= 1, "unsupported payload format");
        let payload_len = u16::from_be_bytes([body[6], body[7]]) as usize;
        let signed = body[3] == 1;
        let expected = HEADER_LEN + payload_len + usize::from(signed) * SIGNATURE_LEN;
        ensure!(
            body.len() == expected,
            "envelope length field mismatch or trailing bytes"
        );
        let identity_len = if body[0] == 2 && body[1] & DID != 0 {
            32
        } else {
            0
        };
        let reference = body[0] == 2 && body[1] & REFERENCE != 0;
        ensure!(payload_len >= identity_len, "truncated identity");
        if identity_len != 0 {
            ensure!(signed, "DID envelopes must be signed");
            crate::did::validate_key(
                body[HEADER_LEN..HEADER_LEN + 32]
                    .try_into()
                    .expect("checked identity size"),
            )?;
        }
        ensure!(
            !reference || payload_len == identity_len + 32,
            "reference address must be exactly 32 bytes"
        );
        ensure!(
            reference || body[4] == 0 || payload_len >= identity_len + ENCRYPTION_OVERHEAD,
            "truncated encrypted payload"
        );
        let header = body[..HEADER_LEN].try_into().expect("checked header size");
        let payload = body[HEADER_LEN..HEADER_LEN + payload_len].to_vec();
        let signature = if signed {
            Some(
                body[HEADER_LEN + payload_len..]
                    .try_into()
                    .expect("checked signature size"),
            )
        } else {
            None
        };
        let envelope = Self {
            header,
            payload,
            signature,
        };
        if !envelope.is_encrypted() && !envelope.is_reference() {
            envelope.format().validate(envelope.payload())?;
        }
        Ok(envelope)
    }
}

#[derive(Clone, Debug)]
pub struct Filename {
    pub human: String,
    pub extension: String,
    pub envelope: Envelope,
}

impl Filename {
    pub fn encode(&self) -> Result<String> {
        validate_parts(&self.human, &self.extension)?;
        let token = URL_SAFE_NO_PAD.encode(self.envelope.to_bytes());
        let suffix = if self.extension.is_empty() {
            String::new()
        } else {
            format!(".{}", self.extension)
        };
        let marker = if self.envelope.version() == 1 {
            MARKER
        } else {
            MARKER_V2
        };
        let name = format!("{}{marker}{token}{suffix}", self.human);
        ensure!(
            name.len() <= MAX_FILENAME,
            "filename needs {} bytes; maximum is {MAX_FILENAME}. Shorten the name or metadata",
            name.len()
        );
        Ok(name)
    }

    pub fn parse(name: &str) -> Result<Self> {
        ensure!(
            name.len() <= MAX_FILENAME && name.is_ascii(),
            "filename must contain at most 255 ASCII bytes"
        );
        // The first generic marker determines the version; token bytes may contain marker-like strings.
        let (human, rest) = name
            .split_once("--nm")
            .context("not a Nomen filename (missing --nm1-- or --nm2--)")?;
        let (version, rest) = if let Some(rest) = rest.strip_prefix("1--") {
            (1, rest)
        } else if let Some(rest) = rest.strip_prefix("2--") {
            (2, rest)
        } else {
            bail!("unsupported filename protocol version")
        };
        let (token, extension) = rest.split_once('.').unwrap_or((rest, ""));
        ensure!(!rest.ends_with('.'), "empty extension delimiter");
        validate_parts(human, extension)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .context("invalid canonical base64url envelope")?;
        ensure!(
            URL_SAFE_NO_PAD.encode(&bytes) == token,
            "noncanonical base64url envelope"
        );
        let envelope = Envelope::from_bytes(&bytes)?;
        ensure!(
            envelope.version() == version,
            "filename marker and envelope version disagree"
        );
        Ok(Self {
            human: human.into(),
            extension: extension.into(),
            envelope,
        })
    }

    pub fn conventional_name(&self) -> String {
        if self.extension.is_empty() {
            self.human.clone()
        } else {
            format!("{}.{}", self.human, self.extension)
        }
    }
}

pub fn validate_parts(human: &str, extension: &str) -> Result<()> {
    ensure!(
        !human.is_empty() && human.len() <= MAX_FILENAME,
        "human name must contain 1–255 ASCII bytes"
    );
    ensure!(
        human.as_bytes()[0].is_ascii_alphanumeric(),
        "human name must start with an ASCII letter or digit"
    );
    ensure!(
        human
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "human name contains unsafe characters"
    );
    ensure!(
        !human.ends_with('.') && !human.contains("..") && !human.contains("--nm"),
        "human name contains a reserved sequence"
    );
    let device = human.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(device.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (device.len() == 4
            && (device.starts_with("COM") || device.starts_with("LPT"))
            && matches!(device.as_bytes()[3], b'1'..=b'9'))
    {
        bail!("human name is a reserved Windows device name");
    }
    ensure!(extension.len() <= MAX_FILENAME, "extension too long");
    ensure!(
        extension.is_empty()
            || extension
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())),
        "extension must contain ASCII alphanumeric segments separated by dots"
    );
    Ok(())
}

/// Length-delimited binding for the visible name, excluding directory location.
pub(crate) fn name_binding(human: &str, extension: &str) -> Result<Vec<u8>> {
    validate_parts(human, extension)?;
    let mut out = Vec::new();
    out.extend_from_slice(&(human.len() as u16).to_be_bytes());
    out.extend_from_slice(human.as_bytes());
    out.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    out.extend_from_slice(extension.as_bytes());
    Ok(out)
}

pub fn payload_budget(
    human: &str,
    extension: &str,
    signed: bool,
    encrypted: bool,
) -> Result<usize> {
    payload_budget_v2(human, extension, signed, encrypted, false, false)
}

pub fn payload_budget_v2(
    human: &str,
    extension: &str,
    signed: bool,
    encrypted: bool,
    did: bool,
    reference: bool,
) -> Result<usize> {
    ensure!(!did || signed, "DID envelopes require a signature");
    validate_parts(human, extension)?;
    let suffix = extension.len() + usize::from(!extension.is_empty());
    let chars = MAX_FILENAME
        .checked_sub(human.len() + MARKER.len() + suffix)
        .context("human name and extension leave no envelope space")?;
    let overhead = HEADER_LEN
        + CHECKSUM_LEN
        + usize::from(signed) * SIGNATURE_LEN
        + usize::from(encrypted && !reference) * ENCRYPTION_OVERHEAD
        + usize::from(did) * 32;
    let available = (chars * 3 / 4)
        .checked_sub(overhead)
        .context("name is too long for the selected cryptographic mode")?;
    if reference {
        ensure!(
            available >= 32,
            "name is too long for the reference address and selected cryptographic mode"
        );
        Ok(MAX_REFERENCE_PAYLOAD)
    } else {
        Ok(available)
    }
}
