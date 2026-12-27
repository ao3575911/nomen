//! Established crypto constructions; no bespoke key agreement or AEAD scheme.
use crate::protocol::{
    DID, ENCRYPTION_OVERHEAD, Envelope, Format, MAX_REFERENCE_PAYLOAD, REFERENCE, name_binding,
    payload_budget_v2,
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type RecipientSecret = <X25519HkdfSha256 as Kem>::PrivateKey;
pub type RecipientPublic = <X25519HkdfSha256 as Kem>::PublicKey;
const SIGN_DOMAIN: &[u8] = b"Nomen/v1/signature\0";
const HPKE_INFO: &[u8] = b"Nomen/v1/recipient\0";
const AAD_DOMAIN: &[u8] = b"Nomen/v1/aad\0";

fn signature_domain(version: u8) -> &'static [u8] {
    if version == 1 {
        SIGN_DOMAIN
    } else {
        b"Nomen/v2/signature\0"
    }
}

fn hpke_info(header: &[u8; 40]) -> &'static [u8] {
    if header[0] == 1 {
        HPKE_INFO
    } else if header[1] & REFERENCE != 0 {
        b"Nomen/v2/reference\0"
    } else {
        b"Nomen/v2/recipient\0"
    }
}

fn aad(
    header: &[u8; 40],
    identity: Option<&[u8; 32]>,
    human: &str,
    extension: &str,
) -> Result<Vec<u8>> {
    let mut bytes = if header[0] == 1 {
        AAD_DOMAIN.to_vec()
    } else {
        b"Nomen/v2/aad\0".to_vec()
    };
    bytes.extend_from_slice(&name_binding(human, extension)?);
    bytes.extend_from_slice(header);
    if let Some(identity) = identity {
        bytes.extend_from_slice(identity);
    }
    Ok(bytes)
}

pub fn random_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
    Ok(seed)
}

pub fn generate_recipient() -> Result<(RecipientSecret, RecipientPublic)> {
    let seed = random_seed()?;
    Ok(X25519HkdfSha256::derive_keypair(seed.as_ref()))
}

pub struct CreateOptions<'a> {
    pub digest: [u8; 32],
    pub format: Format,
    pub human: &'a str,
    pub extension: &'a str,
    pub signing_key: Option<&'a SigningKey>,
    pub recipient: Option<&'a RecipientPublic>,
}

pub fn create(payload: &[u8], options: CreateOptions<'_>) -> Result<Envelope> {
    Ok(create_extended(payload, options, false, false)?.envelope)
}

pub struct Created {
    pub envelope: Envelope,
    pub external: Option<Zeroizing<Vec<u8>>>,
}

pub fn create_extended(
    payload: &[u8],
    options: CreateOptions<'_>,
    did: bool,
    reference: bool,
) -> Result<Created> {
    let budget = payload_budget_v2(
        options.human,
        options.extension,
        options.signing_key.is_some(),
        options.recipient.is_some(),
        did,
        reference,
    )?;
    ensure!(
        payload.len() <= budget,
        "metadata is {} bytes; this filename/mode permits {budget} bytes",
        payload.len()
    );
    options.format.validate(payload)?;
    let identity = if did {
        let key = options
            .signing_key
            .context("DID requires a signing key")?
            .verifying_key();
        crate::did::validate_key(&key.to_bytes())?;
        Some(key.to_bytes())
    } else {
        None
    };
    let mut header = Envelope::header(
        options.digest,
        options.format,
        options.signing_key.is_some(),
        options.recipient.is_some(),
        usize::from(did) * 32
            + if reference {
                32
            } else {
                payload.len() + usize::from(options.recipient.is_some()) * ENCRYPTION_OVERHEAD
            },
    )?;
    if did || reference {
        header[0] = 2;
        header[1] = (u8::from(reference) * REFERENCE) | (u8::from(did) * DID);
    }
    let binding = name_binding(options.human, options.extension)?;
    let body = if let Some(recipient) = options.recipient {
        let aad = aad(&header, identity.as_ref(), options.human, options.extension)?;
        let seed = random_seed()?;
        let mut rng = ChaCha20Rng::from_seed(*seed);
        let (enc, ciphertext) =
            hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                recipient,
                hpke_info(&header),
                payload,
                &aad,
                &mut rng,
            )
            .map_err(|e| anyhow!("recipient encryption failed: {e}"))?;
        let mut body = enc.to_bytes().to_vec();
        body.extend_from_slice(&ciphertext);
        body
    } else {
        payload.to_vec()
    };
    let mut stored = identity.map(|key| key.to_vec()).unwrap_or_default();
    let external = if reference {
        stored.extend_from_slice(&Sha256::digest(&body));
        Some(Zeroizing::new(body))
    } else {
        stored.extend_from_slice(&body);
        None
    };
    let envelope = Envelope::new(header, stored.clone(), None);
    let signature = options.signing_key.map(|key| {
        let mut message = signature_domain(header[0]).to_vec();
        message.extend_from_slice(&binding);
        message.extend_from_slice(&envelope.unsigned_bytes());
        key.sign(&message).to_bytes()
    });
    Ok(Created {
        envelope: Envelope::new(header, stored, signature),
        external,
    })
}

pub fn verify_signature(
    envelope: &Envelope,
    human: &str,
    extension: &str,
    key: &VerifyingKey,
) -> Result<()> {
    let signature = envelope
        .signature()
        .context("envelope is unsigned; a signature is required with --key or --did")?;
    if let Some(identity) = envelope.signer_key() {
        ensure!(
            identity == key.to_bytes(),
            "trusted signing key does not match the embedded DID"
        );
    }
    let mut message = signature_domain(envelope.version()).to_vec();
    message.extend_from_slice(&name_binding(human, extension)?);
    message.extend_from_slice(&envelope.unsigned_bytes());
    key.verify_strict(&message, &Signature::from_bytes(signature))
        .context("signature verification failed")
}

pub fn decrypt(
    envelope: &Envelope,
    human: &str,
    extension: &str,
    key: &RecipientSecret,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        !envelope.is_reference(),
        "reference mode requires an external blob"
    );
    decrypt_body(envelope, envelope.payload(), human, extension, key)
}

pub fn validate_reference(envelope: &Envelope, blob: &[u8]) -> Result<()> {
    let digest = envelope
        .reference_digest()
        .context("not a reference envelope")?;
    let overhead = usize::from(envelope.is_encrypted()) * ENCRYPTION_OVERHEAD;
    ensure!(
        blob.len() >= overhead && blob.len() <= MAX_REFERENCE_PAYLOAD + overhead,
        "invalid reference blob length"
    );
    ensure!(
        <[u8; 32]>::from(Sha256::digest(blob)) == digest,
        "reference blob SHA-256 mismatch"
    );
    if !envelope.is_encrypted() {
        envelope.format().validate(blob)?;
    }
    Ok(())
}

pub fn decrypt_reference(
    envelope: &Envelope,
    blob: &[u8],
    human: &str,
    extension: &str,
    key: &RecipientSecret,
) -> Result<Zeroizing<Vec<u8>>> {
    validate_reference(envelope, blob)?;
    decrypt_body(envelope, blob, human, extension, key)
}

fn decrypt_body(
    envelope: &Envelope,
    body: &[u8],
    human: &str,
    extension: &str,
    key: &RecipientSecret,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(envelope.is_encrypted(), "envelope is not encrypted");
    ensure!(
        body.len() >= ENCRYPTION_OVERHEAD,
        "truncated encrypted payload"
    );
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&body[..32])
        .map_err(|e| anyhow!("invalid encapsulated key: {e}"))?;
    let aad = aad(
        envelope.header_bytes(),
        envelope.signer_key().as_ref(),
        human,
        extension,
    )?;
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            key,
            &enc,
            hpke_info(envelope.header_bytes()),
            &body[32..],
            &aad,
        )
        .map_err(|_| anyhow!("decryption failed: wrong recipient key or altered envelope/name"))?,
    );
    envelope.format().validate(&plaintext)?;
    Ok(plaintext)
}

pub fn encode_key(kind: &str, bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "nomen-{kind}-v1:{}\n",
        URL_SAFE_NO_PAD.encode(bytes)
    ))
}

pub fn decode_key(kind: &str, bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let text = std::str::from_utf8(bytes).context("key file is not UTF-8")?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let prefix = format!("nomen-{kind}-v1:");
    let token = text
        .strip_prefix(&prefix)
        .context("wrong key type or unsupported key-file version")?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(token)
            .context("invalid key encoding")?,
    );
    ensure!(
        decoded.len() == 32 && URL_SAFE_NO_PAD.encode(&decoded) == token,
        "key must be exactly 32 canonically encoded bytes"
    );
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn recipient_secret(bytes: &[u8; 32]) -> Result<RecipientSecret> {
    RecipientSecret::from_bytes(bytes).map_err(|e| anyhow!("invalid recipient secret key: {e}"))
}

pub fn recipient_public(bytes: &[u8; 32]) -> Result<RecipientPublic> {
    RecipientPublic::from_bytes(bytes).map_err(|e| anyhow!("invalid recipient public key: {e}"))
}
