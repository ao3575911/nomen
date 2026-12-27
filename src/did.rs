//! Offline Ed25519 did:key profile: canonical base58btc multicodec 0xed.
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bounded public-key encoding, not a cryptographic primitive.
fn base58_encode(bytes: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = byte as u32;
        for digit in &mut digits {
            carry += u32::from(*digit) * 256;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry != 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut text = "1".repeat(bytes.iter().take_while(|&&b| b == 0).count());
    text.extend(
        digits
            .iter()
            .rev()
            .map(|&digit| ALPHABET[digit as usize] as char),
    );
    text
}

fn base58_decode(text: &str) -> Result<Vec<u8>> {
    ensure!(
        !text.is_empty() && text.len() <= 48,
        "invalid did:key encoding length"
    );
    let mut bytes = vec![0u8];
    for character in text.bytes() {
        let mut carry = ALPHABET
            .iter()
            .position(|&c| c == character)
            .context("invalid base58btc character in DID")? as u32;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry % 256) as u8;
            carry /= 256;
        }
        while carry != 0 {
            bytes.push((carry % 256) as u8);
            carry /= 256;
        }
    }
    let mut output = vec![0; text.bytes().take_while(|&c| c == b'1').count()];
    output.extend(bytes.iter().rev());
    ensure!(
        base58_encode(&output) == text,
        "noncanonical did:key encoding"
    );
    Ok(output)
}

pub fn validate_key(bytes: &[u8; 32]) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).context("invalid Ed25519 DID key")?;
    ensure!(
        !key.is_weak() && key.to_edwards().compress().to_bytes() == *bytes,
        "DID key must be canonical and must not have small order"
    );
    Ok(key)
}

pub fn from_public_key(key: &VerifyingKey) -> Result<String> {
    validate_key(&key.to_bytes())?;
    let mut multicodec = vec![0xed, 0x01];
    multicodec.extend_from_slice(key.as_bytes());
    Ok(format!("did:key:z{}", base58_encode(&multicodec)))
}

pub fn resolve(identifier: &str) -> Result<VerifyingKey> {
    ensure!(identifier.len() <= 64, "DID exceeds supported length");
    let encoded = identifier
        .strip_prefix("did:key:z")
        .context("only canonical base58btc Ed25519 did:key identifiers are supported")?;
    let bytes = base58_decode(encoded)?;
    ensure!(
        bytes.len() == 34 && bytes[..2] == [0xed, 0x01],
        "DID must use the Ed25519 public-key multicodec"
    );
    let key = validate_key(bytes[2..].try_into().expect("checked key length"))?;
    ensure!(from_public_key(&key)? == identifier, "noncanonical DID");
    Ok(key)
}

/// Signature-only DID document; no conversion into recipient encryption keys.
pub fn document(identifier: &str) -> Result<Value> {
    resolve(identifier)?;
    let multibase = identifier
        .strip_prefix("did:key:")
        .expect("validated prefix");
    let method = format!("{identifier}#{multibase}");
    Ok(json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": identifier,
        "verificationMethod": [{"id": method, "type": "Multikey", "controller": identifier, "publicKeyMultibase": multibase}],
        "authentication": [method], "assertionMethod": [method],
        "capabilityInvocation": [method], "capabilityDelegation": [method]
    }))
}
