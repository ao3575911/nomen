use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hpke::{Kem, kem::X25519HkdfSha256};
use nomen::{
    crypto::{self, CreateOptions},
    protocol::{Envelope, Filename, Format, MAX_FILENAME, payload_budget, validate_parts},
};
use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn make(
    payload: &[u8],
    signing: Option<&SigningKey>,
    recipient: Option<&crypto::RecipientPublic>,
) -> Envelope {
    crypto::create(
        payload,
        CreateOptions {
            digest: Sha256::digest(b"file").into(),
            format: Format::Binary,
            human: "report",
            extension: "pdf",
            signing_key: signing,
            recipient,
        },
    )
    .unwrap()
}

fn rechecksum(mut bytes: Vec<u8>) -> Vec<u8> {
    let end = bytes.len() - 4;
    let checksum = crc32fast::hash(&bytes[..end]).to_be_bytes();
    bytes[end..].copy_from_slice(&checksum);
    bytes
}

#[test]
fn independent_python_openssl_conformance_vectors() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let seed: [u8; 32] = unhex(fixture["test_signing_seed_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let key = SigningKey::from_bytes(&seed);
    let public = VerifyingKey::from_bytes(
        &unhex(fixture["test_public_key_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    )
    .unwrap();
    for v in fixture["vectors"].as_array().unwrap() {
        let expected = unhex(v["envelope_hex"].as_str().unwrap());
        let human = v["human"].as_str().unwrap();
        let extension = v["extension"].as_str().unwrap();
        let signed = v["signed"].as_bool().unwrap();
        let content = unhex(v["content_hex"].as_str().unwrap());
        let payload = unhex(v["payload_hex"].as_str().unwrap());
        let envelope = crypto::create(
            &payload,
            CreateOptions {
                digest: Sha256::digest(&content).into(),
                format: if v["format"] == 1 {
                    Format::Json
                } else {
                    Format::Binary
                },
                human,
                extension,
                signing_key: signed.then_some(&key),
                recipient: None,
            },
        )
        .unwrap();
        assert_eq!(envelope.to_bytes(), expected, "{}", v["label"]);
        let filename = Filename {
            human: human.into(),
            extension: extension.into(),
            envelope,
        }
        .encode()
        .unwrap();
        assert_eq!(filename, v["filename"].as_str().unwrap());
        let parsed = Filename::parse(&filename).unwrap();
        assert_eq!(parsed.envelope.payload(), payload);
        if signed {
            crypto::verify_signature(&parsed.envelope, human, extension, &public).unwrap();
        }
    }
}

#[test]
fn every_mode_honors_exact_filename_budget() {
    let signing = SigningKey::from_bytes(&[7; 32]);
    let (_, recipient) = X25519HkdfSha256::derive_keypair(&[9; 32]);
    for name_len in 1..=180 {
        let human = "a".repeat(name_len);
        for signed in [false, true] {
            for encrypted in [false, true] {
                let Ok(budget) = payload_budget(&human, "pdf", signed, encrypted) else {
                    continue;
                };
                let options = || CreateOptions {
                    digest: [0; 32],
                    format: Format::Binary,
                    human: &human,
                    extension: "pdf",
                    signing_key: signed.then_some(&signing),
                    recipient: encrypted.then_some(&recipient),
                };
                let envelope = crypto::create(&vec![0; budget], options()).unwrap();
                let filename = Filename {
                    human: human.clone(),
                    extension: "pdf".into(),
                    envelope,
                }
                .encode()
                .unwrap();
                assert!(filename.len() <= MAX_FILENAME);
                assert!(Filename::parse(&filename).is_ok());
                assert!(crypto::create(&vec![0; budget + 1], options()).is_err());
            }
        }
    }
}

#[test]
fn signatures_bind_content_metadata_name_extension_and_key() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let env = make(b"secret", Some(&key), None);
    let public = key.verifying_key();
    crypto::verify_signature(&env, "report", "pdf", &public).unwrap();
    assert!(crypto::verify_signature(&env, "other", "pdf", &public).is_err());
    assert!(crypto::verify_signature(&env, "report", "exe", &public).is_err());
    assert!(
        crypto::verify_signature(
            &env,
            "report",
            "pdf",
            &SigningKey::from_bytes(&[8; 32]).verifying_key()
        )
        .is_err()
    );
    for offset in [8, 39, 40, 45, 50, 90] {
        let mut bytes = env.to_bytes();
        bytes[offset] ^= 1;
        let changed = Envelope::from_bytes(&rechecksum(bytes)).unwrap();
        assert!(crypto::verify_signature(&changed, "report", "pdf", &public).is_err());
    }
    assert!(
        crypto::verify_signature(&make(b"secret", None, None), "report", "pdf", &public).is_err()
    );
}

#[test]
fn hpke_roundtrip_wrong_key_and_authenticated_context() {
    let (secret, public) = X25519HkdfSha256::derive_keypair(&[9; 32]);
    let (wrong, _) = X25519HkdfSha256::derive_keypair(&[8; 32]);
    let env = make(b"private", None, Some(&public));
    assert_eq!(
        &*crypto::decrypt(&env, "report", "pdf", &secret).unwrap(),
        b"private"
    );
    assert!(crypto::decrypt(&env, "report", "pdf", &wrong).is_err());
    assert!(crypto::decrypt(&env, "changed", "pdf", &secret).is_err());
    assert!(crypto::decrypt(&env, "report", "txt", &secret).is_err());
    for offset in [5, 8, 39, 40, 60, 72, 90] {
        let mut bytes = env.to_bytes();
        bytes[offset] ^= 1;
        let changed = Envelope::from_bytes(&rechecksum(bytes)).unwrap();
        assert!(crypto::decrypt(&changed, "report", "pdf", &secret).is_err());
    }
    assert_ne!(
        env.to_bytes(),
        make(b"private", None, Some(&public)).to_bytes()
    );
}

#[test]
fn signing_and_encryption_compose_and_cannot_be_stripped() {
    let signing = SigningKey::from_bytes(&[7; 32]);
    let (secret, public) = X25519HkdfSha256::derive_keypair(&[9; 32]);
    let env = make(b"secret", Some(&signing), Some(&public));
    crypto::verify_signature(&env, "report", "pdf", &signing.verifying_key()).unwrap();
    assert_eq!(
        &*crypto::decrypt(&env, "report", "pdf", &secret).unwrap(),
        b"secret"
    );
    let mut stripped = env.to_bytes();
    let signature_start = stripped.len() - 68;
    stripped.drain(signature_start..signature_start + 64);
    stripped[3] = 0;
    let stripped = Envelope::from_bytes(&rechecksum(stripped)).unwrap();
    assert!(crypto::decrypt(&stripped, "report", "pdf", &secret).is_err());
    assert!(
        crypto::verify_signature(&stripped, "report", "pdf", &signing.verifying_key()).is_err()
    );
}

#[test]
fn low_order_recipient_public_keys_are_rejected() {
    for bytes in [[0; 32], {
        let mut b = [0; 32];
        b[0] = 1;
        b
    }] {
        let key = crypto::recipient_public(&bytes).unwrap();
        assert!(
            crypto::create(
                b"x",
                CreateOptions {
                    digest: [0; 32],
                    format: Format::Binary,
                    human: "a",
                    extension: "",
                    signing_key: None,
                    recipient: Some(&key)
                }
            )
            .is_err()
        );
    }
}

#[test]
fn decoder_rejects_unknown_fields_bad_lengths_and_corruption() {
    let bytes = make(b"payload", None, None).to_bytes();
    for n in 0..bytes.len() {
        assert!(Envelope::from_bytes(&bytes[..n]).is_err());
    }
    for i in 0..bytes.len() {
        let mut corrupt = bytes.clone();
        corrupt[i] ^= 1;
        assert!(Envelope::from_bytes(&corrupt).is_err());
    }
    for (index, value) in [
        (0, 2),
        (1, 1),
        (2, 0),
        (3, 2),
        (4, 2),
        (5, 2),
        (6, 255),
        (7, 255),
    ] {
        let mut bad = bytes.clone();
        bad[index] = value;
        assert!(Envelope::from_bytes(&rechecksum(bad)).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.insert(40, 0);
    assert!(Envelope::from_bytes(&rechecksum(trailing)).is_err());
    let mut short_encrypted = bytes;
    short_encrypted[4] = 1;
    assert!(Envelope::from_bytes(&rechecksum(short_encrypted)).is_err());
}

#[test]
fn malformed_inputs_never_panic() {
    let mut state: u64 = 0x1234_5678_90ab_cdef;
    for n in 0..10_000 {
        let length = n % 300;
        let mut bytes = vec![0; length];
        for b in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
        if n % 2 == 0 && length >= 4 {
            bytes = rechecksum(bytes);
        }
        let _ = Envelope::from_bytes(&bytes);
        let _ = Filename::parse(&format!(
            "test--nm1--{}.bin",
            URL_SAFE_NO_PAD.encode(&bytes)
        ));
    }
}

#[test]
fn filename_and_key_encodings_are_strict() {
    let filename = Filename {
        human: "report".into(),
        extension: "pdf".into(),
        envelope: make(b"", None, None),
    }
    .encode()
    .unwrap();
    for bad in [
        filename.replace(".pdf", "=.pdf"),
        filename.replace("--nm1--", "--nm2--"),
        format!("{filename}."),
        format!("../{filename}"),
        filename.replace("report", "réport"),
    ] {
        assert!(Filename::parse(&bad).is_err(), "{bad}");
    }
    // A 44-byte envelope leaves two unused base64 bits; require them to be zero.
    let original = make(b"", None, None).to_bytes();
    let mut token = URL_SAFE_NO_PAD.encode(original).into_bytes();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = token.len() - 1;
    let index = alphabet.iter().position(|b| *b == token[last]).unwrap();
    token[last] = alphabet[index | 1];
    assert!(
        Filename::parse(&format!(
            "report--nm1--{}",
            String::from_utf8(token).unwrap()
        ))
        .is_err()
    );
    let encoded = crypto::encode_key("ed25519-secret", &[7; 32]);
    assert_eq!(
        *crypto::decode_key("ed25519-secret", encoded.as_bytes()).unwrap(),
        [7; 32]
    );
    assert!(crypto::decode_key("x25519-secret", encoded.as_bytes()).is_err());
    assert!(
        crypto::decode_key(
            "ed25519-secret",
            format!("{} ", encoded.as_str()).as_bytes()
        )
        .is_err()
    );
}

#[test]
fn names_reject_paths_devices_and_ambiguous_sequences() {
    for human in [
        "",
        ".",
        "..",
        "../x",
        "/tmp/x",
        "a\\b",
        "a:b",
        "a\0b",
        "CON",
        "con.txt",
        "LPT9",
        "COM1",
        "a ",
        "a.",
        "a..b",
        "x--nm2--x",
        "é",
    ] {
        assert!(validate_parts(human, "pdf").is_err(), "{human:?}");
    }
    for ext in [".", "pdf.", "a..b", "../x", "a/b", "x y", "x\\y", "é"] {
        assert!(validate_parts("report", ext).is_err());
    }
    for human in ["report", "report.v2", "COM10", "a-b_c"] {
        validate_parts(human, "tar.gz").unwrap();
    }
}

#[test]
fn json_is_validated_and_original_bytes_preserved() {
    let options = || CreateOptions {
        digest: [0; 32],
        format: Format::Json,
        human: "x",
        extension: "",
        signing_key: None,
        recipient: None,
    };
    for invalid in [&b"not json"[..], b"\xff", b"{}[]", b"{", b""] {
        assert!(crypto::create(invalid, options()).is_err());
    }
    let original = b"{ \"x\": 1, \"x\": 2 }\n";
    let env = crypto::create(original, options()).unwrap();
    assert_eq!(
        Envelope::from_bytes(&env.to_bytes()).unwrap().payload(),
        original
    );
}

#[test]
fn independent_did_reference_and_hpke_vectors() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("vectors-v2.json")).unwrap();
    let signing = SigningKey::from_bytes(
        &unhex(fixture["test_signing_seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let secret = crypto::recipient_secret(
        &unhex(fixture["test_recipient_secret_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let identifier = fixture["did"].as_str().unwrap();
    assert_eq!(
        nomen::did::from_public_key(&signing.verifying_key()).unwrap(),
        identifier
    );
    assert_eq!(
        nomen::did::resolve(identifier).unwrap(),
        signing.verifying_key()
    );
    for v in fixture["vectors"].as_array().unwrap() {
        let name = Filename::parse(v["filename"].as_str().unwrap()).unwrap();
        let env = &name.envelope;
        assert_eq!(env.to_bytes(), unhex(v["envelope_hex"].as_str().unwrap()));
        assert_eq!(name.encode().unwrap(), v["filename"].as_str().unwrap());
        let plaintext = unhex(v["payload_hex"].as_str().unwrap());
        if env.is_signed() {
            crypto::verify_signature(env, &name.human, &name.extension, &signing.verifying_key())
                .unwrap();
        }
        let blob = v["blob_hex"].as_str().map(unhex);
        if let Some(blob) = &blob {
            crypto::validate_reference(env, blob).unwrap();
        }
        if env.is_encrypted() {
            let recovered = if let Some(blob) = &blob {
                crypto::decrypt_reference(env, blob, &name.human, &name.extension, &secret).unwrap()
            } else {
                crypto::decrypt(env, &name.human, &name.extension, &secret).unwrap()
            };
            assert_eq!(&*recovered, &plaintext);
        } else {
            let created = crypto::create_extended(
                &plaintext,
                CreateOptions {
                    digest: Sha256::digest(unhex(v["content_hex"].as_str().unwrap())).into(),
                    format: Format::Json,
                    human: &name.human,
                    extension: &name.extension,
                    signing_key: env.is_signed().then_some(&signing),
                    recipient: None,
                },
                env.has_did(),
                env.is_reference(),
            )
            .unwrap();
            assert_eq!(created.envelope.to_bytes(), env.to_bytes());
            assert_eq!(
                created.external.as_ref().map(|b| b.as_slice()),
                blob.as_deref()
            );
        }
    }
}

#[test]
fn did_profile_rejects_wrong_methods_codecs_fragments_and_weak_keys() {
    let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let identifier = nomen::did::from_public_key(&key).unwrap();
    for invalid in [
        "did:web:example.com".to_owned(),
        "did:key:z".into(),
        identifier.replace("did:key:z", "did:key:u"),
        format!("{identifier}#key-1"),
        format!("{identifier}?version=1"),
        format!("{identifier}/path"),
        format!("{identifier} "),
        identifier.replace('z', "0"),
        "did:key:z".to_owned() + &"1".repeat(10000),
    ] {
        assert!(nomen::did::resolve(&invalid).is_err(), "{invalid}");
    }
    assert!(nomen::did::validate_key(&[0; 32]).is_err());
    let mut identity = [0; 32];
    identity[0] = 1;
    assert!(nomen::did::validate_key(&identity).is_err());
    let doc = nomen::did::document(&identifier).unwrap();
    assert_eq!(doc["id"], identifier);
    assert_eq!(
        doc["assertionMethod"][0],
        doc["verificationMethod"][0]["id"]
    );
    assert!(doc.get("keyAgreement").is_none());
    // Interoperability example from the did:key method specification.
    let example = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    assert_eq!(
        nomen::did::from_public_key(&nomen::did::resolve(example).unwrap()).unwrap(),
        example
    );
}

#[test]
fn v2_limits_and_mode_separation() {
    use nomen::protocol::{MAX_REFERENCE_PAYLOAD, payload_budget_v2};
    let signing = SigningKey::from_bytes(&[7; 32]);
    let (secret, public) = X25519HkdfSha256::derive_keypair(&[9; 32]);
    assert!(payload_budget_v2("report", "pdf", true, true, true, false).is_err());
    assert!(payload_budget_v2("report", "pdf", false, false, true, false).is_err());
    assert_eq!(
        payload_budget_v2("report", "pdf", true, true, true, true).unwrap(),
        MAX_REFERENCE_PAYLOAD
    );
    let options = || CreateOptions {
        digest: [8; 32],
        format: Format::Binary,
        human: "report",
        extension: "pdf",
        signing_key: Some(&signing),
        recipient: Some(&public),
    };
    let payload = vec![0xab; MAX_REFERENCE_PAYLOAD];
    let created = crypto::create_extended(&payload, options(), true, true).unwrap();
    let filename = Filename {
        human: "report".into(),
        extension: "pdf".into(),
        envelope: created.envelope.clone(),
    }
    .encode()
    .unwrap();
    assert_eq!(filename.len(), 247);
    let blob = created.external.unwrap();
    assert_eq!(
        &*crypto::decrypt_reference(&created.envelope, &blob, "report", "pdf", &secret).unwrap(),
        &payload
    );
    assert!(
        crypto::create_extended(&vec![0; MAX_REFERENCE_PAYLOAD + 1], options(), true, true)
            .is_err()
    );
    assert!(crypto::decrypt(&created.envelope, "report", "pdf", &secret).is_err());
    let mut corrupt = blob.to_vec();
    corrupt[0] ^= 1;
    assert!(
        crypto::decrypt_reference(&created.envelope, &corrupt, "report", "pdf", &secret).is_err()
    );
    assert!(
        crypto::decrypt_reference(&created.envelope, &blob, "changed", "pdf", &secret).is_err()
    );
    assert!(Filename::parse(&filename.replace("--nm2--", "--nm1--")).is_err());
    for (offset, value) in [(0, 3), (1, 0), (1, 4), (3, 0), (6, 0xff), (40, 0)] {
        let mut bytes = created.envelope.to_bytes();
        bytes[offset] = value;
        if let Ok(changed) = Envelope::from_bytes(&rechecksum(bytes)) {
            assert!(
                crypto::verify_signature(&changed, "report", "pdf", &signing.verifying_key())
                    .is_err()
            );
        }
    }
}

#[test]
fn structured_v2_mutations_never_panic_or_bypass_signatures() {
    let signing = SigningKey::from_bytes(&[7; 32]);
    let created = crypto::create_extended(
        b"payload",
        CreateOptions {
            digest: [0; 32],
            format: Format::Binary,
            human: "report",
            extension: "pdf",
            signing_key: Some(&signing),
            recipient: None,
        },
        true,
        true,
    )
    .unwrap();
    let original = created.envelope.to_bytes();
    for i in 0..original.len() - 4 {
        for bit in 0..8 {
            let mut bytes = original.clone();
            bytes[i] ^= 1 << bit;
            if let Ok(changed) = Envelope::from_bytes(&rechecksum(bytes)) {
                assert!(
                    crypto::verify_signature(&changed, "report", "pdf", &signing.verifying_key())
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn reference_validation_rejects_malformed_blobs_even_with_matching_hashes() {
    for (encrypted, format, blob) in [
        (false, 1, b"{bad json}".to_vec()),
        (
            false,
            0,
            vec![0; nomen::protocol::MAX_REFERENCE_PAYLOAD + 1],
        ),
        (true, 0, vec![0; 47]),
        (
            true,
            0,
            vec![0; nomen::protocol::MAX_REFERENCE_PAYLOAD + 49],
        ),
    ] {
        let mut bytes = vec![2, 1, 1, 0, u8::from(encrypted), format, 0, 32];
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(&Sha256::digest(&blob));
        bytes.extend_from_slice(&[0; 4]);
        let env = Envelope::from_bytes(&rechecksum(bytes)).unwrap();
        assert!(crypto::validate_reference(&env, &blob).is_err());
    }
}

#[test]
fn v2_rejects_invalid_flag_and_length_combinations_before_trust_checks() {
    for (flags, signed, size) in [
        (0, 0, 32),
        (4, 0, 32),
        (1, 0, 31),
        (1, 0, 33),
        (2, 0, 32),
        (2, 1, 31),
        (3, 1, 63),
        (3, 1, 65),
    ] {
        let mut bytes = vec![2, flags, 1, signed, 0, 0, 0, size];
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes());
        bytes.resize(40 + usize::from(size) + usize::from(signed) * 64 + 4, 0);
        assert!(Envelope::from_bytes(&rechecksum(bytes)).is_err());
    }
}
