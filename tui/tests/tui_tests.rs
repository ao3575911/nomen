use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nomen::protocol::Format;
use nomen_tui::{
    app::{App, LogLevel, Modal, Tab},
    ops::{self, CheckStatus, EmbedForm, KeyPairKind, SessionConfig},
    sanitize::{sanitize_inline_json, sanitize_terminal},
    ui,
};
use ratatui::{Terminal, backend::TestBackend};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
use tempfile::TempDir;

fn sandbox() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("report.pdf"), b"original PDF bytes\n").unwrap();
    fs::write(dir.path().join("notes.txt"), b"plain notes\n").unwrap();
    fs::create_dir(dir.path().join("store")).unwrap();
    fs::set_permissions(dir.path().join("store"), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn render_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| ui::render(frame, app)).unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn sanitizes_terminal_controls_and_bidi_overrides() {
    let evil = "ok\x1b[31mred\u{009b}\u{202e}txt\r\n\0";
    let clean = sanitize_terminal(evil);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{009b}'));
    assert!(!clean.contains('\u{202e}'));
    assert!(!clean.contains('\0'));
    assert!(!clean.contains('\r'));

    let json = sanitize_inline_json("{\"a\":\"\x1b[31m\u{202e}hi\"}\n".as_bytes());
    assert!(!json.contains('\x1b'));
    assert!(!json.contains('\u{202e}'));
    assert!(json.contains("\"a\""));
}

#[test]
fn end_to_end_v2_did_encrypted_reference_and_mixed_batch_verify() {
    let dir = sandbox();
    let root = dir.path();
    let store = root.join("store");

    let signer = ops::generate_keypair(KeyPairKind::Signing, &root.join("signer")).unwrap();
    let recip = ops::generate_keypair(KeyPairKind::Recipient, &root.join("recip")).unwrap();
    let did = signer.did.clone().unwrap();

    // 1. Embed an inline signed v1 file (notes.txt)
    let mut inline_session = SessionConfig::new(root.to_path_buf());
    inline_session.sign_key = Some(signer.secret_path.clone());
    let inline_form = EmbedForm {
        source_file: root.join("notes.txt").display().to_string(),
        format: Format::Json,
        sign: true,
        metadata_text: r#"{"tag":"inline"}"#.into(),
        ..EmbedForm::default()
    };
    let inline_inode = fs::metadata(root.join("notes.txt")).unwrap().ino();
    let inline_done = ops::run_embed(&inline_form, &inline_session, false).unwrap();
    assert_eq!(inline_done.version, 1);
    assert_eq!(
        fs::metadata(&inline_done.destination_path).unwrap().ino(),
        inline_inode
    );

    // 2. Embed a v2 signed + DID + encrypted + reference file (report.pdf)
    let mut full_session = SessionConfig::new(root.to_path_buf());
    full_session.store_dir = Some(store.clone());
    full_session.sign_key = Some(signer.secret_path.clone());
    full_session.recipient_pub = Some(recip.public_path.clone());

    let ref_form = EmbedForm {
        source_file: root.join("report.pdf").display().to_string(),
        format: Format::Json,
        sign: true,
        include_did: true,
        encrypt: true,
        reference: true,
        metadata_text: r#"{"secret":"vault-42"}"#.into(),
        ..EmbedForm::default()
    };
    let report_inode = fs::metadata(root.join("report.pdf")).unwrap().ino();
    let preview = ops::run_embed(&ref_form, &full_session, true).unwrap();
    assert!(preview.dry_run);
    assert!(root.join("report.pdf").exists());
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);

    let done = ops::run_embed(&ref_form, &full_session, false).unwrap();
    assert_eq!(done.version, 2);
    assert_eq!(done.signer_did.as_deref(), Some(did.as_str()));
    assert!(done.blob_path.unwrap().is_file());
    assert_eq!(
        fs::metadata(&done.destination_path).unwrap().ino(),
        report_inode
    );

    // 3. Unpinned session must refuse both signed files (never auto-trust embedded DID!)
    let unpinned = SessionConfig::new(root.to_path_buf());
    assert!(ops::verify_file(&done.destination_path, &unpinned).is_err());
    assert!(ops::extract_file(&done.destination_path, &unpinned).is_err());

    // 4. Verify & extract with explicit trusted DID + store + decrypt key
    let mut recv = SessionConfig::new(root.to_path_buf());
    recv.store_dir = Some(store.clone());
    recv.trusted_did = Some(did);
    recv.decrypt_key = Some(recip.secret_path.clone());

    // Batch verify handles MIXED inline + reference + encrypted + plain files cleanly!
    let (_, entries) = ops::scan_directory(root, Some(&store)).unwrap();
    let batch = ops::batch_verify(&entries, &recv);
    assert_eq!(batch.len(), 2);
    for row in &batch {
        let rep = row.outcome.as_ref().expect("mixed batch should succeed");
        assert_eq!(rep.signature, CheckStatus::Valid);
        assert_eq!(rep.content, CheckStatus::Matches);
    }

    let extracted = ops::extract_file(&done.destination_path, &recv).unwrap();
    assert_eq!(&*extracted.bytes, br#"{"secret":"vault-42"}"#);
    assert_eq!(extracted.verification.encryption, CheckStatus::Valid);
    assert_eq!(extracted.verification.reference, CheckStatus::Valid);

    // Save extracted metadata (0600, no replace)
    let saved = ops::save_extracted(&root.join("out.json"), &extracted).unwrap();
    assert_eq!(fs::metadata(&saved).unwrap().mode() & 0o777, 0o600);
    assert!(ops::save_extracted(&saved, &extracted).is_err());

    // Tampered file fails verification and checked strip refuses rename
    fs::write(&done.destination_path, b"corrupted").unwrap();
    assert!(ops::verify_file(&done.destination_path, &recv).is_err());
    assert!(ops::run_strip(&done.destination_path, &recv, true, false).is_err());
    assert!(done.destination_path.exists());

    // Restore bytes and verify checked strip succeeds while keeping blob
    fs::write(&done.destination_path, b"original PDF bytes\n").unwrap();
    let (restored, rep) = ops::run_strip(&done.destination_path, &recv, true, false).unwrap();
    assert_eq!(restored, root.join("report.pdf"));
    assert_eq!(rep.unwrap().signature, CheckStatus::Valid);
    assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
}

#[test]
fn budget_flags_impossible_did_plus_encrypt_without_reference() {
    let dir = sandbox();
    let form = EmbedForm {
        source_file: dir.path().join("report.pdf").display().to_string(),
        sign: true,
        include_did: true,
        encrypt: true,
        reference: false,
        metadata_text: "{}".into(),
        ..EmbedForm::default()
    };
    let info = ops::compute_budget(&form).unwrap();
    assert!(!info.fits);
    assert!(info.warning.unwrap().contains("Reference"));

    let mut fixed = form;
    fixed.reference = true;
    let info = ops::compute_budget(&fixed).unwrap();
    assert!(info.fits);
    assert_eq!(
        info.max_payload_bytes,
        nomen::protocol::MAX_REFERENCE_PAYLOAD
    );
}

#[test]
fn key_scanner_flags_insecure_secret_permissions_and_recovers_public_key() {
    let dir = sandbox();
    let root = dir.path();
    let signer = ops::generate_keypair(KeyPairKind::Signing, &root.join("alice")).unwrap();
    fs::set_permissions(&signer.secret_path, fs::Permissions::from_mode(0o644)).unwrap();

    let keys = ops::scan_keys(root).unwrap();
    let sec = keys.iter().find(|k| k.name == "alice.key").unwrap();
    assert!(sec.is_secret);
    assert!(!sec.perms_ok);
    assert!(sec.error.as_deref().unwrap().contains("insecure"));

    fs::set_permissions(&signer.secret_path, fs::Permissions::from_mode(0o600)).unwrap();
    let (rec_path, kind) =
        ops::recover_public_key(&signer.secret_path, &root.join("alice-rec.pub")).unwrap();
    assert_eq!(kind, "ed25519-public");
    assert_eq!(
        fs::read(&rec_path).unwrap(),
        fs::read(&signer.public_path).unwrap()
    );
}

#[test]
fn renders_all_tabs_and_modals_at_large_and_compact_sizes() {
    let dir = sandbox();
    let root = dir.path();
    let signer = ops::generate_keypair(KeyPairKind::Signing, &root.join("alice")).unwrap();

    // Create one unsigned inline file so Browser shows UNVERIFIED badge initially
    let embed_form = EmbedForm {
        source_file: root.join("report.pdf").display().to_string(),
        metadata_text: r#"{"job":7}"#.into(),
        ..EmbedForm::default()
    };
    let embedded =
        ops::run_embed(&embed_form, &SessionConfig::new(root.to_path_buf()), false).unwrap();
    let mut session = SessionConfig::new(root.to_path_buf());
    session.trusted_did = signer.did.clone();
    session.store_dir = Some(root.join("store"));

    let mut app = App::new(session);

    // Move selection to the Nomen file and check UNVERIFIED badge
    let nomen_idx = app
        .visible_indices
        .iter()
        .position(|&i| app.entries[i].path == embedded.destination_path)
        .unwrap();
    app.browser_selected = nomen_idx;

    let screen = render_text(&app, 120, 36);
    assert!(screen.contains("NOMEN"));
    assert!(screen.contains("UNVERIFIED"));
    assert!(screen.contains("report.pdf"));

    // With a trusted DID pinned, verifying an unsigned file MUST fail closed (anti-downgrade).
    app.handle_key(key(KeyCode::Char('v')));
    assert!(matches!(app.status_message.0, LogLevel::Error));
    assert!(app.status_message.1.contains("unsigned"));

    // Clearing the DID pin allows consistency-only verification (still marked UNSIGNED MATCH, not VERIFIED).
    app.session.trusted_did = None;
    app.handle_key(key(KeyCode::Char('v')));
    assert!(matches!(app.status_message.0, LogLevel::Warn));
    let verified_screen = render_text(&app, 120, 36);
    assert!(verified_screen.contains("UNSIGNED MATCH"));

    // Compact 80x24 sanity check across every tab
    for tab in Tab::ALL {
        app.tab = tab;
        let compact = render_text(&app, 80, 24);
        assert!(compact.contains("NOMEN"));
        let wide = render_text(&app, 120, 36);
        assert!(wide.contains("NOMEN"));
    }

    // Exercise modals
    app.tab = Tab::Keys;
    app.refresh_keys();
    let keys_screen = render_text(&app, 120, 36);
    assert!(keys_screen.contains("alice.key"));
    assert!(keys_screen.contains("alice.pub"));

    app.handle_key(key(KeyCode::Char('g')));
    assert!(matches!(app.modal, Some(Modal::Keygen { .. })));
    let modal_screen = render_text(&app, 120, 36);
    assert!(modal_screen.contains("Generate Keypair"));
    app.handle_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());

    // Embed tab with live budget gauge
    app.tab = Tab::Embed;
    app.embed_form.source_file = Path::new(&root.join("notes.txt")).display().to_string();
    app.recompute_budget();
    let embed_screen = render_text(&app, 120, 36);
    assert!(embed_screen.contains("Plaintext Payload Budget"));
    assert!(embed_screen.contains("Filename Length"));

    // Check q quits cleanly when no modal is open
    app.handle_key(key(KeyCode::Char('q')));
    assert!(app.should_quit);
}
