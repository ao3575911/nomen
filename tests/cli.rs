#![cfg(target_os = "linux")]
use nomen::{
    filesystem::{Source, write_new},
    protocol::Filename,
};
use std::{
    ffi::OsString,
    fs,
    os::unix::ffi::OsStringExt,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tempfile::TempDir;

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nomen"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn good(dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = cli(dir, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn bad(dir: &Path, args: &[&str]) -> String {
    let output = cli(dir, args);
    assert!(!output.status.success(), "unexpected success: {args:?}");
    assert!(
        output.stdout.is_empty(),
        "failure released output: {args:?}"
    );
    String::from_utf8(output.stderr).unwrap()
}

fn sandbox() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("report.pdf"), b"original\0file\xff\n").unwrap();
    fs::write(dir.path().join("meta.json"), b"{\"job\":7}").unwrap();
    dir
}

fn embedded(dir: &Path, args: &[&str]) -> PathBuf {
    PathBuf::from(String::from_utf8(good(dir, args)).unwrap().trim_end())
}

fn keys(dir: &Path) {
    good(
        dir,
        &[
            "keygen",
            "--kind",
            "signing",
            "--secret",
            "signer.key",
            "--public",
            "signer.pub",
        ],
    );
    good(
        dir,
        &[
            "keygen",
            "--kind",
            "recipient",
            "--secret",
            "recipient.key",
            "--public",
            "recipient.pub",
        ],
    );
}

#[test]
fn embed_inspect_verify_extract_strip_preserves_bytes_and_inode() {
    let dir = sandbox();
    let root = dir.path();
    let before = fs::read(root.join("report.pdf")).unwrap();
    let inode = fs::metadata(root.join("report.pdf")).unwrap().ino();
    let path = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--name",
            "quarterly-report",
        ],
    );
    assert!(!root.join("report.pdf").exists());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    let name = path.to_str().unwrap();
    let inspection: serde_json::Value =
        serde_json::from_slice(&good(root, &["inspect", name, "--json"])).unwrap();
    assert_eq!(inspection["verification"], "not-checked");
    assert_eq!(inspection["payload"]["data"], "{\"job\":7}");
    let verified: serde_json::Value =
        serde_json::from_slice(&good(root, &["verify", name, "--json"])).unwrap();
    assert_eq!(verified["content"], "matches");
    assert_eq!(verified["signature"], "absent");
    assert_eq!(
        good(root, &["extract", name]),
        fs::read(root.join("meta.json")).unwrap()
    );
    good(root, &["extract", name, "--output", "extracted.json"]);
    assert_eq!(
        fs::metadata(root.join("extracted.json")).unwrap().mode() & 0o777,
        0o600
    );
    bad(root, &["extract", name, "--output", "extracted.json"]);
    let restored = embedded(root, &["strip", name]);
    assert_eq!(restored.file_name().unwrap(), "quarterly-report.pdf");
    assert_eq!(fs::read(&restored).unwrap(), before);
    assert_eq!(fs::metadata(restored).unwrap().ino(), inode);
}

#[test]
fn signed_encrypted_handoff_requires_correct_keys() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let path = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--sign",
            "signer.key",
            "--encrypt",
            "recipient.pub",
        ],
    );
    let name = path.to_str().unwrap();
    assert!(
        !String::from_utf8(good(root, &["inspect", name, "--json"]))
            .unwrap()
            .contains("job")
    );
    assert!(bad(root, &["verify", name]).contains("requires --key"));
    let verification: serde_json::Value = serde_json::from_slice(&good(
        root,
        &["verify", name, "--key", "signer.pub", "--json"],
    ))
    .unwrap();
    assert_eq!(verification["signature"], "valid");
    assert_eq!(verification["encryption"], "not-checked");
    let authenticated: serde_json::Value = serde_json::from_slice(&good(
        root,
        &[
            "verify",
            name,
            "--key",
            "signer.pub",
            "--decrypt",
            "recipient.key",
            "--require-signature",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(authenticated["encryption"], "valid");
    bad(root, &["extract", name, "--key", "signer.pub"]);
    bad(root, &["extract", name, "--decrypt", "recipient.key"]);
    assert_eq!(
        good(
            root,
            &[
                "extract",
                name,
                "--key",
                "signer.pub",
                "--decrypt",
                "recipient.key"
            ]
        ),
        b"{\"job\":7}"
    );
    good(
        root,
        &["keygen", "--kind", "recipient", "--secret", "wrong.key"],
    );
    bad(
        root,
        &[
            "extract",
            name,
            "--key",
            "signer.pub",
            "--decrypt",
            "wrong.key",
            "--output",
            "leak",
        ],
    );
    assert!(!root.join("leak").exists());
    fs::write(&path, b"tampered").unwrap();
    bad(root, &["verify", name, "--key", "signer.pub"]);
    bad(
        root,
        &[
            "extract",
            name,
            "--key",
            "signer.pub",
            "--decrypt",
            "recipient.key",
        ],
    );
}

#[test]
fn unsigned_and_downgraded_claims_fail_required_authentication() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let path = embedded(root, &["embed", "report.pdf", "meta.json"]);
    let name = path.to_str().unwrap();
    bad(root, &["verify", name, "--require-signature"]);
    bad(root, &["verify", name, "--key", "signer.pub"]);
    bad(root, &["extract", name, "--require-signature"]);
    bad(root, &["extract", name, "--key", "signer.pub"]);
}

#[test]
fn collision_and_dry_run_leave_both_files_unchanged() {
    let dir = sandbox();
    let root = dir.path();
    let before = fs::read(root.join("report.pdf")).unwrap();
    let target = embedded(root, &["embed", "report.pdf", "meta.json", "--dry-run"]);
    assert!(!target.exists());
    assert!(root.join("report.pdf").exists());
    fs::write(&target, b"existing destination").unwrap();
    bad(root, &["embed", "report.pdf", "meta.json"]);
    bad(root, &["embed", "report.pdf", "meta.json", "--dry-run"]);
    assert_eq!(fs::read(&target).unwrap(), b"existing destination");
    assert_eq!(fs::read(root.join("report.pdf")).unwrap(), before);
    fs::remove_file(&target).unwrap();
    let target = embedded(root, &["embed", "report.pdf", "meta.json"]);
    let name = target.to_str().unwrap();
    good(root, &["strip", name, "--dry-run"]);
    assert!(target.exists());
    fs::write(root.join("report.pdf"), b"collision").unwrap();
    bad(root, &["strip", name]);
    assert!(target.exists());
    assert_eq!(fs::read(root.join("report.pdf")).unwrap(), b"collision");
}

#[test]
fn invalid_names_oversize_json_and_repeat_embedding_do_not_mutate() {
    let dir = sandbox();
    let root = dir.path();
    for name in ["../escape", "a/b", "CON", "a ", "é", ".hidden", "x--nm1--x"] {
        bad(root, &["embed", "report.pdf", "meta.json", "--name", name]);
        assert!(root.join("report.pdf").exists());
    }
    fs::write(root.join("large"), vec![1; 1024 * 1024]).unwrap();
    bad(
        root,
        &["embed", "report.pdf", "large", "--format", "binary"],
    );
    fs::write(root.join("invalid"), b"not json").unwrap();
    bad(root, &["embed", "report.pdf", "invalid"]);
    assert_eq!(
        fs::read(root.join("report.pdf")).unwrap(),
        b"original\0file\xff\n"
    );
    let target = embedded(root, &["embed", "report.pdf", "meta.json"]);
    bad(root, &["embed", target.to_str().unwrap(), "meta.json"]);
    assert!(target.exists());
}

#[test]
fn arbitrary_binary_payloads_roundtrip_exactly() {
    let dir = sandbox();
    let root = dir.path();
    let bytes = b"\x00\xff\x1b[31m\n\r\x80";
    fs::write(root.join("bytes"), bytes).unwrap();
    let target = embedded(
        root,
        &["embed", "report.pdf", "bytes", "--format", "binary"],
    );
    assert_eq!(good(root, &["extract", target.to_str().unwrap()]), bytes);
    let inspect = good(root, &["inspect", target.to_str().unwrap()]);
    assert!(!inspect.contains(&0x1b));
}

#[test]
fn symlinks_special_files_and_shared_parents_are_refused() {
    let dir = sandbox();
    let root = dir.path();
    symlink("report.pdf", root.join("link.pdf")).unwrap();
    bad(root, &["embed", "link.pdf", "meta.json"]);
    symlink("meta.json", root.join("link.json")).unwrap();
    bad(root, &["embed", "report.pdf", "link.json"]);
    let destination = embedded(root, &["embed", "report.pdf", "meta.json", "--dry-run"]);
    symlink("missing", &destination).unwrap();
    bad(root, &["embed", "report.pdf", "meta.json"]);
    assert!(fs::symlink_metadata(&destination).unwrap().is_symlink());
    fs::remove_file(destination).unwrap();
    fs::create_dir(root.join("directory")).unwrap();
    bad(root, &["embed", "directory", "meta.json"]);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        root.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    bad(root, &["embed", "fifo", "meta.json"]);
    fs::set_permissions(root, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(bad(root, &["embed", "report.pdf", "meta.json"]).contains("group/other"));
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn key_types_permissions_and_collision_protection() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let original = fs::read(root.join("signer.key")).unwrap();
    assert_eq!(
        fs::metadata(root.join("signer.key")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        good(root, &["public-key", "signer.key", "--kind", "signing"]),
        fs::read(root.join("signer.pub")).unwrap()
    );
    assert_eq!(
        good(
            root,
            &["public-key", "recipient.key", "--kind", "recipient"]
        ),
        fs::read(root.join("recipient.pub")).unwrap()
    );
    bad(
        root,
        &["keygen", "--kind", "signing", "--secret", "signer.key"],
    );
    assert_eq!(fs::read(root.join("signer.key")).unwrap(), original);
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--sign",
            "recipient.key",
        ],
    );
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--encrypt",
            "signer.pub",
        ],
    );
    fs::set_permissions(root.join("signer.key"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        bad(
            root,
            &["embed", "report.pdf", "meta.json", "--sign", "signer.key"]
        )
        .contains("chmod 600")
    );
    assert!(root.join("report.pdf").exists());
}

#[test]
fn content_and_directory_entry_changes_are_detected() {
    let dir = sandbox();
    let root = dir.path();
    let mut source = Source::open(&root.join("report.pdf")).unwrap();
    let first = source.digest().unwrap();
    assert_eq!(source.digest().unwrap(), first);
    fs::write(root.join("report.pdf"), b"changed").unwrap();
    assert!(source.rename("renamed.pdf", false).is_err());
    let source = Source::open(&root.join("report.pdf")).unwrap();
    fs::rename(root.join("report.pdf"), root.join("old.pdf")).unwrap();
    fs::write(root.join("report.pdf"), b"replacement").unwrap();
    assert!(source.rename("renamed.pdf", false).is_err());
    assert_eq!(fs::read(root.join("report.pdf")).unwrap(), b"replacement");
}

#[test]
fn inspect_works_without_file_and_authentication_follows_directory_moves() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let path = embedded(
        root,
        &["embed", "report.pdf", "meta.json", "--sign", "signer.key"],
    );
    fs::create_dir(root.join("moved")).unwrap();
    let moved = root.join("moved").join(path.file_name().unwrap());
    fs::rename(&path, &moved).unwrap();
    good(root, &["inspect", path.to_str().unwrap()]);
    bad(
        root,
        &["verify", path.to_str().unwrap(), "--key", "signer.pub"],
    );
    good(
        root,
        &["verify", moved.to_str().unwrap(), "--key", "signer.pub"],
    );
    let changed = root.join(
        moved
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace("report--", "forged--"),
    );
    fs::rename(moved, &changed).unwrap();
    bad(
        root,
        &["verify", changed.to_str().unwrap(), "--key", "signer.pub"],
    );
}

#[test]
fn atomic_output_collision_preserves_existing_target_and_cleans_temporary_file() {
    let dir = sandbox();
    let root = dir.path();
    let target = root.join("output");
    fs::write(&target, b"keep me").unwrap();
    assert!(write_new(&target, b"replacement").is_err());
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
    assert!(!fs::read_dir(root).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".nomen-")
    }));
}

#[test]
fn simultaneous_publishers_never_clobber_the_winner() {
    let dir = sandbox();
    let target = dir.path().join("winner");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8u8)
        .map(|id| {
            let path = target.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                (id, write_new(&path, &[id; 128]).is_ok())
            })
        })
        .collect();
    let winners: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|(_, ok)| *ok)
        .collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(fs::read(target).unwrap(), vec![winners[0].0; 128]);
}

#[test]
fn extensionless_files_and_dotted_names_restore_cleanly() {
    let dir = sandbox();
    let root = dir.path();
    fs::write(root.join("LICENSE"), b"content").unwrap();
    let target = embedded(
        root,
        &["embed", "LICENSE", "meta.json", "--name", "license.v2"],
    );
    let parsed = Filename::parse(target.file_name().unwrap().to_str().unwrap()).unwrap();
    assert_eq!(parsed.extension, "");
    let restored = embedded(root, &["strip", target.to_str().unwrap()]);
    assert_eq!(restored.file_name().unwrap(), "license.v2");
}

#[test]
fn json_outputs_and_argument_errors_are_scriptable() {
    let dir = sandbox();
    let root = dir.path();
    let budget: serde_json::Value = serde_json::from_slice(&good(
        root,
        &[
            "budget",
            "--name",
            "report",
            "--extension",
            "pdf",
            "--signed",
            "--encrypted",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(budget["max_payload_bytes"], 22);
    let plan: serde_json::Value = serde_json::from_slice(&good(
        root,
        &["embed", "report.pdf", "meta.json", "--dry-run", "--json"],
    ))
    .unwrap();
    assert_eq!(plan["dry_run"], true);
    assert!(root.join("report.pdf").exists());
    assert_eq!(cli(root, &["unknown-command"]).status.code(), Some(2));
    good(root, &["--help"]);
    good(root, &["--version"]);
}

#[test]
fn non_utf8_parent_is_rejected_before_mutation_or_json_serialization() {
    let dir = sandbox();
    let parent = dir
        .path()
        .join(OsString::from_vec(b"non-utf8-\xff".to_vec()));
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(parent.join("file.txt"), b"original").unwrap();
    assert!(Source::open(&parent.join("file.txt")).is_err());
    assert!(write_new(&parent.join("out"), b"output").is_err());
    assert!(!parent.join("out").exists());
    assert_eq!(fs::read(parent.join("file.txt")).unwrap(), b"original");
}

#[test]
fn keygen_preflights_aliases_and_public_destination_before_saving_secrets() {
    let dir = sandbox();
    let root = dir.path();
    for public in ["./new.key", "missing/public.key"] {
        bad(
            root,
            &[
                "keygen", "--kind", "signing", "--secret", "new.key", "--public", public,
            ],
        );
        assert!(!root.join("new.key").exists());
    }
    fs::create_dir(root.join("shared")).unwrap();
    fs::set_permissions(root.join("shared"), fs::Permissions::from_mode(0o777)).unwrap();
    bad(
        root,
        &[
            "keygen",
            "--kind",
            "signing",
            "--secret",
            "new.key",
            "--public",
            "shared/public.key",
        ],
    );
    assert!(!root.join("new.key").exists());
    symlink(root, root.join("alias")).unwrap();
    bad(
        root,
        &[
            "keygen",
            "--kind",
            "signing",
            "--secret",
            "new.key",
            "--public",
            "alias/new.key",
        ],
    );
    assert!(!root.join("new.key").exists());
}

#[test]
fn restrictive_umask_does_not_make_generated_keys_unreadable() {
    let dir = sandbox();
    let root = dir.path();
    let result = Command::new("sh").current_dir(root).args(["-c", "umask 777; exec \"$1\" keygen --kind signing --secret generated.key --public generated.pub", "nomen-test", env!("CARGO_BIN_EXE_nomen")]).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for path in ["generated.key", "generated.pub"] {
        assert_eq!(fs::metadata(root.join(path)).unwrap().mode() & 0o777, 0o600);
    }
    good(root, &["public-key", "generated.key", "--kind", "signing"]);
}

#[test]
fn permission_failures_leave_source_and_output_unchanged() {
    let dir = sandbox();
    let root = dir.path();
    fs::set_permissions(root.join("report.pdf"), fs::Permissions::from_mode(0o000)).unwrap();
    bad(root, &["embed", "report.pdf", "meta.json"]);
    fs::set_permissions(root.join("report.pdf"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        fs::read(root.join("report.pdf")).unwrap(),
        b"original\0file\xff\n"
    );
    let target = embedded(root, &["embed", "report.pdf", "meta.json"]);
    bad(
        root,
        &["extract", target.to_str().unwrap(), "--output", "/dev/null"],
    );
    assert!(target.exists());
}

fn store_dir(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn signer_did(root: &Path) -> String {
    String::from_utf8(good(root, &["did", "from-key", "signer.pub"]))
        .unwrap()
        .trim()
        .into()
}

#[test]
fn did_handoffs_require_independent_trust_and_correct_key_binding() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let identity = signer_did(root);
    let doc: serde_json::Value =
        serde_json::from_slice(&good(root, &["did", "resolve", &identity])).unwrap();
    assert_eq!(doc["id"], identity);
    good(root, &["did", "resolve", &identity, "--output", "did.json"]);
    bad(root, &["did", "resolve", &identity, "--output", "did.json"]);
    bad(root, &["did", "from-key", "recipient.pub"]);
    bad(root, &["did", "resolve", "did:web:example.com"]);
    good(
        root,
        &[
            "keygen",
            "--kind",
            "signing",
            "--secret",
            "other.key",
            "--public",
            "other.pub",
        ],
    );
    let other = String::from_utf8(good(root, &["did", "from-key", "other.pub"])).unwrap();
    let other = other.trim();
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--did",
            other,
            "--sign",
            "signer.key",
        ],
    );
    assert!(root.join("report.pdf").exists());
    let path = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--did",
            &identity,
            "--sign",
            "signer.key",
        ],
    );
    let name = path.to_str().unwrap();
    let inspection: serde_json::Value =
        serde_json::from_slice(&good(root, &["inspect", name, "--json"])).unwrap();
    assert_eq!(inspection["signer_did"], identity);
    assert_eq!(inspection["verification"], "not-checked");
    assert_eq!(inspection["version"], 2);
    bad(root, &["verify", name]);
    bad(root, &["extract", name]);
    bad(root, &["verify", name, "--did", other]);
    bad(root, &["verify", name, "--key", "other.pub"]);
    bad(
        root,
        &["verify", name, "--did", &identity, "--key", "signer.pub"],
    );
    good(root, &["verify", name, "--key", "signer.pub"]);
    let verification: serde_json::Value =
        serde_json::from_slice(&good(root, &["verify", name, "--did", &identity, "--json"]))
            .unwrap();
    assert_eq!(verification["signer_did"], identity);
    assert_eq!(verification["signature"], "valid");
    assert_eq!(
        good(root, &["extract", name, "--did", &identity]),
        b"{\"job\":7}"
    );
}

#[test]
fn did_can_resolve_a_trusted_key_for_legacy_v1_without_weakening_policy() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let identity = signer_did(root);
    let path = embedded(
        root,
        &["embed", "report.pdf", "meta.json", "--sign", "signer.key"],
    );
    good(
        root,
        &["verify", path.to_str().unwrap(), "--did", &identity],
    );
    good(root, &["strip", path.to_str().unwrap()]);
    let unsigned = embedded(root, &["embed", "report.pdf", "meta.json"]);
    bad(
        root,
        &["verify", unsigned.to_str().unwrap(), "--did", &identity],
    );
}

#[test]
fn encrypted_reference_and_did_handoff_checks_every_external_dependency() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let identity = signer_did(root);
    let store = store_dir(root, "store");
    let metadata =
        serde_json::to_vec(&serde_json::json!({"context": "private context ".repeat(8192)}))
            .unwrap();
    fs::write(root.join("large.json"), &metadata).unwrap();
    let path = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "large.json",
            "--reference",
            "--store",
            "store",
            "--sign",
            "signer.key",
            "--did",
            &identity,
            "--encrypt",
            "recipient.pub",
        ],
    );
    let name = path.to_str().unwrap();
    assert_eq!(path.file_name().unwrap().len(), 247);
    let inspection: serde_json::Value =
        serde_json::from_slice(&good(root, &["inspect", name, "--json"])).unwrap();
    assert_eq!(inspection["mode"], "reference");
    assert_eq!(
        inspection.get("payload_bytes"),
        Some(&serde_json::Value::Null)
    );
    assert!(inspection["payload"].is_null());
    bad(root, &["verify", name, "--did", &identity]);
    bad(
        root,
        &["extract", name, "--did", &identity, "--store", "store"],
    );
    let verified: serde_json::Value = serde_json::from_slice(&good(
        root,
        &[
            "verify",
            name,
            "--did",
            &identity,
            "--store",
            "store",
            "--decrypt",
            "recipient.key",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(verified["reference"], "valid");
    assert_eq!(verified["encryption"], "valid");
    assert_eq!(
        good(
            root,
            &[
                "extract",
                name,
                "--did",
                &identity,
                "--store",
                "store",
                "--decrypt",
                "recipient.key"
            ]
        ),
        metadata
    );
    let blob = fs::read_dir(&store)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let original = fs::read(&blob).unwrap();
    assert!(
        !original
            .windows(b"private context".len())
            .any(|w| w == b"private context")
    );
    fs::remove_file(&blob).unwrap();
    bad(
        root,
        &[
            "extract",
            name,
            "--did",
            &identity,
            "--store",
            "store",
            "--decrypt",
            "recipient.key",
            "--output",
            "leak",
        ],
    );
    assert!(!root.join("leak").exists());
    good(root, &["inspect", name]);
    fs::write(&blob, b"corrupt").unwrap();
    bad(
        root,
        &["verify", name, "--did", &identity, "--store", "store"],
    );
    fs::write(&blob, vec![0; nomen::protocol::MAX_REFERENCE_PAYLOAD + 49]).unwrap();
    bad(
        root,
        &["verify", name, "--did", &identity, "--store", "store"],
    );
    fs::remove_file(&blob).unwrap();
    fs::write(root.join("backing"), &original).unwrap();
    symlink(root.join("backing"), &blob).unwrap();
    bad(
        root,
        &["verify", name, "--did", &identity, "--store", "store"],
    );
    fs::remove_file(&blob).unwrap();
    fs::write(&blob, &original).unwrap();
    let moved_store = root.join("moved-store");
    fs::rename(&store, &moved_store).unwrap();
    good(
        root,
        &["verify", name, "--did", &identity, "--store", "moved-store"],
    );
    let restored = embedded(root, &["strip", name]);
    assert_eq!(restored, root.join("report.pdf"));
    assert!(moved_store.join(blob.file_name().unwrap()).exists());
}

#[test]
fn reference_dry_run_deduplication_and_collision_are_safe() {
    let dir = sandbox();
    let root = dir.path();
    let store = store_dir(root, "store");
    let planned = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
            "--dry-run",
        ],
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
    assert!(root.join("report.pdf").exists());
    fs::write(&planned, b"existing").unwrap();
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
        ],
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
    fs::remove_file(planned).unwrap();
    let first = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
        ],
    );
    fs::write(root.join("second.pdf"), b"different file").unwrap();
    let second = embedded(
        root,
        &[
            "embed",
            "second.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
        ],
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
    for path in [&first, &second] {
        assert_eq!(
            good(
                root,
                &["extract", path.to_str().unwrap(), "--store", "store"]
            ),
            b"{\"job\":7}"
        );
    }
    let blob = fs::read_dir(&store)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&blob, b"do not overwrite").unwrap();
    fs::write(root.join("third.pdf"), b"third").unwrap();
    bad(
        root,
        &[
            "embed",
            "third.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
            "--dry-run",
        ],
    );
    bad(
        root,
        &[
            "embed",
            "third.pdf",
            "meta.json",
            "--reference",
            "--store",
            "store",
        ],
    );
    assert!(root.join("third.pdf").exists());
    assert_eq!(fs::read(blob).unwrap(), b"do not overwrite");
}

#[test]
fn reference_options_and_self_references_fail_before_mutation() {
    use sha2::{Digest, Sha256};
    let dir = sandbox();
    let root = dir.path();
    let store = store_dir(root, "store");
    bad(root, &["embed", "report.pdf", "meta.json", "--reference"]);
    bad(
        root,
        &["embed", "report.pdf", "meta.json", "--store", "store"],
    );
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--reference",
            "--store",
            "missing",
        ],
    );
    fs::write(
        root.join("oversize"),
        vec![0; nomen::protocol::MAX_REFERENCE_PAYLOAD + 1],
    )
    .unwrap();
    bad(
        root,
        &[
            "embed",
            "report.pdf",
            "oversize",
            "--format",
            "binary",
            "--reference",
            "--store",
            "store",
        ],
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
    let payload = fs::read(root.join("meta.json")).unwrap();
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    let blob = nomen::store::blob_path(&store, &digest);
    fs::write(&blob, &payload).unwrap();
    bad(
        root,
        &[
            "embed",
            blob.to_str().unwrap(),
            "meta.json",
            "--name",
            "metadata",
            "--reference",
            "--store",
            "store",
        ],
    );
    assert_eq!(fs::read(blob).unwrap(), payload);
    let embedded = embedded(root, &["embed", "report.pdf", "meta.json"]);
    bad(
        root,
        &["verify", embedded.to_str().unwrap(), "--store", "store"],
    );
}

#[test]
fn concurrent_reference_publication_deduplicates_without_clobbering() {
    use sha2::{Digest, Sha256};
    let dir = sandbox();
    let store = store_dir(dir.path(), "store");
    let bytes = b"shared metadata";
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                nomen::store::publish(&store, &digest, bytes).unwrap();
            })
        })
        .collect();
    for thread in handles {
        thread.join().unwrap();
    }
    assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
    assert_eq!(
        fs::read(nomen::store::blob_path(&store, &digest)).unwrap(),
        bytes
    );
}

#[test]
fn directory_syntax_and_empty_extensions_cannot_silently_change_paths() {
    let dir = sandbox();
    let root = dir.path();
    for source in ["report.pdf/", "report.pdf/."] {
        bad(root, &["embed", source, "meta.json"]);
        assert!(root.join("report.pdf").exists());
    }
    for path in ["secret/", "secret/."] {
        bad(root, &["keygen", "--kind", "signing", "--secret", path]);
        assert!(!root.join("secret").exists());
    }
    fs::write(root.join("trailing."), b"file").unwrap();
    bad(root, &["embed", "trailing.", "meta.json"]);
    assert!(root.join("trailing.").exists());
}

fn report(root: &Path, args: &[&str]) -> serde_json::Value {
    let mut args = args.to_vec();
    args.push("--json");
    serde_json::from_slice(&good(root, &args)).unwrap()
}

#[test]
fn command_help_explains_workflows_and_exclusive_inputs() {
    let dir = sandbox();
    let root = dir.path();
    for name in [
        "embed",
        "budget",
        "strip",
        "inspect",
        "list",
        "locate",
        "verify",
        "extract",
        "keygen",
        "public-key",
        "did",
    ] {
        let help = String::from_utf8(good(root, &["help", name])).unwrap();
        assert!(help.contains("Example"), "{name}");
    }
    for args in [
        &["embed", "report.pdf"][..],
        &["embed", "report.pdf", "meta.json", "--data", "{}"],
        &["embed", "report.pdf", "--data", "{}", "--include-did"],
        &[
            "keygen", "alice", "--kind", "signing", "--secret", "another",
        ],
        &[
            "keygen", "alice", "--kind", "signing", "--public", "another",
        ],
        &["budget"],
        &["verify"],
    ] {
        assert_eq!(cli(root, args).status.code(), Some(2), "{args:?}");
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

#[test]
fn capacity_uses_the_same_filename_and_modes_as_embed() {
    let dir = sandbox();
    let root = dir.path();
    let budget = report(
        root,
        &[
            "budget",
            "not present.pdf",
            "--name",
            "report",
            "-m",
            "meta.json",
        ],
    );
    assert_eq!(budget["max_payload_bytes"], 134);
    assert_eq!(budget["fits"], true);
    let plan = report(
        root,
        &["embed", "report.pdf", "--data", "{\"job\":7}", "-n"],
    );
    assert_eq!(plan["payload_bytes"], 9);
    assert_eq!(plan["remaining_bytes"], budget["remaining_bytes"]);
    assert_eq!(
        plan["path"],
        report(root, &["embed", "report.pdf", "meta.json", "-n"])["path"]
    );
    assert!(root.join("report.pdf").is_file());
    fs::write(root.join("large"), [0; 137]).unwrap();
    let over = report(root, &["budget", "report.pdf", "-m", "large"]);
    assert_eq!(over["fits"], false);
    assert_eq!(over["remaining_bytes"], 0);
    assert_eq!(over["over_by_bytes"], 3);
    let error = bad(root, &["embed", "report.pdf", "large"]);
    assert!(error.contains("3 bytes") && error.contains("--reference --store"));
    assert!(
        bad(
            root,
            &["budget", "report.pdf", "--signed", "--did", "--encrypted"]
        )
        .contains("--reference")
    );
    assert!(bad(root, &["embed", "report.pdf", "--data", "{"]).contains("JSON"));
    assert!(root.join("report.pdf").exists());
}

fn pipe_metadata(root: &Path, args: &[&str], bytes: &[u8]) -> Output {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_nomen"))
        .args(args)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn bounded_stdin_and_json_extraction_preserve_exact_bytes() {
    let dir = sandbox();
    let root = dir.path();
    let args = ["embed", "report.pdf", "-", "--format", "binary"];
    let over = pipe_metadata(root, &args, &[0; 135]);
    assert_eq!(over.status.code(), Some(1));
    assert!(over.stdout.is_empty() && root.join("report.pdf").exists());
    let binary = [0xff; 134];
    let exact = pipe_metadata(root, &args, &binary);
    assert!(exact.status.success());
    let path = String::from_utf8(exact.stdout).unwrap();
    let name = path.trim_end();
    let extracted = report(root, &["extract", name]);
    assert_eq!(extracted["payload"]["encoding"], "base64url");
    assert_eq!(
        extracted["payload"],
        report(root, &["inspect", name])["payload"]
    );
    assert_eq!(good(root, &["extract", name]), binary);
    good(root, &["strip", name, "--verify"]);
    let json = " {\"n\":1,\"n\":1.00} \r\n";
    let result = pipe_metadata(root, &["embed", "report.pdf", "-"], json.as_bytes());
    assert!(result.status.success());
    let path = String::from_utf8(result.stdout).unwrap();
    let name = path.trim_end();
    assert_eq!(report(root, &["extract", name])["payload"]["data"], json);
    bad(root, &["extract", name, "--json", "-o", "unwanted"]);
    assert!(!root.join("unwanted").exists());
}

#[test]
fn discovery_lists_only_regular_envelopes_and_never_guesses_between_names() {
    let dir = sandbox();
    let root = dir.path();
    assert_eq!(report(root, &["list"]), serde_json::json!([]));
    let first = embedded(root, &["embed", "report.pdf", "meta.json"]);
    fs::write(root.join("second.pdf"), b"second").unwrap();
    let second = embedded(
        root,
        &["embed", "second.pdf", "meta.json", "--name", "report"],
    );
    fs::write(root.join("bad--nm2--invalid"), b"bad").unwrap();
    let nested = store_dir(root, "inbox");
    fs::copy(&first, nested.join(first.file_name().unwrap())).unwrap();
    symlink(&second, nested.join(second.file_name().unwrap())).unwrap();
    let entries = report(root, &["list"]);
    assert_eq!(entries.as_array().unwrap().len(), 2);
    assert_eq!(entries[0]["name"], "report.pdf");
    assert_eq!(entries[0]["verification"], "not-checked");
    assert!(bad(root, &["locate", "report.pdf"]).contains("multiple"));
    bad(root, &["locate", "absent"]);
    bad(root, &["locate", "inbox/report.pdf/"]);
    assert_eq!(
        report(root, &["list", "inbox"]).as_array().unwrap().len(),
        1
    );
    let path = embedded(root, &["locate", "inbox/report.pdf"]);
    assert_eq!(path, nested.join(first.file_name().unwrap()));
    assert_eq!(
        report(root, &["locate", "inbox/report.pdf"])["path"],
        path.to_str().unwrap()
    );
}

#[test]
fn key_shortcuts_keep_type_checks_private_permissions_and_preflight() {
    let dir = sandbox();
    let root = dir.path();
    for (name, kind) in [("author.v1", "signing"), ("inbox", "recipient")] {
        let result = report(root, &["keygen", name, "--kind", kind]);
        let secret = format!("{name}.key");
        let public = format!("{name}.pub");
        assert_eq!(result["kind"], kind);
        assert_eq!(result["secret"], root.join(&secret).to_str().unwrap());
        assert_eq!(result["public"], root.join(&public).to_str().unwrap());
        assert_eq!(
            fs::metadata(root.join(&secret)).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            good(root, &["public-key", &secret]),
            fs::read(root.join(&public)).unwrap()
        );
        if kind == "signing" {
            assert_eq!(
                result["did"],
                report(root, &["did", "from-key", &public])["did"]
            );
            bad(root, &["public-key", &secret, "--kind", "recipient"]);
        } else {
            assert!(result["did"].is_null());
        }
        bad(root, &["public-key", &public]);
    }
    fs::write(root.join("collision.pub"), b"keep").unwrap();
    bad(root, &["keygen", "collision", "--kind", "signing"]);
    assert!(!root.join("collision.key").exists());
    assert_eq!(fs::read(root.join("collision.pub")).unwrap(), b"keep");
}

#[test]
fn checked_strip_requires_real_trust_and_an_intact_blob() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    let store = store_dir(root, "store");
    let did = signer_did(root);
    let plan = report(
        root,
        &[
            "embed",
            "report.pdf",
            "meta.json",
            "--sign",
            "signer.key",
            "--include-did",
            "--encrypt",
            "recipient.pub",
            "--reference",
            "--store",
            "store",
        ],
    );
    let name = plan["path"].as_str().unwrap();
    let blob = Path::new(plan["blob_path"].as_str().unwrap());
    let inspection = report(root, &["inspect", name]);
    assert_eq!(inspection["signer_did"], did);
    assert_eq!(blob, store.join(inspection["blob_name"].as_str().unwrap()));
    let missing = bad(root, &["extract", name, "--json"]);
    assert!(
        ["--key", "--did", "--store", "--decrypt"]
            .iter()
            .all(|flag| missing.contains(flag))
    );
    bad(root, &["strip", name, "--verify", "--store", "store"]);
    bad(root, &["strip", name, "--key", "signer.pub"]);
    let args = [
        "--did",
        &did,
        "--store",
        "store",
        "--decrypt",
        "recipient.key",
    ];
    let verified = report(root, &[&["extract", name][..], &args].concat());
    assert_eq!(verified["payload"]["data"], "{\"job\":7}");
    let dry = report(root, &[&["strip", name, "-n"][..], &args].concat());
    assert_eq!(dry["verification"], verified["verification"]);
    assert_eq!(dry["verification"]["encryption"], "valid");
    let bytes = fs::read(blob).unwrap();
    fs::write(blob, b"corrupt").unwrap();
    bad(root, &[&["strip", name][..], &args].concat());
    assert!(Path::new(name).is_file());
    fs::write(blob, bytes).unwrap();
    good(root, &[&["strip", name][..], &args].concat());
    assert!(blob.is_file() && root.join("report.pdf").is_file());
}

#[test]
fn batch_verification_reports_in_order_and_never_emits_partial_success() {
    let dir = sandbox();
    let root = dir.path();
    keys(root);
    fs::write(root.join("second.pdf"), b"other").unwrap();
    let first = embedded(
        root,
        &["embed", "report.pdf", "meta.json", "--sign", "signer.key"],
    );
    let second = embedded(
        root,
        &["embed", "second.pdf", "meta.json", "--sign", "signer.key"],
    );
    let (a, b) = (first.to_str().unwrap(), second.to_str().unwrap());
    let args = ["verify", b, a, "--key", "signer.pub"];
    let batch = report(root, &args);
    assert_eq!(
        batch[0],
        report(root, &["verify", b, "--key", "signer.pub"])
    );
    assert_eq!(batch[1]["name"], "report.pdf");
    bad(root, &["verify", b, a]);
    fs::write(a, b"modified").unwrap();
    assert!(bad(root, &["verify", b, a, "--key", "signer.pub", "--json"]).contains("SHA-256"));
    bad(root, &args);
    bad(root, &["strip", a, "--key", "signer.pub"]);
    assert_eq!(fs::read(a).unwrap(), b"modified");
}

#[test]
fn inspection_escapes_controls_and_warns_about_unverified_claims() {
    let dir = sandbox();
    let root = dir.path();
    let path = embedded(
        root,
        &[
            "embed",
            "report.pdf",
            "--data",
            "{\"n\":\"\u{009b}\u{202e}\"}\n",
        ],
    );
    let text = String::from_utf8(good(root, &["inspect", path.to_str().unwrap()])).unwrap();
    assert!(!text.contains(['\u{009b}', '\u{202e}']));
    assert!(text.contains("not checked") && text.contains("Unsigned"));
    bad(
        root,
        &["strip", path.to_str().unwrap(), "--require-signature"],
    );
    assert!(path.exists());
}

#[test]
fn only_a_literal_dash_selects_stdin() {
    let dir = sandbox();
    let root = dir.path();
    fs::write(root.join("-"), b"42").unwrap();
    for arg in ["-/", "-/."] {
        // Empty stdin would be a valid binary payload if the path were normalized.
        let error = bad(
            root,
            &["embed", "report.pdf", "--format", "binary", "--", arg],
        );
        assert!(error.contains("directory path"));
        assert!(root.join("report.pdf").exists());
    }
    let file = embedded(root, &["embed", "report.pdf", "./-"]);
    assert_eq!(good(root, &["extract", file.to_str().unwrap()]), b"42");
}
