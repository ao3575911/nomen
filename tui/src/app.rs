//! Application state machine and keyboard handling for `nomen-tui`.
use crate::{
    ops::{
        self, BatchRow, BudgetInfo, DirEntryInfo, EmbedForm, EmbedOutcome, EntryKind,
        ExtractedPayload, KeyEntryInfo, KeyPairKind, SessionConfig, VerificationReport,
    },
    sanitize::{sanitize_inline_json, sanitize_terminal},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nomen::protocol::Format;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Browser,
    Embed,
    Keys,
    Session,
    Activity,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Browser,
        Tab::Embed,
        Tab::Keys,
        Tab::Session,
        Tab::Activity,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Browser => "1 Browser",
            Self::Embed => "2 Embed",
            Self::Keys => "3 Keys & DID",
            Self::Session => "4 Session",
            Self::Activity => "5 Log & Help",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Browser => Self::Embed,
            Self::Embed => Self::Keys,
            Self::Keys => Self::Session,
            Self::Session => Self::Activity,
            Self::Activity => Self::Browser,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Browser => Self::Activity,
            Self::Embed => Self::Browser,
            Self::Keys => Self::Embed,
            Self::Session => Self::Keys,
            Self::Activity => Self::Session,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserFilter {
    All,
    NomenOnly,
    PlainOnly,
}

impl BrowserFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::NomenOnly,
            Self::NomenOnly => Self::PlainOnly,
            Self::PlainOnly => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::NomenOnly => "Nomen",
            Self::PlainOnly => "Plain",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbedField {
    SourceFile,
    StemOverride,
    Format,
    Sign,
    IncludeDid,
    Encrypt,
    Reference,
    MetadataMode,
    MetadataValue,
}

impl EmbedField {
    pub const ALL: [EmbedField; 9] = [
        Self::SourceFile,
        Self::StemOverride,
        Self::Format,
        Self::Sign,
        Self::IncludeDid,
        Self::Encrypt,
        Self::Reference,
        Self::MetadataMode,
        Self::MetadataValue,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionField {
    WorkDir,
    StoreDir,
    TrustedKey,
    TrustedDid,
    RequireSignature,
    SignKey,
    RecipientPub,
    DecryptKey,
}

impl SessionField {
    pub const ALL: [SessionField; 8] = [
        Self::WorkDir,
        Self::StoreDir,
        Self::TrustedKey,
        Self::TrustedDid,
        Self::RequireSignature,
        Self::SignKey,
        Self::RecipientPub,
        Self::DecryptKey,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptTarget {
    BrowserDir,
    BrowserSearch,
    EmbedSource,
    EmbedStem,
    EmbedMetadataText,
    EmbedMetadataFile,
    SessionField(SessionField),
    SaveExtracted(usize),
    RecoverPublic(usize),
    ResolveDid,
}

pub enum Modal {
    TextPrompt {
        title: String,
        hint: String,
        buffer: String,
        target: PromptTarget,
    },
    Keygen {
        kind: KeyPairKind,
        prefix: String,
    },
    ConfirmEmbed {
        preview: EmbedOutcome,
    },
    ConfirmStrip {
        path: PathBuf,
        plain_name: String,
        verify_first: bool,
    },
    TextViewer {
        title: String,
        subtitle: String,
        lines: Vec<String>,
        scroll: usize,
        can_save_extracted: bool,
    },
    BatchResults {
        rows: Vec<BatchRow>,
        scroll: usize,
    },
    AssignKey {
        key_index: usize,
    },
}

#[derive(Clone, Debug)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Clone, Debug)]
pub enum CachedVerify {
    Ok(VerificationReport),
    Err(String),
}

pub struct App {
    pub should_quit: bool,
    pub tab: Tab,
    pub session: SessionConfig,
    pub status_message: (LogLevel, String),

    // Browser state
    pub entries: Vec<DirEntryInfo>,
    pub visible_indices: Vec<usize>,
    pub browser_selected: usize,
    pub browser_filter: BrowserFilter,
    pub browser_search: String,
    pub verify_cache: HashMap<PathBuf, CachedVerify>,
    pub last_extracted: Option<ExtractedPayload>,

    // Embed state
    pub embed_form: EmbedForm,
    pub embed_selected: usize,
    pub embed_budget: Option<BudgetInfo>,
    pub embed_budget_err: Option<String>,

    // Keys state
    pub keys: Vec<KeyEntryInfo>,
    pub key_selected: usize,

    // Session state
    pub session_selected: usize,

    // Activity state
    pub log: Vec<LogEntry>,
    pub log_scroll: usize,

    // Active modal
    pub modal: Option<Modal>,
}

impl App {
    pub fn new(session: SessionConfig) -> Self {
        let mut app = Self {
            should_quit: false,
            tab: Tab::Browser,
            session,
            status_message: (
                LogLevel::Info,
                "Ready. Inspection is filename-only; pin a trusted key or DID to verify provenance."
                    .into(),
            ),
            entries: Vec::new(),
            visible_indices: Vec::new(),
            browser_selected: 0,
            browser_filter: BrowserFilter::All,
            browser_search: String::new(),
            verify_cache: HashMap::new(),
            last_extracted: None,
            embed_form: EmbedForm::default(),
            embed_selected: 0,
            embed_budget: None,
            embed_budget_err: None,
            keys: Vec::new(),
            key_selected: 0,
            session_selected: 0,
            log: Vec::new(),
            log_scroll: 0,
            modal: None,
        };
        app.refresh_dir();
        app.refresh_keys();
        app.recompute_budget();
        app.record(
            LogLevel::Info,
            format!("Opened workspace {}", app.session.work_dir.display()),
        );
        app
    }

    pub fn record(&mut self, level: LogLevel, message: impl Into<String>) {
        let clean = sanitize_terminal(&message.into());
        self.status_message = (level.clone(), clean.clone());
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ts = format!(
            "{:02}:{:02}:{:02}",
            (secs / 3600) % 24,
            (secs / 60) % 60,
            secs % 60
        );
        self.log.push(LogEntry {
            timestamp: ts,
            level,
            message: clean,
        });
        if self.log.len() > 500 {
            self.log.drain(..self.log.len() - 500);
        }
    }

    pub fn refresh_dir(&mut self) {
        match ops::scan_directory(&self.session.work_dir, self.session.store_dir.as_deref()) {
            Ok((canonical, entries)) => {
                self.session.work_dir = canonical;
                self.entries = entries;
                self.rebuild_filter();
            }
            Err(err) => {
                self.record(LogLevel::Error, format!("Directory scan failed: {err:#}"));
            }
        }
    }

    pub fn refresh_keys(&mut self) {
        match ops::scan_keys(&self.session.work_dir) {
            Ok(keys) => {
                self.keys = keys;
                if self.key_selected >= self.keys.len() {
                    self.key_selected = self.keys.len().saturating_sub(1);
                }
            }
            Err(err) => {
                self.record(LogLevel::Error, format!("Key scan failed: {err:#}"));
            }
        }
    }

    pub fn rebuild_filter(&mut self) {
        let needle = self.browser_search.to_ascii_lowercase();
        self.visible_indices = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                let kind_ok = match self.browser_filter {
                    BrowserFilter::All => true,
                    BrowserFilter::NomenOnly => entry.is_dir() || entry.is_nomen(),
                    BrowserFilter::PlainOnly => entry.is_dir() || entry.is_plain_file(),
                };
                if !kind_ok {
                    return false;
                }
                if needle.is_empty() || matches!(entry.kind, EntryKind::ParentDir) {
                    return true;
                }
                entry.display_name.to_ascii_lowercase().contains(&needle)
                    || entry
                        .nomen()
                        .is_some_and(|n| n.raw_filename.to_ascii_lowercase().contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect();
        if self.browser_selected >= self.visible_indices.len() {
            self.browser_selected = self.visible_indices.len().saturating_sub(1);
        }
    }

    pub fn selected_entry(&self) -> Option<&DirEntryInfo> {
        let idx = *self.visible_indices.get(self.browser_selected)?;
        self.entries.get(idx)
    }

    pub fn recompute_budget(&mut self) {
        if self.embed_form.source_file.trim().is_empty() {
            self.embed_budget = None;
            self.embed_budget_err = None;
            return;
        }
        match ops::compute_budget(&self.embed_form) {
            Ok(info) => {
                self.embed_budget = Some(info);
                self.embed_budget_err = None;
            }
            Err(err) => {
                self.embed_budget = None;
                self.embed_budget_err = Some(sanitize_terminal(&format!("{err:#}")));
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.modal.is_some() {
            self.handle_modal_key(key);
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('1') => {
                self.tab = Tab::Browser;
                return;
            }
            KeyCode::Char('2') => {
                self.tab = Tab::Embed;
                self.recompute_budget();
                return;
            }
            KeyCode::Char('3') => {
                self.tab = Tab::Keys;
                self.refresh_keys();
                return;
            }
            KeyCode::Char('4') => {
                self.tab = Tab::Session;
                return;
            }
            KeyCode::Char('5') | KeyCode::Char('?') => {
                self.tab = Tab::Activity;
                return;
            }
            KeyCode::Tab => {
                self.tab = self.tab.next();
                if self.tab == Tab::Keys {
                    self.refresh_keys();
                } else if self.tab == Tab::Embed {
                    self.recompute_budget();
                }
                return;
            }
            KeyCode::BackTab => {
                self.tab = self.tab.prev();
                if self.tab == Tab::Keys {
                    self.refresh_keys();
                } else if self.tab == Tab::Embed {
                    self.recompute_budget();
                }
                return;
            }
            _ => {}
        }

        match self.tab {
            Tab::Browser => self.handle_browser_key(key),
            Tab::Embed => self.handle_embed_key(key),
            Tab::Keys => self.handle_keys_key(key),
            Tab::Session => self.handle_session_key(key),
            Tab::Activity => self.handle_activity_key(key),
        }
    }

    fn handle_browser_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.visible_indices.is_empty() {
                    self.browser_selected =
                        (self.browser_selected + 1).min(self.visible_indices.len() - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.browser_selected = self.browser_selected.saturating_sub(1);
            }
            KeyCode::Char('g') => self.browser_selected = 0,
            KeyCode::Char('G') => {
                self.browser_selected = self.visible_indices.len().saturating_sub(1);
            }
            KeyCode::Char('h') | KeyCode::Backspace => {
                if let Some(parent) = self.session.work_dir.parent().map(Path::to_path_buf) {
                    self.session.work_dir = parent;
                    self.browser_search.clear();
                    self.browser_selected = 0;
                    self.refresh_dir();
                    self.refresh_keys();
                }
            }
            KeyCode::Enter => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                if entry.is_dir() {
                    self.session.work_dir = entry.path;
                    self.browser_search.clear();
                    self.browser_selected = 0;
                    self.refresh_dir();
                    self.refresh_keys();
                } else if entry.is_nomen() {
                    self.open_inspect_modal(&entry);
                } else {
                    self.prefill_embed(&entry.path);
                }
            }
            KeyCode::Char('r') => {
                self.refresh_dir();
                self.refresh_keys();
                self.record(LogLevel::Info, "Refreshed directory listing.");
            }
            KeyCode::Char('f') => {
                self.browser_filter = self.browser_filter.next();
                self.rebuild_filter();
                self.record(
                    LogLevel::Info,
                    format!("Filter: {}", self.browser_filter.label()),
                );
            }
            KeyCode::Char('/') => {
                self.modal = Some(Modal::TextPrompt {
                    title: "Filter filenames".into(),
                    hint: "Matches plain or raw filename (empty clears filter)".into(),
                    buffer: self.browser_search.clone(),
                    target: PromptTarget::BrowserSearch,
                });
            }
            KeyCode::Char('p') => {
                self.modal = Some(Modal::TextPrompt {
                    title: "Open directory".into(),
                    hint: "Enter a local directory path".into(),
                    buffer: self.session.work_dir.display().to_string(),
                    target: PromptTarget::BrowserDir,
                });
            }
            KeyCode::Char('v') => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                if !entry.is_nomen() {
                    self.record(LogLevel::Warn, "Select a Nomen envelope to verify.");
                    return;
                }
                self.verify_selected(&entry);
            }
            KeyCode::Char('V') => {
                let rows = ops::batch_verify(&self.entries, &self.session);
                if rows.is_empty() {
                    self.record(LogLevel::Warn, "No Nomen files in this directory.");
                    return;
                }
                let ok_count = rows.iter().filter(|r| r.outcome.is_ok()).count();
                let fail_count = rows.len() - ok_count;
                for row in &rows {
                    let cached = match &row.outcome {
                        Ok(rep) => CachedVerify::Ok(rep.clone()),
                        Err(err) => CachedVerify::Err(err.clone()),
                    };
                    self.verify_cache.insert(row.path.clone(), cached);
                }
                self.record(
                    if fail_count == 0 {
                        LogLevel::Ok
                    } else {
                        LogLevel::Warn
                    },
                    format!("Batch verify: {ok_count} passed, {fail_count} failed."),
                );
                self.modal = Some(Modal::BatchResults { rows, scroll: 0 });
            }
            KeyCode::Char('x') => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                if !entry.is_nomen() {
                    self.record(LogLevel::Warn, "Select a Nomen envelope to extract.");
                    return;
                }
                self.extract_selected(&entry);
            }
            KeyCode::Char('e') => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                if entry.is_plain_file() {
                    self.prefill_embed(&entry.path);
                } else {
                    self.record(
                        LogLevel::Warn,
                        "Select a plain regular file to embed metadata into.",
                    );
                }
            }
            KeyCode::Char('s') => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                let Some(plain_name) = entry.nomen().map(|n| n.plain_name.clone()) else {
                    self.record(LogLevel::Warn, "Select a Nomen envelope to strip.");
                    return;
                };
                self.modal = Some(Modal::ConfirmStrip {
                    path: entry.path,
                    plain_name,
                    verify_first: true,
                });
            }
            KeyCode::Char('c') => {
                let Some(entry) = self.selected_entry().cloned() else {
                    return;
                };
                let cmd = ops::cli_verify_command(&entry.path, &self.session);
                self.modal = Some(Modal::TextViewer {
                    title: "Equivalent CLI command".into(),
                    subtitle: "Copy/paste into your shell".into(),
                    lines: vec![
                        cmd,
                        String::new(),
                        "Note: Nomen verifies against explicit trusted keys/DIDs only.".into(),
                    ],
                    scroll: 0,
                    can_save_extracted: false,
                });
            }
            _ => {}
        }
    }

    fn verify_selected(&mut self, entry: &DirEntryInfo) {
        match ops::verify_file(&entry.path, &self.session) {
            Ok(report) => {
                let level = if report.encryption == ops::CheckStatus::NotChecked
                    || report.signature == ops::CheckStatus::Absent
                {
                    LogLevel::Warn
                } else {
                    LogLevel::Ok
                };
                self.record(level, format!("{}: {}", report.name, report.badge()));
                self.verify_cache
                    .insert(entry.path.clone(), CachedVerify::Ok(report));
            }
            Err(err) => {
                let msg = format!("{err:#}");
                self.record(LogLevel::Error, format!("Verify failed: {msg}"));
                self.verify_cache
                    .insert(entry.path.clone(), CachedVerify::Err(msg));
            }
        }
    }

    fn extract_selected(&mut self, entry: &DirEntryInfo) {
        match ops::extract_file(&entry.path, &self.session) {
            Ok(extracted) => {
                self.verify_cache.insert(
                    entry.path.clone(),
                    CachedVerify::Ok(extracted.verification.clone()),
                );
                let mut lines = vec![
                    format!("Status:     {}", extracted.verification.badge()),
                    format!("Content:    {}", extracted.verification.content.label()),
                    format!("Signature:  {}", extracted.verification.signature.label()),
                    format!("Encryption: {}", extracted.verification.encryption.label()),
                    format!("Reference:  {}", extracted.verification.reference.label()),
                    format!(
                        "Format:     {:?} ({} bytes)",
                        extracted.format,
                        extracted.bytes.len()
                    ),
                ];
                if let Some(id) = &extracted.verification.signer_did {
                    lines.push(format!("Signer DID: {id}"));
                }
                for note in &extracted.verification.notes {
                    lines.push(format!("Note:       {note}"));
                }
                lines.push("─".repeat(60));
                match extracted.format {
                    Format::Json => {
                        let safe = sanitize_inline_json(&extracted.bytes);
                        lines.extend(
                            safe.chars()
                                .collect::<Vec<_>>()
                                .chunks(100)
                                .map(|c| c.iter().collect::<String>()),
                        );
                    }
                    Format::Binary => {
                        let b64 = URL_SAFE_NO_PAD.encode(&*extracted.bytes);
                        lines.push("(binary, displayed as base64url)".into());
                        lines.extend(
                            b64.chars()
                                .collect::<Vec<_>>()
                                .chunks(80)
                                .map(|c| c.iter().collect::<String>()),
                        );
                    }
                }
                let name = extracted.verification.name.clone();
                self.last_extracted = Some(extracted);
                self.record(
                    LogLevel::Ok,
                    format!("Verified & extracted metadata from {name}."),
                );
                self.modal = Some(Modal::TextViewer {
                    title: format!("Verified Metadata — {name}"),
                    subtitle:
                        "Press o to save exact bytes to a new private (0600) file | Esc close"
                            .into(),
                    lines,
                    scroll: 0,
                    can_save_extracted: true,
                });
            }
            Err(err) => {
                self.record(LogLevel::Error, format!("Extract refused: {err:#}"));
            }
        }
    }

    fn open_inspect_modal(&mut self, entry: &DirEntryInfo) {
        let Some(n) = entry.nomen() else { return };
        let mut lines = vec![
            format!("Plain name:   {}", sanitize_terminal(&n.plain_name)),
            format!(
                "Protocol:     nm{} ({})",
                n.version,
                if n.is_reference {
                    "reference"
                } else {
                    "inline"
                }
            ),
            format!("Format:       {:?}", n.format),
            format!(
                "Signed:       {}",
                if n.signed {
                    "yes (unverified unless checked)"
                } else {
                    "no"
                }
            ),
            format!(
                "Encrypted:    {}",
                if n.encrypted { "yes (HPKE Base)" } else { "no" }
            ),
            format!(
                "Embedded DID: {}",
                if n.has_did {
                    "yes (UNVERIFIED claim)"
                } else {
                    "no"
                }
            ),
            format!("SHA-256:      {}", n.sha256),
        ];
        if let Some(id) = &n.signer_did {
            lines.push(format!("Signer DID:   {id} [UNVERIFIED]"));
        }
        if let Some(blob) = &n.blob_name {
            let status = match n.blob_present_in_store {
                Some(true) => "present in session store (hash unchecked)",
                Some(false) => "MISSING from session store",
                None => "no store configured in Session tab",
            };
            lines.push(format!("Blob file:    {blob}"));
            lines.push(format!("Blob status:  {status}"));
        } else if let Some(sz) = n.stored_bytes {
            lines.push(format!(
                "Stored bytes: {sz} {}",
                if n.encrypted {
                    "(ciphertext + 48 B HPKE overhead)"
                } else {
                    "(plaintext)"
                }
            ));
        }
        if let Some(preview) = &n.inline_preview {
            lines.push(String::new());
            lines.push("Inline payload (unverified):".into());
            lines.push(preview.clone());
        }
        lines.push(String::new());
        lines.push(format!("Raw filename ({} B):", n.raw_filename.len()));
        for chunk in n.raw_filename.as_bytes().chunks(80) {
            lines.push(sanitize_terminal(&String::from_utf8_lossy(chunk)));
        }
        self.modal = Some(Modal::TextViewer {
            title: format!(
                "Inspect (Unverified) — {}",
                sanitize_terminal(&n.plain_name)
            ),
            subtitle: "Filename-only decode; file contents and signatures not checked".into(),
            lines,
            scroll: 0,
            can_save_extracted: false,
        });
    }

    fn prefill_embed(&mut self, path: &Path) {
        self.embed_form.source_file = path.display().to_string();
        self.embed_form.stem_override.clear();
        self.embed_form.sign = self.session.sign_key.is_some();
        self.embed_form.encrypt = self.session.recipient_pub.is_some();
        self.embed_form.include_did = false;
        self.embed_form.reference = false;
        self.tab = Tab::Embed;
        self.embed_selected = 0;
        self.recompute_budget();
        self.record(
            LogLevel::Info,
            format!("Loaded {} into Embed builder.", path.display()),
        );
    }

    fn handle_embed_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.embed_selected = (self.embed_selected + 1).min(EmbedField::ALL.len() - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.embed_selected = self.embed_selected.saturating_sub(1);
            }
            KeyCode::Char('s') => {
                self.embed_form.sign = !self.embed_form.sign;
                if !self.embed_form.sign {
                    self.embed_form.include_did = false;
                }
                self.recompute_budget();
            }
            KeyCode::Char('i') => {
                if self.embed_form.sign {
                    self.embed_form.include_did = !self.embed_form.include_did;
                    self.recompute_budget();
                } else {
                    self.record(LogLevel::Warn, "Enable Sign first before embedding a DID.");
                }
            }
            KeyCode::Char('e') => {
                self.embed_form.encrypt = !self.embed_form.encrypt;
                self.recompute_budget();
            }
            KeyCode::Char('r') => {
                self.embed_form.reference = !self.embed_form.reference;
                self.recompute_budget();
            }
            KeyCode::Char('m') => {
                self.embed_form.metadata_from_file = !self.embed_form.metadata_from_file;
                self.recompute_budget();
            }
            KeyCode::Char('c') => {
                let cmd = ops::cli_embed_command(&self.embed_form, &self.session);
                self.modal = Some(Modal::TextViewer {
                    title: "Equivalent Embed CLI command".into(),
                    subtitle: "Avoid --data for secrets in shared shells; prefer a file or stdin"
                        .into(),
                    lines: vec![cmd],
                    scroll: 0,
                    can_save_extracted: false,
                });
            }
            KeyCode::Char('d') => self.trigger_embed(true),
            KeyCode::Char('x') => self.trigger_embed(false),
            KeyCode::Enter | KeyCode::Char(' ') => self.activate_embed_field(),
            _ => {}
        }
    }

    fn activate_embed_field(&mut self) {
        let Some(&field) = EmbedField::ALL.get(self.embed_selected) else {
            return;
        };
        match field {
            EmbedField::SourceFile => {
                self.modal = Some(Modal::TextPrompt {
                    title: "Source file path".into(),
                    hint: "Regular file to rename (contents stay unchanged)".into(),
                    buffer: self.embed_form.source_file.clone(),
                    target: PromptTarget::EmbedSource,
                });
            }
            EmbedField::StemOverride => {
                self.modal = Some(Modal::TextPrompt {
                    title: "Stem override (--name)".into(),
                    hint: "Leave empty to keep original stem; strip restores this stem".into(),
                    buffer: self.embed_form.stem_override.clone(),
                    target: PromptTarget::EmbedStem,
                });
            }
            EmbedField::Format => {
                self.embed_form.format = match self.embed_form.format {
                    Format::Json => Format::Binary,
                    Format::Binary => Format::Json,
                };
                self.recompute_budget();
            }
            EmbedField::Sign => {
                self.embed_form.sign = !self.embed_form.sign;
                if !self.embed_form.sign {
                    self.embed_form.include_did = false;
                }
                self.recompute_budget();
            }
            EmbedField::IncludeDid => {
                if self.embed_form.sign {
                    self.embed_form.include_did = !self.embed_form.include_did;
                    self.recompute_budget();
                } else {
                    self.record(LogLevel::Warn, "Enable Sign first before embedding a DID.");
                }
            }
            EmbedField::Encrypt => {
                self.embed_form.encrypt = !self.embed_form.encrypt;
                self.recompute_budget();
            }
            EmbedField::Reference => {
                self.embed_form.reference = !self.embed_form.reference;
                self.recompute_budget();
            }
            EmbedField::MetadataMode => {
                self.embed_form.metadata_from_file = !self.embed_form.metadata_from_file;
                self.recompute_budget();
            }
            EmbedField::MetadataValue => {
                if self.embed_form.metadata_from_file {
                    self.modal = Some(Modal::TextPrompt {
                        title: "Metadata file path".into(),
                        hint: "Exact file bytes will be embedded or stored externally".into(),
                        buffer: self.embed_form.metadata_file.clone(),
                        target: PromptTarget::EmbedMetadataFile,
                    });
                } else {
                    self.modal = Some(Modal::TextPrompt {
                        title: "Inline metadata".into(),
                        hint: "Exact bytes (no trailing newline added)".into(),
                        buffer: self.embed_form.metadata_text.clone(),
                        target: PromptTarget::EmbedMetadataText,
                    });
                }
            }
        }
    }

    fn trigger_embed(&mut self, dry_run: bool) {
        match ops::run_embed(&self.embed_form, &self.session, true) {
            Ok(preview) => {
                if dry_run {
                    let mut lines = vec![
                        "Dry-run OK (no file renamed, no blob written)".to_string(),
                        format!("Protocol:      nm{}", preview.version),
                        format!("Filename size: {} / 255 bytes", preview.filename_bytes),
                        format!(
                            "Payload size:  {} / {} bytes ({} remaining)",
                            preview.payload_bytes,
                            preview.max_payload_bytes,
                            preview.max_payload_bytes - preview.payload_bytes
                        ),
                    ];
                    if let Some(d) = &preview.signer_did {
                        lines.push(format!("Embedded DID:  {d}"));
                    }
                    if let Some(b) = &preview.blob_path {
                        lines.push(format!("Blob target:   {}", b.display()));
                    }
                    lines.push(String::new());
                    lines.push("Destination filename:".into());
                    for chunk in preview.filename.as_bytes().chunks(80) {
                        lines.push(sanitize_terminal(&String::from_utf8_lossy(chunk)));
                    }
                    self.record(
                        LogLevel::Ok,
                        format!(
                            "Dry-run OK: {} B filename ({} B payload).",
                            preview.filename_bytes, preview.payload_bytes
                        ),
                    );
                    self.modal = Some(Modal::TextViewer {
                        title: "Embed Dry-Run Preview".into(),
                        subtitle: "Encrypted previews use fresh randomness on actual embed".into(),
                        lines,
                        scroll: 0,
                        can_save_extracted: false,
                    });
                } else {
                    self.modal = Some(Modal::ConfirmEmbed { preview });
                }
            }
            Err(err) => {
                self.record(LogLevel::Error, format!("Embed check failed: {err:#}"));
            }
        }
    }

    fn handle_keys_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.keys.is_empty() {
                    self.key_selected = (self.key_selected + 1).min(self.keys.len() - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.key_selected = self.key_selected.saturating_sub(1);
            }
            KeyCode::Char('r') => {
                self.refresh_keys();
                self.record(LogLevel::Info, "Refreshed key list.");
            }
            KeyCode::Char('g') => {
                self.modal = Some(Modal::Keygen {
                    kind: KeyPairKind::Signing,
                    prefix: String::new(),
                });
            }
            KeyCode::Char('p') => {
                let Some(entry) = self.keys.get(self.key_selected) else {
                    return;
                };
                if !entry.is_secret {
                    self.record(
                        LogLevel::Warn,
                        "Select a secret .key file to recover its public key.",
                    );
                    return;
                }
                let default_out = entry.path.with_file_name(format!(
                    "{}-recovered.pub",
                    entry.name.trim_end_matches(".key")
                ));
                self.modal = Some(Modal::TextPrompt {
                    title: format!("Recover public key from {}", entry.name),
                    hint: "Saves to a new file (never overwrites)".into(),
                    buffer: default_out.display().to_string(),
                    target: PromptTarget::RecoverPublic(self.key_selected),
                });
            }
            KeyCode::Char('t') => {
                if self.keys.is_empty() {
                    self.record(LogLevel::Warn, "No key files in current directory.");
                    return;
                }
                self.modal = Some(Modal::AssignKey {
                    key_index: self.key_selected,
                });
            }
            KeyCode::Char('d') => {
                let Some(entry) = self.keys.get(self.key_selected) else {
                    return;
                };
                let Some(id) = entry.did.clone() else {
                    self.record(LogLevel::Warn, "Selected key has no Ed25519 did:key.");
                    return;
                };
                match ops::resolve_did_pretty(&id) {
                    Ok(doc) => {
                        self.modal = Some(Modal::TextViewer {
                            title: "Offline DID Document (Signature-Only)".into(),
                            subtitle: "Expanded locally; establishes no trust or authority".into(),
                            lines: doc.lines().map(ToString::to_string).collect(),
                            scroll: 0,
                            can_save_extracted: false,
                        });
                    }
                    Err(err) => self.record(LogLevel::Error, format!("DID error: {err:#}")),
                }
            }
            KeyCode::Char('R') => {
                self.modal = Some(Modal::TextPrompt {
                    title: "Resolve did:key offline".into(),
                    hint: "Paste a canonical Ed25519 did:key:z... identifier".into(),
                    buffer: self.session.trusted_did.clone().unwrap_or_default(),
                    target: PromptTarget::ResolveDid,
                });
            }
            _ => {}
        }
    }

    fn handle_session_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.session_selected =
                    (self.session_selected + 1).min(SessionField::ALL.len() - 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.session_selected = self.session_selected.saturating_sub(1);
            }
            KeyCode::Char('c') => {
                let Some(&field) = SessionField::ALL.get(self.session_selected) else {
                    return;
                };
                match field {
                    SessionField::WorkDir => {
                        self.record(LogLevel::Warn, "Working directory cannot be cleared.");
                    }
                    SessionField::StoreDir => self.session.store_dir = None,
                    SessionField::TrustedKey => self.session.trusted_key = None,
                    SessionField::TrustedDid => self.session.trusted_did = None,
                    SessionField::RequireSignature => self.session.require_signature = false,
                    SessionField::SignKey => self.session.sign_key = None,
                    SessionField::RecipientPub => self.session.recipient_pub = None,
                    SessionField::DecryptKey => self.session.decrypt_key = None,
                }
                self.refresh_dir();
                self.record(LogLevel::Info, "Cleared session field.");
            }
            KeyCode::Char('C') => {
                let wd = self.session.work_dir.clone();
                self.session = SessionConfig::new(wd);
                self.verify_cache.clear();
                self.refresh_dir();
                self.record(
                    LogLevel::Info,
                    "Cleared all session keys, DID pin, and store.",
                );
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let Some(&field) = SessionField::ALL.get(self.session_selected) else {
                    return;
                };
                if field == SessionField::RequireSignature {
                    self.session.require_signature = !self.session.require_signature;
                    self.record(
                        LogLevel::Info,
                        format!(
                            "Require signature: {}",
                            if self.session.require_signature {
                                "ON"
                            } else {
                                "OFF"
                            }
                        ),
                    );
                    return;
                }
                let (title, hint, current) = match field {
                    SessionField::WorkDir => (
                        "Working directory",
                        "Directory to browse",
                        self.session.work_dir.display().to_string(),
                    ),
                    SessionField::StoreDir => (
                        "Store directory (--store)",
                        "Existing private directory for v2 .nmb blobs (empty clears)",
                        self.session
                            .store_dir
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ),
                    SessionField::TrustedKey => (
                        "Trusted signer public key (--key)",
                        "Independently trusted ed25519-public file (clears --did)",
                        self.session
                            .trusted_key
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ),
                    SessionField::TrustedDid => (
                        "Trusted signer DID (--did)",
                        "Independently trusted Ed25519 did:key (clears --key)",
                        self.session.trusted_did.clone().unwrap_or_default(),
                    ),
                    SessionField::SignKey => (
                        "Signing secret key (--sign)",
                        "Private mode-0600 ed25519-secret file for embedding",
                        self.session
                            .sign_key
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ),
                    SessionField::RecipientPub => (
                        "Recipient public key (--encrypt)",
                        "x25519-public file for embedding encrypted metadata",
                        self.session
                            .recipient_pub
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ),
                    SessionField::DecryptKey => (
                        "Recipient secret key (--decrypt)",
                        "Private mode-0600 x25519-secret file for verify/extract",
                        self.session
                            .decrypt_key
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ),
                    SessionField::RequireSignature => unreachable!(),
                };
                self.modal = Some(Modal::TextPrompt {
                    title: title.into(),
                    hint: hint.into(),
                    buffer: current,
                    target: PromptTarget::SessionField(field),
                });
            }
            _ => {}
        }
    }

    fn handle_activity_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.log_scroll = self.log_scroll.saturating_add(1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.log_scroll = self.log_scroll.saturating_sub(1);
            }
            KeyCode::Char('g') => self.log_scroll = 0,
            KeyCode::Char('G') => self.log_scroll = self.log.len(),
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.modal.take() else {
            return;
        };
        match modal {
            Modal::TextPrompt {
                title,
                hint,
                mut buffer,
                target,
            } => match key.code {
                KeyCode::Esc => {}
                KeyCode::Enter => self.commit_prompt(target, buffer),
                KeyCode::Backspace => {
                    buffer.pop();
                    self.modal = Some(Modal::TextPrompt {
                        title,
                        hint,
                        buffer,
                        target,
                    });
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    buffer.push(c);
                    self.modal = Some(Modal::TextPrompt {
                        title,
                        hint,
                        buffer,
                        target,
                    });
                }
                _ => {
                    self.modal = Some(Modal::TextPrompt {
                        title,
                        hint,
                        buffer,
                        target,
                    });
                }
            },
            Modal::Keygen {
                mut kind,
                mut prefix,
            } => match key.code {
                KeyCode::Esc => {}
                KeyCode::Tab => {
                    kind = match kind {
                        KeyPairKind::Signing => KeyPairKind::Recipient,
                        KeyPairKind::Recipient => KeyPairKind::Signing,
                    };
                    self.modal = Some(Modal::Keygen { kind, prefix });
                }
                KeyCode::Backspace => {
                    prefix.pop();
                    self.modal = Some(Modal::Keygen { kind, prefix });
                }
                KeyCode::Enter => {
                    let target = if Path::new(&prefix).is_absolute() {
                        PathBuf::from(prefix.trim())
                    } else {
                        self.session.work_dir.join(prefix.trim())
                    };
                    match ops::generate_keypair(kind, &target) {
                        Ok(created) => {
                            let did_note = created
                                .did
                                .as_deref()
                                .map(|d| format!(" (DID {d})"))
                                .unwrap_or_default();
                            self.record(
                                LogLevel::Ok,
                                format!(
                                    "Created {} pair: {} & {}{did_note}",
                                    kind.label(),
                                    created.secret_path.display(),
                                    created.public_path.display()
                                ),
                            );
                            self.refresh_keys();
                            self.refresh_dir();
                        }
                        Err(err) => {
                            self.record(LogLevel::Error, format!("Keygen failed: {err:#}"));
                        }
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    prefix.push(c);
                    self.modal = Some(Modal::Keygen { kind, prefix });
                }
                _ => {
                    self.modal = Some(Modal::Keygen { kind, prefix });
                }
            },
            Modal::ConfirmEmbed { preview } => match key.code {
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.record(LogLevel::Info, "Embed cancelled.");
                }
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    match ops::run_embed(&self.embed_form, &self.session, false) {
                        Ok(done) => {
                            let blob_note = done
                                .blob_path
                                .as_ref()
                                .map(|p| {
                                    format!(
                                        " + blob {}",
                                        p.file_name().unwrap_or_default().to_string_lossy()
                                    )
                                })
                                .unwrap_or_default();
                            self.record(
                                LogLevel::Ok,
                                format!(
                                    "Embedded nm{} ({} B name, {} B payload{blob_note}).",
                                    done.version, done.filename_bytes, done.payload_bytes
                                ),
                            );
                            self.embed_form.source_file.clear();
                            self.recompute_budget();
                            self.refresh_dir();
                            self.tab = Tab::Browser;
                        }
                        Err(err) => {
                            self.record(LogLevel::Error, format!("Embed failed: {err:#}"));
                        }
                    }
                }
                _ => {
                    self.modal = Some(Modal::ConfirmEmbed { preview });
                }
            },
            Modal::ConfirmStrip {
                path,
                plain_name,
                mut verify_first,
            } => match key.code {
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.record(LogLevel::Info, "Strip cancelled.");
                }
                KeyCode::Char('v') | KeyCode::Tab | KeyCode::Char(' ') => {
                    verify_first = !verify_first;
                    self.modal = Some(Modal::ConfirmStrip {
                        path,
                        plain_name,
                        verify_first,
                    });
                }
                KeyCode::Char('d') => {
                    match ops::run_strip(&path, &self.session, verify_first, true) {
                        Ok((dest, rep)) => {
                            let check = rep.as_ref().map(|r| r.badge()).unwrap_or("unchecked");
                            self.record(
                                LogLevel::Ok,
                                format!("Dry-run strip OK ({check}) -> {}", dest.display()),
                            );
                        }
                        Err(err) => {
                            self.record(LogLevel::Error, format!("Dry-run strip failed: {err:#}"));
                        }
                    }
                }
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    match ops::run_strip(&path, &self.session, verify_first, false) {
                        Ok((dest, rep)) => {
                            let check = rep.as_ref().map(|r| r.badge()).unwrap_or("unchecked");
                            self.verify_cache.remove(&path);
                            self.record(
                                LogLevel::Ok,
                                format!("Stripped ({check}) -> {}", dest.display()),
                            );
                            self.refresh_dir();
                        }
                        Err(err) => {
                            self.record(LogLevel::Error, format!("Strip failed: {err:#}"));
                        }
                    }
                }
                _ => {
                    self.modal = Some(Modal::ConfirmStrip {
                        path,
                        plain_name,
                        verify_first,
                    });
                }
            },
            Modal::TextViewer {
                title,
                subtitle,
                lines,
                mut scroll,
                can_save_extracted,
            } => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {}
                KeyCode::Down | KeyCode::Char('j') => {
                    scroll = scroll.saturating_add(1).min(lines.len().saturating_sub(1));
                    self.modal = Some(Modal::TextViewer {
                        title,
                        subtitle,
                        lines,
                        scroll,
                        can_save_extracted,
                    });
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    scroll = scroll.saturating_sub(1);
                    self.modal = Some(Modal::TextViewer {
                        title,
                        subtitle,
                        lines,
                        scroll,
                        can_save_extracted,
                    });
                }
                KeyCode::Char('o') if can_save_extracted => {
                    let default_name = self
                        .last_extracted
                        .as_ref()
                        .map(|e| {
                            let ext = match e.format {
                                Format::Json => "json",
                                Format::Binary => "bin",
                            };
                            self.session
                                .work_dir
                                .join(format!("{}.metadata.{ext}", e.verification.name))
                                .display()
                                .to_string()
                        })
                        .unwrap_or_default();
                    self.modal = Some(Modal::TextPrompt {
                        title: "Save extracted metadata".into(),
                        hint: "Writes exact bytes to a new private (0600) file; never overwrites"
                            .into(),
                        buffer: default_name,
                        target: PromptTarget::SaveExtracted(0),
                    });
                }
                _ => {
                    self.modal = Some(Modal::TextViewer {
                        title,
                        subtitle,
                        lines,
                        scroll,
                        can_save_extracted,
                    });
                }
            },
            Modal::BatchResults { rows, mut scroll } => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {}
                KeyCode::Down | KeyCode::Char('j') => {
                    scroll = scroll.saturating_add(1).min(rows.len().saturating_sub(1));
                    self.modal = Some(Modal::BatchResults { rows, scroll });
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    scroll = scroll.saturating_sub(1);
                    self.modal = Some(Modal::BatchResults { rows, scroll });
                }
                _ => {
                    self.modal = Some(Modal::BatchResults { rows, scroll });
                }
            },
            Modal::AssignKey { key_index } => {
                let Some(entry) = self.keys.get(key_index).cloned() else {
                    return;
                };
                match key.code {
                    KeyCode::Esc => {}
                    KeyCode::Char('1') => {
                        if entry.kind_label == "ed25519-public" {
                            self.session.trusted_key = Some(entry.path.clone());
                            self.session.trusted_did = None;
                            self.record(
                                LogLevel::Ok,
                                format!("Pinned trusted signer key: {}", entry.name),
                            );
                        } else {
                            self.record(LogLevel::Warn, "Need an ed25519-public key for --key.");
                        }
                    }
                    KeyCode::Char('2') => {
                        if let Some(id) = entry.did {
                            self.session.trusted_did = Some(id.clone());
                            self.session.trusted_key = None;
                            self.record(LogLevel::Ok, format!("Pinned trusted DID: {id}"));
                        } else {
                            self.record(LogLevel::Warn, "Selected key has no Ed25519 DID.");
                        }
                    }
                    KeyCode::Char('3') => {
                        if entry.kind_label == "ed25519-secret" {
                            self.session.sign_key = Some(entry.path.clone());
                            self.record(
                                LogLevel::Ok,
                                format!("Set signing secret: {}", entry.name),
                            );
                        } else {
                            self.record(LogLevel::Warn, "Need an ed25519-secret key for --sign.");
                        }
                    }
                    KeyCode::Char('4') => {
                        if entry.kind_label == "x25519-public" {
                            self.session.recipient_pub = Some(entry.path.clone());
                            self.record(
                                LogLevel::Ok,
                                format!("Set recipient public key: {}", entry.name),
                            );
                        } else {
                            self.record(LogLevel::Warn, "Need an x25519-public key for --encrypt.");
                        }
                    }
                    KeyCode::Char('5') => {
                        if entry.kind_label == "x25519-secret" {
                            self.session.decrypt_key = Some(entry.path.clone());
                            self.record(
                                LogLevel::Ok,
                                format!("Set decrypt secret key: {}", entry.name),
                            );
                        } else {
                            self.record(LogLevel::Warn, "Need an x25519-secret key for --decrypt.");
                        }
                    }
                    _ => self.modal = Some(Modal::AssignKey { key_index }),
                }
            }
        }
    }

    fn commit_prompt(&mut self, target: PromptTarget, buffer: String) {
        let trimmed = buffer.trim();
        match target {
            PromptTarget::BrowserSearch => {
                self.browser_search = trimmed.to_string();
                self.rebuild_filter();
            }
            PromptTarget::BrowserDir => {
                let p = PathBuf::from(trimmed);
                match ops::scan_directory(&p, self.session.store_dir.as_deref()) {
                    Ok((canonical, _)) => {
                        self.session.work_dir = canonical;
                        self.browser_search.clear();
                        self.browser_selected = 0;
                        self.refresh_dir();
                        self.refresh_keys();
                        self.record(
                            LogLevel::Info,
                            format!("Changed directory to {}", self.session.work_dir.display()),
                        );
                    }
                    Err(err) => self.record(LogLevel::Error, format!("Cannot open dir: {err:#}")),
                }
            }
            PromptTarget::EmbedSource => {
                self.embed_form.source_file = trimmed.to_string();
                self.recompute_budget();
            }
            PromptTarget::EmbedStem => {
                self.embed_form.stem_override = trimmed.to_string();
                self.recompute_budget();
            }
            PromptTarget::EmbedMetadataText => {
                // Preserve exact bytes entered (including spaces)!
                self.embed_form.metadata_text = buffer;
                self.recompute_budget();
            }
            PromptTarget::EmbedMetadataFile => {
                self.embed_form.metadata_file = trimmed.to_string();
                self.recompute_budget();
            }
            PromptTarget::SessionField(field) => {
                let opt_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
                match field {
                    SessionField::WorkDir => {
                        if let Some(p) = opt_path {
                            self.session.work_dir = p;
                        }
                    }
                    SessionField::StoreDir => self.session.store_dir = opt_path,
                    SessionField::TrustedKey => {
                        self.session.trusted_key = opt_path;
                        if self.session.trusted_key.is_some() {
                            self.session.trusted_did = None;
                        }
                    }
                    SessionField::TrustedDid => {
                        self.session.trusted_did = (!trimmed.is_empty()).then(|| trimmed.into());
                        if self.session.trusted_did.is_some() {
                            self.session.trusted_key = None;
                        }
                    }
                    SessionField::SignKey => self.session.sign_key = opt_path,
                    SessionField::RecipientPub => self.session.recipient_pub = opt_path,
                    SessionField::DecryptKey => self.session.decrypt_key = opt_path,
                    SessionField::RequireSignature => {}
                }
                self.verify_cache.clear();
                self.refresh_dir();
                self.refresh_keys();
                self.record(LogLevel::Info, "Updated session configuration.");
            }
            PromptTarget::SaveExtracted(_) => {
                if let Some(extracted) = &self.last_extracted {
                    let target_path = PathBuf::from(trimmed);
                    match ops::save_extracted(&target_path, extracted) {
                        Ok(saved) => {
                            self.record(
                                LogLevel::Ok,
                                format!(
                                    "Saved {} bytes to {} (0600).",
                                    extracted.bytes.len(),
                                    saved.display()
                                ),
                            );
                            self.refresh_dir();
                        }
                        Err(err) => self.record(LogLevel::Error, format!("Save failed: {err:#}")),
                    }
                }
            }
            PromptTarget::RecoverPublic(idx) => {
                if let Some(entry) = self.keys.get(idx).cloned() {
                    let out = PathBuf::from(trimmed);
                    match ops::recover_public_key(&entry.path, &out) {
                        Ok((saved, kind)) => {
                            self.record(
                                LogLevel::Ok,
                                format!("Recovered {kind} key -> {}", saved.display()),
                            );
                            self.refresh_keys();
                            self.refresh_dir();
                        }
                        Err(err) => {
                            self.record(LogLevel::Error, format!("Recovery failed: {err:#}"));
                        }
                    }
                }
            }
            PromptTarget::ResolveDid => match ops::resolve_did_pretty(trimmed) {
                Ok(doc) => {
                    self.record(LogLevel::Ok, "Resolved did:key offline.");
                    self.modal = Some(Modal::TextViewer {
                        title: "Offline DID Document (Signature-Only)".into(),
                        subtitle: "Expanded locally; establishes no trust or authority".into(),
                        lines: doc.lines().map(ToString::to_string).collect(),
                        scroll: 0,
                        can_save_extracted: false,
                    });
                }
                Err(err) => self.record(LogLevel::Error, format!("Invalid DID: {err:#}")),
            },
        }
    }
}
