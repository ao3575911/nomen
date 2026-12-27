//! Ratatui rendering for `nomen-tui`.
use crate::{
    app::{App, CachedVerify, EmbedField, LogLevel, Modal, SessionField, Tab},
    ops::{CheckStatus, EntryKind, KeyPairKind},
    sanitize::{format_bytes, sanitize_terminal, truncate_middle, truncate_tail},
};
use nomen::protocol::{Format, MAX_FILENAME};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Row, Table,
        TableState, Wrap,
    },
};

const ACCENT: Color = Color::Cyan;
const OK: Color = Color::LightGreen;
const WARN: Color = Color::Yellow;
const ERR: Color = Color::LightRed;
const MUTED: Color = Color::DarkGray;
const FG: Color = Color::White;
const SEL_BG: Color = Color::Rgb(32, 54, 72);
const PANEL_BG: Color = Color::Reset;
const BADGE_BG: Color = Color::Rgb(28, 38, 48);

fn panel<'a>(title: impl Into<Line<'a>>, border_color: Color) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(PANEL_BG))
}

fn badge(text: &str, fg: Color) -> Span<'static> {
    Span::styled(
        format!(" {text} "),
        Style::default()
            .fg(fg)
            .bg(BADGE_BG)
            .add_modifier(Modifier::BOLD),
    )
}

pub fn render(frame: &mut Frame, app: &App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, app, root[0]);
    match app.tab {
        Tab::Browser => render_browser(frame, app, root[1]),
        Tab::Embed => render_embed(frame, app, root[1]),
        Tab::Keys => render_keys(frame, app, root[1]),
        Tab::Session => render_session(frame, app, root[1]),
        Tab::Activity => render_activity(frame, app, root[1]),
    }
    render_footer(frame, app, root[2]);

    if let Some(modal) = &app.modal {
        render_modal(frame, app, modal);
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![
        Span::styled(
            " NOMEN ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ];
    for tab in Tab::ALL {
        let active = tab == app.tab;
        let style = if active {
            Style::default()
                .fg(Color::Black)
                .bg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        spans.push(Span::styled(format!(" {} ", tab.title()), style));
        spans.push(Span::raw(" "));
    }

    let trust = app.session.trust_summary();
    let trust_color = if app.session.trusted_did.is_some() || app.session.trusted_key.is_some() {
        OK
    } else {
        WARN
    };
    let store_label = if app.session.store_dir.is_some() {
        "store:on"
    } else {
        "store:off"
    };

    let right_spans = vec![
        badge(&sanitize_terminal(&trust), trust_color),
        Span::raw(" "),
        badge(
            store_label,
            if app.session.store_dir.is_some() {
                ACCENT
            } else {
                MUTED
            },
        ),
    ];

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(42)])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(spans)).block(
            Block::default()
                .borders(Borders::TOP | Borders::BOTTOM | Borders::LEFT)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(MUTED)),
        ),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(right_spans))
            .alignment(ratatui::layout::Alignment::Right)
            .block(
                Block::default()
                    .borders(Borders::TOP | Borders::BOTTOM | Borders::RIGHT)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(MUTED)),
            ),
        chunks[1],
    );
}

fn render_browser(frame: &mut Frame, app: &App, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let filter_tag = if app.browser_search.is_empty() {
        app.browser_filter.label().to_string()
    } else {
        format!(
            "{} | /{}",
            app.browser_filter.label(),
            sanitize_terminal(&app.browser_search)
        )
    };
    let title = format!(
        " {}  [{}] ",
        truncate_middle(
            &sanitize_terminal(&app.session.work_dir.display().to_string()),
            split[0].width.saturating_sub(24) as usize
        ),
        filter_tag
    );

    let name_max = split[0].width.saturating_sub(28) as usize;
    let items: Vec<ListItem> = app
        .visible_indices
        .iter()
        .map(|&idx| {
            let entry = &app.entries[idx];
            let safe_name = truncate_tail(&sanitize_terminal(&entry.display_name), name_max.max(8));
            let line = match &entry.kind {
                EntryKind::ParentDir => Line::from(vec![
                    Span::styled("  dir  ", Style::default().fg(ACCENT)),
                    Span::styled("..", Style::default().fg(FG).add_modifier(Modifier::BOLD)),
                ]),
                EntryKind::Directory => Line::from(vec![
                    Span::styled("  dir  ", Style::default().fg(ACCENT)),
                    Span::styled(
                        format!("{safe_name}/"),
                        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                ]),
                EntryKind::PlainFile => Line::from(vec![
                    Span::styled(" file  ", Style::default().fg(MUTED)),
                    Span::styled(safe_name, Style::default().fg(Color::Gray)),
                    Span::styled(
                        format!("  {}", format_bytes(entry.size)),
                        Style::default().fg(MUTED),
                    ),
                ]),
                EntryKind::Nomen(n) => {
                    let (status_ch, status_col) = match app.verify_cache.get(&entry.path) {
                        Some(CachedVerify::Ok(rep))
                            if rep.signature == CheckStatus::Valid
                                && rep.encryption != CheckStatus::NotChecked =>
                        {
                            ("✓", OK)
                        }
                        Some(CachedVerify::Ok(_)) => ("~", WARN),
                        Some(CachedVerify::Err(_)) => ("✗", ERR),
                        None => ("?", WARN),
                    };
                    let mut spans = vec![
                        Span::styled(
                            format!(" {status_ch}nm{} ", n.version),
                            Style::default().fg(status_col).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            safe_name,
                            Style::default().fg(FG).add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(" "),
                    ];
                    if n.signed {
                        spans.push(Span::styled("S", Style::default().fg(OK)));
                    }
                    if n.encrypted {
                        spans.push(Span::styled("E", Style::default().fg(Color::Magenta)));
                    }
                    if n.is_reference {
                        spans.push(Span::styled("R", Style::default().fg(ACCENT)));
                    }
                    if n.has_did {
                        spans.push(Span::styled("D", Style::default().fg(WARN)));
                    }
                    Line::from(spans)
                }
            };
            ListItem::new(line)
        })
        .collect();

    let mut state = ListState::default();
    if !app.visible_indices.is_empty() {
        state.select(Some(app.browser_selected));
    }

    let list = List::new(items)
        .block(panel(title, ACCENT))
        .highlight_style(Style::default().bg(SEL_BG).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸");
    frame.render_stateful_widget(list, split[0], &mut state);

    render_inspector(frame, app, split[1]);
}

fn render_inspector(frame: &mut Frame, app: &App, area: Rect) {
    let Some(entry) = app.selected_entry() else {
        frame.render_widget(
            Paragraph::new("Empty directory. Press p to open another directory.")
                .style(Style::default().fg(MUTED))
                .block(panel(" Inspector ", MUTED)),
            area,
        );
        return;
    };

    match &entry.kind {
        EntryKind::ParentDir | EntryKind::Directory => {
            let lines = vec![
                Line::from(Span::styled(
                    format!("Directory: {}", sanitize_terminal(&entry.display_name)),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    sanitize_terminal(&entry.path.display().to_string()),
                    Style::default().fg(MUTED),
                )),
                Line::from(""),
                Line::from("Press Enter to open this directory."),
                Line::from("Press h or Backspace to move up."),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(" Inspector ", MUTED)),
                area,
            );
        }
        EntryKind::PlainFile => {
            let lines = vec![
                Line::from(vec![badge("PLAIN FILE", MUTED)]),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Name:  ", Style::default().fg(MUTED)),
                    Span::styled(
                        sanitize_terminal(&entry.display_name),
                        Style::default().fg(FG).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Size:  ", Style::default().fg(MUTED)),
                    Span::raw(format!(
                        "{} ({} bytes)",
                        format_bytes(entry.size),
                        entry.size
                    )),
                ]),
                Line::from(vec![
                    Span::styled("Path:  ", Style::default().fg(MUTED)),
                    Span::styled(
                        sanitize_terminal(&entry.path.display().to_string()),
                        Style::default().fg(Color::Gray),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "Press e or Enter to attach Nomen metadata.",
                    Style::default().fg(ACCENT),
                )),
                Line::from(Span::styled(
                    "File contents are never modified by Nomen.",
                    Style::default().fg(MUTED),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(" Inspector ", MUTED)),
                area,
            );
        }
        EntryKind::Nomen(n) => {
            let mut lines = Vec::new();
            let (banner_text, banner_color) = match app.verify_cache.get(&entry.path) {
                Some(CachedVerify::Ok(rep)) => {
                    let color = if rep.signature == CheckStatus::Valid
                        && rep.encryption != CheckStatus::NotChecked
                    {
                        OK
                    } else {
                        WARN
                    };
                    (rep.badge(), color)
                }
                Some(CachedVerify::Err(_)) => ("VERIFICATION FAILED", ERR),
                None => ("UNVERIFIED — FILENAME ONLY", WARN),
            };
            lines.push(Line::from(vec![
                badge(banner_text, banner_color),
                Span::raw(" "),
                badge(&format!("nm{}", n.version), ACCENT),
                Span::raw(" "),
                badge(
                    match n.format {
                        Format::Json => "JSON",
                        Format::Binary => "BIN",
                    },
                    Color::White,
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(kv_line("Name", &sanitize_terminal(&n.plain_name), FG));
            lines.push(kv_line(
                "File size",
                &format!("{} ({} B)", format_bytes(entry.size), entry.size),
                Color::Gray,
            ));
            lines.push(kv_line(
                "Mode",
                if n.is_reference {
                    "reference (external .nmb)"
                } else {
                    "embedded (inline)"
                },
                if n.is_reference { ACCENT } else { Color::Gray },
            ));
            lines.push(kv_line(
                "Filename",
                &format!("{} / {MAX_FILENAME} B", n.raw_filename.len()),
                Color::Gray,
            ));
            lines.push(kv_line(
                "SHA-256",
                &truncate_middle(&n.sha256, 36),
                Color::Gray,
            ));
            if let Some(id) = &n.signer_did {
                lines.push(kv_line("Claimed DID", &truncate_middle(id, 38), WARN));
            }
            if let Some(blob) = &n.blob_name {
                let (txt, col) = match n.blob_present_in_store {
                    Some(true) => ("present (unchecked)", OK),
                    Some(false) => ("MISSING in store", ERR),
                    None => ("set store in tab 4", WARN),
                };
                lines.push(kv_line("Blob", &truncate_middle(blob, 30), Color::Gray));
                lines.push(kv_line("Blob state", txt, col));
            } else if let Some(sz) = n.stored_bytes {
                lines.push(kv_line(
                    "Stored",
                    &format!(
                        "{sz} B{}",
                        if n.encrypted {
                            " (incl. 48 B HPKE)"
                        } else {
                            ""
                        }
                    ),
                    Color::Gray,
                ));
            }

            if let Some(cached) = app.verify_cache.get(&entry.path) {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "── Verification ──",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                )));
                match cached {
                    CachedVerify::Ok(rep) => {
                        lines.push(kv_line("Content", rep.content.label(), OK));
                        lines.push(kv_line(
                            "Signature",
                            rep.signature.label(),
                            status_color(&rep.signature),
                        ));
                        lines.push(kv_line(
                            "Encryption",
                            rep.encryption.label(),
                            status_color(&rep.encryption),
                        ));
                        lines.push(kv_line(
                            "Reference",
                            rep.reference.label(),
                            status_color(&rep.reference),
                        ));
                        for note in &rep.notes {
                            lines.push(Line::from(Span::styled(
                                format!("! {}", sanitize_terminal(note)),
                                Style::default().fg(WARN),
                            )));
                        }
                    }
                    CachedVerify::Err(err) => {
                        lines.push(Line::from(Span::styled(
                            sanitize_terminal(err),
                            Style::default().fg(ERR),
                        )));
                    }
                }
            }

            if let Some(preview) = &n.inline_preview {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "── Inline Metadata (unverified) ──",
                    Style::default().fg(MUTED),
                )));
                lines.push(Line::from(Span::styled(
                    truncate_tail(preview, 220),
                    Style::default().fg(Color::White),
                )));
            }

            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    "v",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" verify  "),
                Span::styled(
                    "V",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" batch  "),
                Span::styled(
                    "x",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" extract  "),
                Span::styled(
                    "s",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" strip  "),
                Span::styled(
                    "c",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" CLI"),
            ]));

            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(" Inspector ", banner_color)),
                area,
            );
        }
    }
}

fn status_color(status: &CheckStatus) -> Color {
    match status {
        CheckStatus::Valid | CheckStatus::Matches => OK,
        CheckStatus::NotChecked => WARN,
        CheckStatus::Absent => MUTED,
    }
}

fn kv_line<'a>(label: &'static str, value: &str, color: Color) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{label:<13}"), Style::default().fg(MUTED)),
        Span::styled(value.to_string(), Style::default().fg(color)),
    ])
}

fn render_embed(frame: &mut Frame, app: &App, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let f = &app.embed_form;
    let bool_box = |v: bool| if v { "[x]" } else { "[ ]" };
    let rows_data = [
        (
            "Source file",
            if f.source_file.is_empty() {
                "<Enter to choose>".into()
            } else {
                sanitize_terminal(&f.source_file)
            },
        ),
        (
            "Stem (--name)",
            if f.stem_override.is_empty() {
                "<keep original stem>".into()
            } else {
                sanitize_terminal(&f.stem_override)
            },
        ),
        (
            "Format",
            match f.format {
                Format::Json => "JSON (validated, exact bytes)".into(),
                Format::Binary => "Binary (arbitrary bytes)".into(),
            },
        ),
        (
            "Sign (s)",
            format!(
                "{}  {}",
                bool_box(f.sign),
                app.session
                    .sign_key
                    .as_ref()
                    .map(|p| sanitize_terminal(&p.display().to_string()))
                    .unwrap_or_else(|| "(set in Session tab)".into())
            ),
        ),
        (
            "Embed DID (i)",
            format!("{}  (v2; requires Sign)", bool_box(f.sign && f.include_did)),
        ),
        (
            "Encrypt (e)",
            format!(
                "{}  {}",
                bool_box(f.encrypt),
                app.session
                    .recipient_pub
                    .as_ref()
                    .map(|p| sanitize_terminal(&p.display().to_string()))
                    .unwrap_or_else(|| "(set in Session tab)".into())
            ),
        ),
        (
            "Reference (r)",
            format!(
                "{}  {}",
                bool_box(f.reference),
                app.session
                    .store_dir
                    .as_ref()
                    .map(|p| sanitize_terminal(&p.display().to_string()))
                    .unwrap_or_else(|| "(set store in Session tab)".into())
            ),
        ),
        (
            "Input mode (m)",
            if f.metadata_from_file {
                "From file".into()
            } else {
                "Inline text".into()
            },
        ),
        (
            if f.metadata_from_file {
                "Metadata file"
            } else {
                "Metadata text"
            },
            if f.metadata_from_file {
                if f.metadata_file.is_empty() {
                    "<Enter to set path>".into()
                } else {
                    sanitize_terminal(&f.metadata_file)
                }
            } else {
                truncate_tail(&sanitize_terminal(&f.metadata_text), 44)
            },
        ),
    ];

    let items: Vec<ListItem> = rows_data
        .iter()
        .enumerate()
        .map(|(i, (label, val))| {
            let selected = i == app.embed_selected;
            let label_style = if selected {
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(MUTED)
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{label:<16}"), label_style),
                Span::styled(val.clone(), Style::default().fg(FG)),
            ]))
        })
        .collect();
    let mut state = ListState::default();
    state.select(Some(app.embed_selected));
    let form_list = List::new(items)
        .block(panel(" Embed Builder (Enter edit / toggle) ", ACCENT))
        .highlight_style(Style::default().bg(SEL_BG))
        .highlight_symbol("▸");
    frame.render_stateful_widget(form_list, split[0], &mut state);

    // Right pane: Live budget gauge + preview
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Min(6),
        ])
        .split(split[1]);

    if let Some(info) = &app.embed_budget {
        let ratio = if info.max_payload_bytes == 0 {
            1.0
        } else {
            (info.used_bytes as f64 / info.max_payload_bytes as f64).min(1.0)
        };
        let color = if info.fits { OK } else { ERR };
        frame.render_widget(
            Gauge::default()
                .block(panel(" Plaintext Payload Budget ", color))
                .gauge_style(Style::default().fg(color).bg(BADGE_BG))
                .ratio(ratio)
                .label(format!(
                    "{} / {} B {}",
                    info.used_bytes,
                    info.max_payload_bytes,
                    if info.fits { "(fits)" } else { "(OVER)" }
                )),
            right[0],
        );

        let fn_ratio = (info.estimated_filename_bytes as f64 / MAX_FILENAME as f64).min(1.0);
        let fn_color = if info.estimated_filename_bytes <= MAX_FILENAME {
            ACCENT
        } else {
            ERR
        };
        frame.render_widget(
            Gauge::default()
                .block(panel(" Filename Length (ASCII max 255) ", fn_color))
                .gauge_style(Style::default().fg(fn_color).bg(BADGE_BG))
                .ratio(fn_ratio)
                .label(format!(
                    "~{} / {MAX_FILENAME} B",
                    info.estimated_filename_bytes
                )),
            right[1],
        );

        let mut notes = vec![
            kv_line(
                "Target stem",
                &format!(
                    "{}{}",
                    info.human,
                    if info.extension.is_empty() {
                        String::new()
                    } else {
                        format!(".{}", info.extension)
                    }
                ),
                FG,
            ),
            kv_line(
                "Protocol",
                if f.reference || (f.sign && f.include_did) {
                    "nm2 (v2 extension)"
                } else {
                    "nm1 (v1 portable)"
                },
                ACCENT,
            ),
        ];
        if let Some(valid) = info.json_valid {
            notes.push(kv_line(
                "JSON syntax",
                if valid { "valid" } else { "INVALID" },
                if valid { OK } else { ERR },
            ));
        }
        if let Some(warn) = &info.warning {
            notes.push(Line::from(""));
            notes.push(Line::from(Span::styled(
                format!("! {warn}"),
                Style::default().fg(WARN).add_modifier(Modifier::BOLD),
            )));
        }
        notes.push(Line::from(""));
        notes.push(Line::from(vec![
            Span::styled(
                "d",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" dry-run   "),
            Span::styled("x", Style::default().fg(OK).add_modifier(Modifier::BOLD)),
            Span::raw(" embed   "),
            Span::styled(
                "c",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" CLI"),
        ]));
        frame.render_widget(
            Paragraph::new(notes)
                .wrap(Wrap { trim: false })
                .block(panel(" Budget Details ", MUTED)),
            right[2],
        );
    } else {
        let msg = app
            .embed_budget_err
            .clone()
            .unwrap_or_else(|| "Select a source file in Browser (press e) or enter a path.".into());
        frame.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(if app.embed_budget_err.is_some() {
                    ERR
                } else {
                    MUTED
                }))
                .wrap(Wrap { trim: false })
                .block(panel(" Live Budget ", MUTED)),
            area.intersection(Rect::new(
                right[0].x,
                right[0].y,
                right[0].width,
                area.height,
            )),
        );
    }
    let _ = EmbedField::ALL;
}

fn render_keys(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(["File", "Type", "Perms", "DID (derived locally)"])
        .style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))
        .bottom_margin(1);
    let rows: Vec<Row> = app
        .keys
        .iter()
        .map(|k| {
            let perms_text = format!(
                "{:04o}{}",
                k.perms_octal,
                if k.is_secret && !k.perms_ok { " !" } else { "" }
            );
            let perms_color = if k.is_secret && !k.perms_ok {
                ERR
            } else if k.is_secret {
                OK
            } else {
                MUTED
            };
            let did_cell = if let Some(err) = &k.error {
                Span::styled(sanitize_terminal(err), Style::default().fg(ERR))
            } else if let Some(d) = &k.did {
                Span::styled(truncate_middle(d, 36), Style::default().fg(Color::Gray))
            } else {
                Span::styled("— (encryption only)", Style::default().fg(MUTED))
            };
            Row::new(vec![
                ratatui::widgets::Cell::from(sanitize_terminal(&k.name)),
                ratatui::widgets::Cell::from(k.kind_label.clone()),
                ratatui::widgets::Cell::from(Span::styled(
                    perms_text,
                    Style::default().fg(perms_color),
                )),
                ratatui::widgets::Cell::from(did_cell),
            ])
        })
        .collect();
    let mut state = TableState::default();
    if !app.keys.is_empty() {
        state.select(Some(app.key_selected));
    }
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(24),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Percentage(46),
        ],
    )
    .header(header)
    .block(panel(
        format!(
            " Keys & Offline DIDs in {} ",
            truncate_middle(
                &sanitize_terminal(&app.session.work_dir.display().to_string()),
                42
            )
        ),
        ACCENT,
    ))
    .row_highlight_style(Style::default().bg(SEL_BG).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸");
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_session(frame: &mut Frame, app: &App, area: Rect) {
    let s = &app.session;
    let fields = [
        (
            "Working dir",
            s.work_dir.display().to_string(),
            (true, "active directory".to_string()),
        ),
        (
            "Store dir (--store)",
            s.store_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unset>".into()),
            s.validate_store(),
        ),
        (
            "Trusted key (--key)",
            s.trusted_key
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unset>".into()),
            s.validate_trusted_key(),
        ),
        (
            "Trusted DID (--did)",
            s.trusted_did.clone().unwrap_or_else(|| "<unset>".into()),
            s.validate_trusted_did(),
        ),
        (
            "Require signature",
            if s.require_signature {
                "[x] ON (reject unsigned)".into()
            } else {
                "[ ] OFF".into()
            },
            (
                true,
                if s.require_signature {
                    "unsigned envelopes fail verify/extract".into()
                } else {
                    "unsigned checks consistency only".into()
                },
            ),
        ),
        (
            "Sign key (--sign)",
            s.sign_key
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unset>".into()),
            s.validate_sign_key(),
        ),
        (
            "Recipient (--encrypt)",
            s.recipient_pub
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unset>".into()),
            s.validate_recipient_pub(),
        ),
        (
            "Decrypt (--decrypt)",
            s.decrypt_key
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unset>".into()),
            s.validate_decrypt_key(),
        ),
    ];

    let header = Row::new(["Setting", "Value", "Validation"])
        .style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))
        .bottom_margin(1);
    let rows: Vec<Row> = fields
        .iter()
        .map(|(name, val, (ok, msg))| {
            let color = if msg == "unset" {
                MUTED
            } else if *ok {
                OK
            } else {
                ERR
            };
            Row::new(vec![
                ratatui::widgets::Cell::from(*name),
                ratatui::widgets::Cell::from(truncate_middle(&sanitize_terminal(val), 36)),
                ratatui::widgets::Cell::from(Span::styled(
                    truncate_tail(&sanitize_terminal(msg), 40),
                    Style::default().fg(color),
                )),
            ])
        })
        .collect();
    let mut state = TableState::default();
    state.select(Some(app.session_selected));
    let table = Table::new(
        rows,
        [
            Constraint::Length(23),
            Constraint::Percentage(38),
            Constraint::Percentage(42),
        ],
    )
    .header(header)
    .block(panel(
        " Session Context & Explicit Trust Pins (never persisted, never auto-trusted) ",
        ACCENT,
    ))
    .row_highlight_style(Style::default().bg(SEL_BG).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸");
    frame.render_stateful_widget(table, area, &mut state);
    let _ = SessionField::ALL;
}

fn render_activity(frame: &mut Frame, app: &App, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let visible_height = split[0].height.saturating_sub(2) as usize;
    let start = app
        .log_scroll
        .min(app.log.len().saturating_sub(visible_height));
    let lines: Vec<Line> = app
        .log
        .iter()
        .skip(start)
        .take(visible_height.max(1))
        .map(|entry| {
            let (tag, col) = match entry.level {
                LogLevel::Info => ("INFO", ACCENT),
                LogLevel::Ok => (" OK ", OK),
                LogLevel::Warn => ("WARN", WARN),
                LogLevel::Error => ("ERR ", ERR),
            };
            Line::from(vec![
                Span::styled(format!("{} ", entry.timestamp), Style::default().fg(MUTED)),
                Span::styled(
                    format!("[{tag}] "),
                    Style::default().fg(col).add_modifier(Modifier::BOLD),
                ),
                Span::raw(entry.message.clone()),
            ])
        })
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(panel(" Session Activity Log (no secrets logged) ", ACCENT)),
        split[0],
    );

    let help = vec![
        Line::from(Span::styled(
            "Global",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  1-5 / Tab    Switch tabs"),
        Line::from("  q / Ctrl+C   Quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Browser (1)",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  j/k, ↑/↓     Move cursor"),
        Line::from("  Enter / h    Open / parent dir"),
        Line::from("  /  f  r  p   Search, filter, refresh, cd"),
        Line::from("  v / V        Verify one / batch all"),
        Line::from("  x            Verify & extract metadata"),
        Line::from("  e / s / c    Embed, strip, CLI command"),
        Line::from(""),
        Line::from(Span::styled(
            "Embed (2)",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  s/i/e/r/m    Toggle flags"),
        Line::from("  d / x / c    Dry-run / embed / CLI"),
        Line::from(""),
        Line::from(Span::styled(
            "Keys (3) & Session (4)",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from("  g / p / t    Keygen, recover, assign"),
        Line::from("  d / R        DID document / resolve"),
        Line::from("  c / C        Clear field / clear all"),
        Line::from(""),
        Line::from(Span::styled(
            "Security: embedded DIDs are NEVER auto-trusted.",
            Style::default().fg(WARN),
        )),
    ];
    frame.render_widget(
        Paragraph::new(help)
            .wrap(Wrap { trim: false })
            .block(panel(" Keyboard Reference ", MUTED)),
        split[1],
    );
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let hint = match app.tab {
        Tab::Browser => {
            "j/k move · Enter inspect/open · v verify · V batch · x extract · e embed · s strip · / search · f filter · q quit"
        }
        Tab::Embed => {
            "j/k field · Enter edit · s sign · i did · e encrypt · r ref · m mode · d dry-run · x embed · c CLI · q quit"
        }
        Tab::Keys => {
            "j/k move · g keygen · p recover pub · t assign to session · d DID doc · R resolve DID · r refresh · q quit"
        }
        Tab::Session => "j/k field · Enter edit/toggle · c clear field · C clear all · q quit",
        Tab::Activity => "j/k scroll · g top · G bottom · 1-4 return · q quit",
    };
    let (level, msg) = &app.status_message;
    let color = match level {
        LogLevel::Info => Color::Gray,
        LogLevel::Ok => OK,
        LogLevel::Warn => WARN,
        LogLevel::Error => ERR,
    };
    let lines = vec![
        Line::from(Span::styled(msg.clone(), Style::default().fg(color))),
        Line::from(Span::styled(hint, Style::default().fg(MUTED))),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let w = (area.width.saturating_mul(percent_x) / 100)
        .max(40.min(area.width))
        .min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

fn render_modal(frame: &mut Frame, app: &App, modal: &Modal) {
    let area = frame.area();
    match modal {
        Modal::TextPrompt {
            title,
            hint,
            buffer,
            ..
        } => {
            let rect = centered_rect(72, 7, area);
            frame.render_widget(Clear, rect);
            let lines = vec![
                Line::from(Span::styled(hint.clone(), Style::default().fg(MUTED))),
                Line::from(""),
                Line::from(vec![
                    Span::styled(
                        "> ",
                        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{}█", sanitize_terminal(buffer)),
                        Style::default().fg(FG),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "Enter confirm · Esc cancel",
                    Style::default().fg(MUTED),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(format!(" {title} "), ACCENT)),
                rect,
            );
        }
        Modal::Keygen { kind, prefix } => {
            let rect = centered_rect(64, 9, area);
            frame.render_widget(Clear, rect);
            let lines = vec![
                Line::from(vec![
                    Span::styled("Key type (Tab): ", Style::default().fg(MUTED)),
                    badge(
                        kind.label(),
                        match kind {
                            KeyPairKind::Signing => OK,
                            KeyPairKind::Recipient => ACCENT,
                        },
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Prefix: ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!("{}█", sanitize_terminal(prefix)),
                        Style::default().fg(FG),
                    ),
                ]),
                Line::from(Span::styled(
                    "Creates PREFIX.key (0600) and PREFIX.pub (no overwrite).",
                    Style::default().fg(MUTED),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Tab switch kind · Enter create · Esc cancel",
                    Style::default().fg(MUTED),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines).block(panel(" Generate Keypair ", ACCENT)),
                rect,
            );
        }
        Modal::ConfirmEmbed { preview } => {
            let rect = centered_rect(78, 13, area);
            frame.render_widget(Clear, rect);
            let mut lines = vec![
                kv_line(
                    "Source",
                    &sanitize_terminal(&preview.source_path.display().to_string()),
                    FG,
                ),
                kv_line("Protocol", &format!("nm{}", preview.version), ACCENT),
                kv_line(
                    "Filename",
                    &format!("{} / 255 B", preview.filename_bytes),
                    OK,
                ),
                kv_line(
                    "Payload",
                    &format!(
                        "{} / {} B",
                        preview.payload_bytes, preview.max_payload_bytes
                    ),
                    OK,
                ),
            ];
            if let Some(blob) = &preview.blob_path {
                lines.push(kv_line(
                    "Blob file",
                    &truncate_middle(&sanitize_terminal(&blob.display().to_string()), 52),
                    ACCENT,
                ));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                truncate_middle(&sanitize_terminal(&preview.filename), 70),
                Style::default().fg(Color::Gray),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "File bytes & inode remain unchanged. Press y/Enter to rename · n/Esc cancel",
                Style::default().fg(WARN),
            )));
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(" Confirm Embed (atomic no-replace) ", OK)),
                rect,
            );
        }
        Modal::ConfirmStrip {
            plain_name,
            verify_first,
            ..
        } => {
            let rect = centered_rect(68, 10, area);
            frame.render_widget(Clear, rect);
            let lines = vec![
                kv_line("Restore to", &sanitize_terminal(plain_name), FG),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Verify first (Space): ", Style::default().fg(MUTED)),
                    badge(
                        if *verify_first {
                            "ON (checked strip)"
                        } else {
                            "OFF (plain strip)"
                        },
                        if *verify_first { OK } else { WARN },
                    ),
                ]),
                Line::from(Span::styled(
                    "Stripping discards inline metadata from the filename (blobs stay in store).",
                    Style::default().fg(MUTED),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "y/Enter strip · d dry-run · Space toggle verify · n/Esc cancel",
                    Style::default().fg(MUTED),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(panel(" Confirm Strip ", WARN)),
                rect,
            );
        }
        Modal::TextViewer {
            title,
            subtitle,
            lines,
            scroll,
            ..
        } => {
            let rect = centered_rect(84, 22, area);
            frame.render_widget(Clear, rect);
            let visible = rect.height.saturating_sub(4) as usize;
            let mut body: Vec<Line> = vec![
                Line::from(Span::styled(subtitle.clone(), Style::default().fg(MUTED))),
                Line::from(""),
            ];
            body.extend(
                lines
                    .iter()
                    .skip(*scroll)
                    .take(visible.max(1))
                    .map(|l| Line::from(l.clone())),
            );
            frame.render_widget(
                Paragraph::new(body)
                    .wrap(Wrap { trim: false })
                    .block(panel(format!(" {title} "), ACCENT)),
                rect,
            );
        }
        Modal::BatchResults { rows, scroll } => {
            let rect = centered_rect(84, 20, area);
            frame.render_widget(Clear, rect);
            let visible = rect.height.saturating_sub(5) as usize;
            let mut body: Vec<Line> = Vec::new();
            for row in rows.iter().skip(*scroll).take(visible.max(1)) {
                match &row.outcome {
                    Ok(rep) => {
                        let col = if rep.signature == CheckStatus::Valid
                            && rep.encryption != CheckStatus::NotChecked
                        {
                            OK
                        } else {
                            WARN
                        };
                        body.push(Line::from(vec![
                            Span::styled(
                                format!(
                                    " {:<22} ",
                                    truncate_tail(&sanitize_terminal(&row.name), 22)
                                ),
                                Style::default().fg(FG),
                            ),
                            badge(rep.badge(), col),
                        ]));
                    }
                    Err(err) => {
                        body.push(Line::from(vec![
                            Span::styled(
                                format!(
                                    " {:<22} ",
                                    truncate_tail(&sanitize_terminal(&row.name), 22)
                                ),
                                Style::default().fg(FG),
                            ),
                            badge("FAIL", ERR),
                            Span::raw(" "),
                            Span::styled(
                                truncate_tail(&sanitize_terminal(err), 38),
                                Style::default().fg(ERR),
                            ),
                        ]));
                    }
                }
            }
            let ok = rows.iter().filter(|r| r.outcome.is_ok()).count();
            frame.render_widget(
                Paragraph::new(body).block(panel(
                    format!(
                        " Batch Verify ({ok}/{} passed) — j/k scroll · Esc close ",
                        rows.len()
                    ),
                    if ok == rows.len() { OK } else { WARN },
                )),
                rect,
            );
        }
        Modal::AssignKey { key_index } => {
            let rect = centered_rect(64, 11, area);
            frame.render_widget(Clear, rect);
            let name = app
                .keys
                .get(*key_index)
                .map(|k| sanitize_terminal(&k.name))
                .unwrap_or_default();
            let lines = vec![
                Line::from(Span::styled(
                    format!("Assign {name} to session slot:"),
                    Style::default().fg(FG).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from("  [1] Trusted signer public key (--key)"),
                Line::from("  [2] Trusted signer DID (--did)"),
                Line::from("  [3] Signing secret key (--sign)"),
                Line::from("  [4] Recipient public key (--encrypt)"),
                Line::from("  [5] Recipient secret key (--decrypt)"),
                Line::from(""),
                Line::from(Span::styled(
                    "Press 1-5 or Esc to cancel",
                    Style::default().fg(MUTED),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines).block(panel(" Assign Key to Session ", ACCENT)),
                rect,
            );
        }
    }
}
