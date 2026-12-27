use super::{format_label, print_json, print_path};
use anyhow::{Context, Result, ensure};
use nomen::protocol::{Filename, Format};
use serde::Serialize;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Serialize)]
struct Entry {
    name: String,
    path: PathBuf,
    version: u8,
    format: Format,
    signed: bool,
    encrypted: bool,
    mode: &'static str,
    verification: &'static str,
}

// Only look at directory entries. Never follow a matching symlink, open a file,
// read payloads from a store or make an implicit choice between duplicate names.
fn scan(directory: &Path, wanted: Option<&str>) -> Result<Vec<Entry>> {
    let directory = directory
        .canonicalize()
        .context("cannot resolve directory")?;
    ensure!(
        directory.to_str().is_some(),
        "resolved directory must be UTF-8"
    );
    let mut entries = Vec::new();
    for item in fs::read_dir(directory).context("cannot list directory")? {
        let item = item?;
        let leaf = item.file_name();
        let Some(name) = leaf.to_str().filter(|s| s.contains("--nm")) else {
            continue;
        };
        if !item.file_type()?.is_file() {
            continue;
        }
        let Ok(filename) = Filename::parse(name) else {
            continue;
        };
        let plain = filename.conventional_name();
        if let Some(wanted) = wanted {
            if wanted != plain {
                continue;
            }
            ensure!(
                entries.is_empty(),
                "multiple files restore to {wanted:?}. Use 'nomen list --json' and choose an exact path"
            );
        }
        ensure!(
            entries.len() < 4096,
            "more than 4096 Nomen files in this directory. Use 'nomen locate NAME' to find one"
        );
        let env = filename.envelope;
        entries.push(Entry {
            name: plain,
            path: item.path(),
            version: env.version(),
            format: env.format(),
            signed: env.is_signed(),
            encrypted: env.is_encrypted(),
            mode: if env.is_reference() {
                "reference"
            } else {
                "embedded"
            },
            verification: "not-checked",
        });
    }
    entries.sort_unstable_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
    Ok(entries)
}

pub(super) fn list(directory: &Path, json: bool) -> Result<()> {
    let entries = scan(directory, None)?;
    if json {
        return print_json(&entries);
    }
    let mut out = io::stdout().lock();
    if entries.is_empty() {
        writeln!(out, "No readable Nomen filenames in this directory.")?;
    } else {
        writeln!(out, "Unverified filenames")?;
        for entry in entries {
            writeln!(
                out,
                "  {}  nm{}  {}  {}  {}  {}",
                entry.name,
                entry.version,
                format_label(entry.format),
                entry.mode,
                if entry.signed { "signed" } else { "unsigned" },
                if entry.encrypted {
                    "encrypted"
                } else {
                    "clear"
                }
            )?;
        }
        writeln!(
            out,
            "Use 'nomen locate NAME' in this directory for the full path, or list with --json."
        )?;
    }
    Ok(())
}

pub(super) fn locate(name: &Path, json: bool) -> Result<()> {
    let text = name.to_str().context("file paths must be UTF-8")?;
    ensure!(
        !text.ends_with('/') && !text.ends_with("/."),
        "expected a plain filename"
    );
    let wanted = name
        .file_name()
        .and_then(|s| s.to_str())
        .context("expected a plain filename")?;
    let directory = name
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let entries = scan(directory, Some(wanted))?;
    let entry = entries
        .first()
        .context("no matching Nomen file. Use 'nomen list' to see plain names")?;
    if json {
        print_json(entry)
    } else {
        print_path(&entry.path)
    }
}
