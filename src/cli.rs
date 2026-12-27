use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nomen::{filesystem::Source, protocol::Format};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

mod discovery;
mod embed;
mod keys;
mod receive;

#[derive(Parser)]
#[command(
    version,
    about = "Attach metadata by renaming files. File contents stay unchanged. Linux, offline.",
    after_help = r#"Try it in a private directory with a copy of report.txt
  nomen budget report.txt
  nomen embed report.txt --data '{"job":7}' --dry-run
  file=$(nomen embed report.txt --data '{"job":7}')
  nomen inspect "$file"
  nomen extract "$file" -o metadata.json
  nomen strip "$file" --verify

Received a file? Start with 'nomen list' and 'nomen inspect FILE'.
For proof of origin, verify with an independently trusted --key or --did.
Run 'nomen help COMMAND' for examples."#
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check how many metadata bytes will fit before renaming.
    Budget(embed::Budget),
    /// Attach JSON or binary metadata to an existing file.
    Embed(embed::Embed),
    /// List Nomen files in one directory without verifying them.
    #[command(after_help = "Example  nomen list ./inbox --json")]
    List {
        #[arg(default_value = ".")]
        directory: PathBuf,
        /// Print an array with paths and unverified properties.
        #[arg(long)]
        json: bool,
    },
    /// Find one Nomen file by its plain name and print its absolute path.
    #[command(after_help = "Example  file=$(nomen locate ./inbox/report.txt)")]
    Locate {
        /// Expected name after stripping. Multiple matches are an error.
        name: PathBuf,
        /// Print the path and unverified properties as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read a filename and show what you need to verify or extract.
    #[command(
        after_help = "Example  nomen inspect \"$file\" --json\nNo content, keys or external metadata are read. Claims are unverified."
    )]
    Inspect {
        /// Nomen filename or path. The file need not be present.
        file: PathBuf,
        /// Include clear inline metadata as exact text or base64url.
        #[arg(long)]
        json: bool,
    },
    /// Check file contents, signatures and any external metadata.
    Verify(receive::Verify),
    /// Verify and recover metadata to stdout or a new private file.
    Extract(receive::Extract),
    /// Restore the plain name. Use --verify to check before renaming.
    Strip(receive::Strip),
    /// Create signing or recipient keys in new private files.
    Keygen(keys::Keygen),
    /// Recover the public key from a typed secret key.
    PublicKey(keys::PublicKey),
    /// Create or resolve an offline Ed25519 did:key.
    #[command(
        after_help = "Examples\n  nomen did from-key signer.pub\n  nomen did resolve \"$did\" -o identity.json"
    )]
    Did {
        #[command(subcommand)]
        command: keys::DidCommand,
    },
}

fn print_json(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

fn print_path(path: &Path) -> Result<()> {
    writeln!(io::stdout().lock(), "{}", path.display()).context("cannot write stdout")
}

fn source(path: &Path) -> Result<Source> {
    Source::open(path).with_context(|| format!("cannot read file {path:?}"))
}

fn format_label(format: Format) -> &'static str {
    match format {
        Format::Json => "JSON",
        Format::Binary => "binary",
    }
}

pub fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Budget(options) => options.run(),
        Command::Embed(options) => options.run(),
        Command::List { directory, json } => discovery::list(&directory, json),
        Command::Locate { name, json } => discovery::locate(&name, json),
        Command::Inspect { file, json } => receive::inspect(&file, json),
        Command::Verify(options) => options.run(),
        Command::Extract(options) => options.run(),
        Command::Strip(options) => options.run(),
        Command::Keygen(options) => options.run(),
        Command::PublicKey(options) => options.run(),
        Command::Did { command } => command.run(),
    }
}
