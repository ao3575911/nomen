use anyhow::{Result, bail};
use crossterm::{
    event::{self, Event, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use nomen_tui::{app::App, ops::SessionConfig, ui};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::{
    env,
    io::{self, Stdout},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn new() -> Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn parse_args() -> Result<Option<SessionConfig>> {
    let mut args = env::args().skip(1);
    let mut session = SessionConfig::new(env::current_dir()?);
    let mut saw_dir = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "nomen-tui {} — Interactive terminal workspace for Nomen\n\n\
                     USAGE:\n  nomen-tui [DIR] [OPTIONS]\n\n\
                     OPTIONS:\n  \
                       --store DIR           Explicit local directory for v2 .nmb blobs\n  \
                       --key PUBLIC_KEY      Independently trusted ed25519-public file\n  \
                       --did DID             Independently trusted Ed25519 did:key\n  \
                       --sign SECRET_KEY     Signing ed25519-secret file for embedding\n  \
                       --encrypt PUBLIC_KEY  Recipient x25519-public file for embedding\n  \
                       --decrypt SECRET_KEY  Recipient x25519-secret file for verify/extract\n  \
                       --require-signature   Reject unsigned envelopes\n  \
                       -V, --version         Print version\n  \
                       -h, --help            Print help\n\n\
                     Inspection is filename-only. Embedded DIDs are never auto-trusted.",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("nomen-tui {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--store" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--store needs a directory"))?;
                session.store_dir = Some(PathBuf::from(val));
            }
            "--key" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--key needs a file path"))?;
                session.trusted_key = Some(PathBuf::from(val));
            }
            "--did" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--did needs a did:key"))?;
                session.trusted_did = Some(val);
            }
            "--sign" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--sign needs a key file"))?;
                session.sign_key = Some(PathBuf::from(val));
            }
            "--encrypt" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--encrypt needs a public key file"))?;
                session.recipient_pub = Some(PathBuf::from(val));
            }
            "--decrypt" => {
                let val = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--decrypt needs a secret key file"))?;
                session.decrypt_key = Some(PathBuf::from(val));
            }
            "--require-signature" => {
                session.require_signature = true;
            }
            other if other.starts_with('-') => {
                bail!("unknown option: {other} (try --help)");
            }
            dir => {
                if saw_dir {
                    bail!("unexpected extra argument: {dir}");
                }
                saw_dir = true;
                session.work_dir = PathBuf::from(dir);
            }
        }
    }

    if session.trusted_key.is_some() && session.trusted_did.is_some() {
        bail!("use either --key or --did, not both");
    }

    Ok(Some(session))
}

fn run_tui(session: SessionConfig) -> Result<()> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));

    let mut guard = TerminalGuard::new()?;
    let mut app = App::new(session);

    while !app.should_quit {
        guard.terminal.draw(|frame| ui::render(frame, &app))?;
        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
            && matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat)
        {
            app.handle_key(key);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(Some(session)) => match run_tui(session) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("nomen-tui: {err:#}");
                ExitCode::FAILURE
            }
        },
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nomen-tui: {err:#}");
            ExitCode::from(2)
        }
    }
}
