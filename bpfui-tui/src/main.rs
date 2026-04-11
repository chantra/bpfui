#![deny(missing_docs)]

//! Terminal entrypoint for `bpfui`.

#[cfg(not(target_os = "linux"))]
compile_error!("bpfui-tui only supports Linux hosts and targets");

mod app;

use std::{
    io::{self, Stdout},
    time::{Duration, Instant},
};

use app::App;
use bpfui_core::{Collection, Snapshot};
use clap::{Parser, ValueEnum};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use tracing_subscriber::EnvFilter;

/// Command-line arguments for the `bpfui` TUI.
#[derive(Debug, Parser)]
#[command(name = "bpfui", about = "A terminal explorer for BPF objects")]
struct Cli {
    /// Refresh interval in seconds.
    #[arg(long, default_value_t = 5)]
    refresh_secs: u64,
    /// Collection to show initially.
    #[arg(long, value_enum, default_value_t = InitialCollection::Programs)]
    initial_view: InitialCollection,
    /// Optional initial filter string.
    #[arg(long, default_value_t = String::new())]
    filter: String,
    /// Enable verbose logging.
    #[arg(long, default_value_t = false)]
    verbose: bool,
}

/// Selectable initial collections for the first view.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum InitialCollection {
    /// Programs collection.
    Programs,
    /// Maps collection.
    Maps,
    /// Links collection.
    Links,
    /// BTF collection.
    Btf,
    /// Attachments collection.
    Attachments,
}

impl From<InitialCollection> for Collection {
    fn from(value: InitialCollection) -> Self {
        match value {
            InitialCollection::Programs => Collection::Programs,
            InitialCollection::Maps => Collection::Maps,
            InitialCollection::Links => Collection::Links,
            InitialCollection::Btf => Collection::Btf,
            InitialCollection::Attachments => Collection::Attachments,
        }
    }
}

/// Program entrypoint.
fn main() -> io::Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    let (snapshot, error_message) = load_snapshot_state();
    let mut app = App::new(snapshot, cli.initial_view.into(), cli.filter, error_message);
    let mut terminal = init_terminal()?;
    let result = run_app(
        &mut terminal,
        &mut app,
        Duration::from_secs(cli.refresh_secs),
    );
    restore_terminal(&mut terminal)?;
    result
}

fn init_tracing(verbose: bool) {
    let filter = if verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::new("info")
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

fn load_snapshot_state() -> (Snapshot, Option<String>) {
    match Snapshot::load() {
        Ok(snapshot) => (snapshot, None),
        Err(error) => panic!("failed to load BPF snapshot: {error}"),
    }
}

fn init_terminal() -> io::Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    Terminal::new(CrosstermBackend::new(stdout))
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    refresh_interval: Duration,
) -> io::Result<()> {
    let mut last_refresh = Instant::now();

    loop {
        terminal.draw(|frame| app.render(frame))?;

        let poll_timeout = refresh_interval
            .checked_sub(last_refresh.elapsed())
            .unwrap_or(Duration::ZERO);

        if event::poll(poll_timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if handle_key(app, key.code, key.modifiers) {
                    break;
                }
            }
        }

        if last_refresh.elapsed() >= refresh_interval {
            let (snapshot, error_message) = load_snapshot_state();
            app.refresh(snapshot, error_message);
            last_refresh = Instant::now();
        }
    }

    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> bool {
    if app.help_open() {
        return match code {
            KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => {
                app.close_help();
                false
            }
            _ => false,
        };
    }

    if app.map_viewer_open() {
        return match code {
            KeyCode::Char('?') => {
                app.toggle_help();
                false
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                app.cycle_map_viewer_focus();
                false
            }
            KeyCode::Char('d') => {
                app.toggle_map_viewer_mode();
                false
            }
            KeyCode::Char('r') => {
                app.open_map_viewer();
                false
            }
            KeyCode::Char('v') | KeyCode::Esc | KeyCode::Char('q') => {
                app.close_map_viewer();
                false
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.next_map_entry();
                false
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.previous_map_entry();
                false
            }
            _ => false,
        };
    }

    if app.btf_viewer_open() {
        return match code {
            KeyCode::Char('?') => {
                app.toggle_help();
                false
            }
            KeyCode::Char('r') => {
                app.open_btf_viewer();
                false
            }
            KeyCode::Char('t') | KeyCode::Char('D') | KeyCode::Esc | KeyCode::Char('q') => {
                app.close_btf_viewer();
                false
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.next_btf_entry();
                false
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.previous_btf_entry();
                false
            }
            _ => false,
        };
    }

    if app.btf_c_viewer_open() {
        return match code {
            KeyCode::Char('?') => {
                app.toggle_help();
                false
            }
            KeyCode::Char('r') => {
                app.refresh_btf_c_viewer();
                false
            }
            KeyCode::Char('c') | KeyCode::Esc | KeyCode::Char('q') => {
                app.close_btf_c_viewer();
                false
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.next_btf_c_line();
                false
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.previous_btf_c_line();
                false
            }
            _ => false,
        };
    }

    match code {
        KeyCode::Char('q') => true,
        KeyCode::Char('?') => {
            app.toggle_help();
            false
        }
        KeyCode::Tab => {
            app.cycle_focus();
            false
        }
        KeyCode::BackTab => {
            app.cycle_focus_backwards();
            false
        }
        KeyCode::Enter => {
            app.activate();
            false
        }
        KeyCode::Char('b') => {
            app.back();
            false
        }
        KeyCode::Char('v') => {
            app.open_map_viewer();
            false
        }
        KeyCode::Char('t') | KeyCode::Char('D') => {
            app.open_btf_viewer();
            false
        }
        KeyCode::Char('c') => {
            app.open_btf_c_viewer();
            false
        }
        KeyCode::Char('s') => {
            app.toggle_runtime_stats();
            false
        }
        KeyCode::Esc => {
            app.leave_filter();
            false
        }
        KeyCode::Char('/') => {
            app.focus_filter();
            false
        }
        KeyCode::Char('r') => {
            let (snapshot, error_message) = load_snapshot_state();
            app.refresh(snapshot, error_message);
            false
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.next();
            false
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.previous();
            false
        }
        KeyCode::Backspace if app.focus() == app::Focus::Filter => {
            app.pop_filter_char();
            false
        }
        KeyCode::Char(ch)
            if app.focus() == app::Focus::Filter && !modifiers.contains(KeyModifiers::CONTROL) =>
        {
            app.push_filter_char(ch);
            false
        }
        _ => false,
    }
}
