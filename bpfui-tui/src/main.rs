#![deny(missing_docs)]

//! Terminal entrypoint for `bpfui`.

use clap::Parser;

/// Command-line arguments for the `bpfui` TUI.
#[derive(Debug, Parser)]
#[command(name = "bpfui", about = "A terminal explorer for BPF objects")]
struct Cli {
    /// Refresh interval in seconds.
    #[arg(long, default_value_t = 5)]
    refresh_secs: u64,
}

/// Program entrypoint.
fn main() {
    let _cli = Cli::parse();
    println!("bpfui workspace initialized");
}
