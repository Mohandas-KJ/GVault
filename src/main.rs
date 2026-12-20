//! GVault CLI entrypoint.

use clap::Parser;
use tracing_subscriber::EnvFilter;

use gvault::cli::menu::{run_phase1, RunOptions};
use gvault::cli::Theme;
use gvault::{APP_NAME, VERSION};

#[derive(Debug, Parser)]
#[command(
    name = "gvault",
    version = VERSION,
    about = "GVault — Intelligent client-side SMB storage & transfer utility"
)]
struct Args {
    /// Skip saved vault prompt and immediately scan the LAN for SMB servers
    #[arg(long)]
    discover: bool,

    /// Connect directly to a specific server hostname or IP address
    #[arg(long, value_name = "HOST")]
    server: Option<String>,

    /// Override LAN discovery timeout in seconds (default: 120)
    #[arg(long, value_name = "SECS")]
    timeout: Option<u64>,

    /// Clear saved vault configuration before starting
    #[arg(long)]
    reset: bool,

    /// Disable colored terminal output
    #[arg(long)]
    no_color: bool,

    /// Enable verbose diagnostic logging
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let filter = if args.verbose {
        EnvFilter::new("gvault=debug,info")
    } else {
        EnvFilter::new("gvault=warn")
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let theme = Theme::detect(args.no_color);
    let opts = RunOptions {
        force_discover: args.discover,
        reset_config: args.reset,
        manual_server: args.server,
        timeout_override: args.timeout,
    };

    if let Err(err) = run_phase1(theme, opts).await {
        eprintln!(
            "{} {} error: {:#}",
            theme.badge_err(),
            APP_NAME,
            err
        );
        std::process::exit(1);
    }
}
