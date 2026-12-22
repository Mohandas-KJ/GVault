//! GVault CLI entrypoint.

use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use gvault::cli::menu::{run_phase1, run_phase2, run_phase3, RunOptions};
use gvault::cli::Theme;
use gvault::config::Config;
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

    /// Run Phase 2 (and optional Phase 3 with `--dest`) directly on a local directory
    #[arg(long, value_name = "DIR")]
    analyze: Option<PathBuf>,

    /// Destination vault directory for standalone Phase 2+3 testing (local folder or SMB path)
    #[arg(long, value_name = "VAULT_DIR")]
    dest: Option<PathBuf>,

    /// Game or project display name (used with Phase 2 / `--analyze`)
    #[arg(long, value_name = "NAME")]
    game: Option<String>,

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

    let mut theme = Theme::detect(args.no_color);

    // Standalone Phase 2 (and optional Phase 3 when `--dest` is provided)
    if let Some(dir) = args.analyze {
        let config = Config::load().map(|(c, _)| c).unwrap_or_default();
        if config.ui.no_color {
            theme.color_enabled = false;
        }
        if let Err(err) = theme.print_banner(VERSION) {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        match run_phase2(theme, &config, args.game, Some(dir)).await {
            Ok(Some(plan)) => {
                if let Some(dest) = args.dest {
                    if let Err(err) = run_phase3(theme, &config, &dest, None, &plan).await {
                        eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
                        std::process::exit(1);
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
                std::process::exit(1);
            }
        }
        return;
    }

    let opts = RunOptions {
        force_discover: args.discover,
        reset_config: args.reset,
        manual_server: args.server,
        timeout_override: args.timeout,
    };

    match run_phase1(theme, opts).await {
        Ok(Some(ready)) => match run_phase2(theme, &ready.config, args.game, None).await {
            Ok(Some(plan)) => {
                let vault_root = PathBuf::from(&ready.vault.unc_path);
                if let Err(err) = run_phase3(
                    theme,
                    &ready.config,
                    &vault_root,
                    Some(ready.vault.vault_uuid),
                    &plan,
                )
                .await
                {
                    eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
                    std::process::exit(1);
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
                std::process::exit(1);
            }
        },
        Ok(None) => {}
        Err(err) => {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
    }
}
