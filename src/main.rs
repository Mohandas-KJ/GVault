//! GVault CLI entrypoint.

use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use gvault::cli::menu::{
    run_phase1, run_phase2, run_phase3, run_phase4_library, run_phase4_restore,
    run_phase4_verify, run_vault_action_menu, RunOptions,
};
use gvault::cli::Theme;
use gvault::config::{Config, VerifyMode};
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

    /// Browse an existing vault library (local folder or SMB path)
    #[arg(long, value_name = "VAULT_DIR")]
    library: Option<PathBuf>,

    /// Restore a finalized `.valv/` package directory (requires `--dest`)
    #[arg(long, value_name = "PACKAGE_DIR")]
    restore: Option<PathBuf>,

    /// Run a read-only deep BLAKE3 + decompression audit on a `.valv/` package
    #[arg(long, value_name = "PACKAGE_DIR")]
    verify: Option<PathBuf>,

    /// Destination folder for `--analyze` (vault root) or `--restore` (output directory)
    #[arg(long, value_name = "DIR")]
    dest: Option<PathBuf>,

    /// Game or project display name (used with Phase 2 / `--analyze`)
    #[arg(long, value_name = "NAME")]
    game: Option<String>,

    /// Override chunk size in MB (1..=64, default: 32)
    #[arg(long, value_name = "MB")]
    chunk_size: Option<u64>,

    /// Override sequential pack stream writers (default: 1)
    #[arg(long, value_name = "N")]
    concurrency: Option<usize>,

    /// Override verification strategy: final-pass, per-chunk, or paranoid
    #[arg(long, value_name = "MODE")]
    verify_mode: Option<VerifyMode>,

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
    let mut config = Config::load().map(|(c, _)| c).unwrap_or_default();
    if config.ui.no_color {
        theme.color_enabled = false;
    }
    if let Some(cs) = args.chunk_size {
        config.transfer.chunk_size_mb = cs.clamp(1, 64);
    }
    if let Some(c) = args.concurrency {
        config.transfer.transfer_concurrency = c.max(1);
    }
    if let Some(vm) = args.verify_mode {
        config.transfer.verify_mode = vm;
    }

    // Standalone read-only deep verify
    if let Some(pkg) = args.verify {
        if let Err(err) = theme.print_banner(VERSION) {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        if let Err(err) = run_phase4_verify(theme, &pkg).await {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        return;
    }

    // Standalone restore
    if let Some(pkg) = args.restore {
        let Some(dest) = args.dest else {
            eprintln!(
                "{} `--restore` requires `--dest <OUTPUT_DIR>`",
                theme.badge_err()
            );
            std::process::exit(1);
        };
        if let Err(err) = theme.print_banner(VERSION) {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        if let Err(err) = run_phase4_restore(theme, &pkg, &dest).await {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        return;
    }

    // Standalone vault library browser
    if let Some(vault_dir) = args.library {
        if let Err(err) = theme.print_banner(VERSION) {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        if let Err(err) = run_phase4_library(theme, &vault_dir).await {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
        return;
    }

    // Standalone Phase 2 (and optional Phase 3 when `--dest` is provided)
    if let Some(dir) = args.analyze {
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
        Ok(Some(mut ready)) => {
            if let Some(cs) = args.chunk_size {
                ready.config.transfer.chunk_size_mb = cs.clamp(1, 64);
            }
            if let Some(c) = args.concurrency {
                ready.config.transfer.transfer_concurrency = c.max(1);
            }
            if let Some(vm) = args.verify_mode {
                ready.config.transfer.verify_mode = vm;
            }
            if let Err(err) = run_vault_action_menu(theme, &ready, args.game).await {
                eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
                std::process::exit(1);
            }
        }
        Ok(None) => {}
        Err(err) => {
            eprintln!("{} {} error: {:#}", theme.badge_err(), APP_NAME, err);
            std::process::exit(1);
        }
    }
}
