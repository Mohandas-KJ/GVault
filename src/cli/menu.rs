//! Interactive Phase 1 CLI workflow:
//! banner -> discovery / saved vault -> server selection -> secure SMB session
//! -> host-merged destination initialization -> `.valv` marker verification -> save config.

use std::io::{self, IsTerminal, Write};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use chrono::Utc;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::cli::progress::{DiscoveryDisplay, RestoreDisplay, TransferDisplay};
use crate::cli::Theme;
use crate::compression::CompressionAlgorithm;
use crate::config::{Config, SavedVault};
use crate::connection::credentials::{
    credential_target_for_host, load_credentials, store_credentials, Credentials,
};
use crate::connection::smb::{
    connect_share, create_or_verify_vault_dir, disconnect_share, list_shares, probe_host_reachable,
    SmbError, SmbSecurityInfo, SmbSession,
};
use crate::discovery::scanner::{run_discovery, DiscoveryCancel};
use crate::discovery::{DiscoveredServer, DiscoveryEvent, DiscoverySource};
use crate::package::restore::{
    restore_package, verify_package_deep, RestoreCancel, RestoreEvent,
};
use crate::scanner::analyzer::{analyze_directory, format_bytes, Phase2Analysis, TransferPlan};
use crate::scanner::enumerator::sanitize_package_name;
use crate::transfer::pipeline::{
    execute_transfer, inspect_existing_package, ExistingPackageState, TransferCancel,
    TransferEvent, TransferResult,
};
use crate::utils::filesystem::normalize_vault_path;
use crate::vault::library::{scan_vault_library, LibraryEntry, LibraryStatus};
use crate::vault::marker::{create_marker, verify_marker, MarkerCheckResult, VaultMarker};
use crate::VERSION;

/// RAII guard guaranteeing terminal raw mode is always restored.
struct RawModeGuard(bool);

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        Ok(Self(true))
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = disable_raw_mode();
        }
    }
}

/// Optional CLI overrides passed from `main`.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub force_discover: bool,
    pub reset_config: bool,
    pub manual_server: Option<String>,
    pub timeout_override: Option<u64>,
}

/// Completed Phase 1 session state ready to hand off to Phase 2.
#[derive(Debug, Clone)]
pub struct ReadyVault {
    pub config: Config,
    pub vault: SavedVault,
    pub marker: VaultMarker,
    pub security: SmbSecurityInfo,
    pub config_path: std::path::PathBuf,
}

/// Execute the full interactive Phase 1 flow.
pub async fn run_phase1(mut theme: Theme, opts: RunOptions) -> Result<Option<ReadyVault>> {
    let (mut config, config_path) = match Config::load() {
        Ok(pair) => pair,
        Err(err) => {
            theme.print_banner(VERSION)?;
            return Err(err);
        }
    };
    if config.ui.no_color {
        theme.color_enabled = false;
    }
    if let Some(t) = opts.timeout_override {
        config.discovery.timeout_secs = t.max(1);
    }

    theme.print_banner(VERSION)?;

    if opts.reset_config {
        config.clear_vault();
        config.save_to(&config_path)?;
        println!(
            "{} Cleared saved vault configuration at {}",
            theme.badge_ok(),
            theme.dim(&config_path.display().to_string())
        );
    }

    // Direct manual host override via `--server <host>`
    if let Some(host) = opts.manual_server {
        let server = build_manual_server(&host);
        return setup_selected_server(theme, &mut config, &config_path, &server).await;
    }

    // Subsequent connection flow if a saved vault already exists
    if !opts.force_discover {
        if let Some(saved) = config.vault.clone() {
            println!();
            print!("{}", theme.section_header("SAVED VAULT"));
            println!(
                "  {} {}",
                theme.dim("Destination:"),
                theme.paint(&saved.unc_path, Theme::HIGHLIGHT, true)
            );
            println!(
                "  {} {}",
                theme.dim("Vault UUID :"),
                theme.dim(&saved.vault_uuid.to_string())
            );
            println!();
            println!("  {} Connect to saved vault", theme.paint("[1]", Theme::ACCENT, true));
            println!("  {} Discover SMB servers on LAN", theme.paint("[2]", Theme::ACCENT, true));
            println!("  {} Enter server manually", theme.paint("[3]", Theme::ACCENT, true));
            println!("  {} Reset saved configuration", theme.paint("[4]", Theme::ACCENT, true));
            println!("  {} Quit", theme.paint("[q]", Theme::MUTED, false));
            println!();

            loop {
                let choice = prompt_line(theme, "Select > ")?;
                match choice.trim().to_ascii_lowercase().as_str() {
                    "" | "1" => {
                        match connect_saved_vault(theme, &mut config, &config_path, &saved).await {
                            Ok(Some(ready)) => return Ok(Some(ready)),
                            Ok(None) => return Ok(None),
                            Err(err) => {
                                println!();
                                println!("{} {}", theme.badge_err(), err);
                                if confirm_default_yes(theme, "Run LAN discovery instead?")? {
                                    break;
                                }
                                return Ok(None);
                            }
                        }
                    }
                    "2" => break,
                    "3" => {
                        let Some(server) = prompt_manual_server(theme)? else {
                            return Ok(None);
                        };
                        return setup_selected_server(theme, &mut config, &config_path, &server)
                            .await;
                    }
                    "4" => {
                        config.clear_vault();
                        config.save_to(&config_path)?;
                        println!("{} Saved vault configuration cleared.", theme.badge_ok());
                        break;
                    }
                    "q" | "quit" | "exit" => return Ok(None),
                    _ => println!("{} Invalid selection.", theme.badge_warn()),
                }
            }
        }
    }

    // Main discovery + server selection loop
    loop {
        let (servers, requested_manual, requested_quit) =
            discover_servers_interactive(theme, &config).await?;
        if requested_quit {
            return Ok(None);
        }
        if requested_manual {
            let Some(server) = prompt_manual_server(theme)? else {
                return Ok(None);
            };
            return setup_selected_server(theme, &mut config, &config_path, &server).await;
        }

        match select_server_menu(theme, &servers)? {
            MenuChoice::Selected(server) => {
                return setup_selected_server(theme, &mut config, &config_path, &server).await;
            }
            MenuChoice::Manual => {
                let Some(server) = prompt_manual_server(theme)? else {
                    return Ok(None);
                };
                return setup_selected_server(theme, &mut config, &config_path, &server).await;
            }
            MenuChoice::Rescan => continue,
            MenuChoice::Quit => return Ok(None),
        }
    }
}

enum MenuChoice {
    Selected(DiscoveredServer),
    Manual,
    Rescan,
    Quit,
}

async fn discover_servers_interactive(
    theme: Theme,
    config: &Config,
) -> Result<(Vec<DiscoveredServer>, bool, bool)> {
    let total_timeout = Duration::from_secs(config.discovery.timeout_secs.max(1));
    let interactive_tty = io::stdout().is_terminal() && io::stdin().is_terminal();

    let mut display = DiscoveryDisplay::new(theme, total_timeout, interactive_tty);
    display.print_header()?;

    let (tx, mut rx) = mpsc::channel::<DiscoveryEvent>(128);
    let cancel = DiscoveryCancel::new();
    let cfg = config.discovery.clone();

    let task_cancel = cancel.clone();
    let mut scan_handle = tokio::spawn(async move {
        run_discovery(cfg, tx, task_cancel).await;
    });

    let _raw_guard = if interactive_tty {
        RawModeGuard::enter().ok()
    } else {
        None
    };

    let started = Instant::now();
    let mut servers: Vec<DiscoveredServer> = Vec::new();
    let mut stopped_early = false;
    let mut requested_manual = false;
    let mut requested_quit = false;
    let mut scan_done = false;
    let mut tick = tokio::time::interval(Duration::from_millis(120));

    while !scan_done && started.elapsed() < total_timeout {
        tokio::select! {
            maybe_event = rx.recv() => {
                match maybe_event {
                    Some(DiscoveryEvent::Status(msg)) => display.set_status(msg),
                    Some(DiscoveryEvent::Found(server)) => {
                        if let Some(existing) = servers.iter_mut().find(|s| s.ip == server.ip) {
                            existing.merge(server);
                        } else {
                            servers.push(server);
                            let idx = servers.len();
                            display.print_server_found(idx, &servers[idx - 1])?;
                        }
                    }
                    None => {
                        scan_done = true;
                    }
                }
            }
            _ = tick.tick() => {
                if scan_handle.is_finished() && rx.is_empty() {
                    scan_done = true;
                    break;
                }
                if interactive_tty {
                    while event::poll(Duration::from_millis(0)).unwrap_or(false) {
                        if let Ok(Event::Key(key)) = event::read() {
                            if key.kind != KeyEventKind::Press {
                                continue;
                            }
                            match key {
                                KeyEvent { code: KeyCode::Enter, .. } => {
                                    stopped_early = true;
                                    cancel.cancel();
                                    scan_done = true;
                                }
                                KeyEvent { code: KeyCode::Char('m' | 'M'), .. } => {
                                    stopped_early = true;
                                    requested_manual = true;
                                    cancel.cancel();
                                    scan_done = true;
                                }
                                KeyEvent { code: KeyCode::Char('q' | 'Q'), .. }
                                | KeyEvent { code: KeyCode::Char('c'), modifiers: KeyModifiers::CONTROL, .. } => {
                                    stopped_early = true;
                                    requested_quit = true;
                                    cancel.cancel();
                                    scan_done = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if !scan_done {
                    display.tick(started.elapsed(), servers.len())?;
                }
            }
        }
    }

    if !scan_done {
        cancel.cancel();
    }
    drop(_raw_guard);

    // Abort cleanly if background socket waits are still winding down after early stop.
    if stopped_early {
        scan_handle.abort();
    } else {
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut scan_handle).await;
    }

    display.finish(started.elapsed(), servers.len(), stopped_early)?;
    Ok((servers, requested_manual, requested_quit))
}

fn select_server_menu(theme: Theme, servers: &[DiscoveredServer]) -> Result<MenuChoice> {
    println!();
    print!("{}", theme.section_header("AVAILABLE SMB SERVERS"));

    if servers.is_empty() {
        println!(
            "  {} No SMB servers responded automatically on this network.",
            theme.badge_warn()
        );
        println!(
            "{}",
            theme.dim("    Tip: verify File & Printer Sharing / TCP 445 is allowed on the target PC.")
        );
    } else {
        for (i, srv) in servers.iter().enumerate() {
            let name = srv.display_name();
            let ip_part = if name == srv.ip.to_string() {
                String::new()
            } else {
                format!(" ({})", srv.ip)
            };
            let ll = if srv.is_link_local {
                format!(" {}", theme.paint("[link-local]", Theme::WARNING, false))
            } else {
                String::new()
            };
            println!(
                "  {} {}{}{} {}",
                theme.paint(&format!("[{}]", i + 1), Theme::ACCENT, true),
                theme.paint(&name, Theme::HIGHLIGHT, true),
                theme.dim(&ip_part),
                ll,
                theme.dim(&format!("[{}]", srv.sources_summary())),
            );
        }
    }

    println!();
    println!("  {} Enter server manually", theme.paint("[m]", Theme::ACCENT, false));
    println!("  {} Rescan LAN", theme.paint("[r]", Theme::ACCENT, false));
    println!("  {} Quit", theme.paint("[q]", Theme::MUTED, false));
    println!();

    loop {
        let input = prompt_line(theme, "Select server > ")?;
        let trimmed = input.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "m" | "manual" => return Ok(MenuChoice::Manual),
            "r" | "rescan" => return Ok(MenuChoice::Rescan),
            "q" | "quit" | "exit" => return Ok(MenuChoice::Quit),
            _ => {
                if let Ok(num) = trimmed.parse::<usize>() {
                    if num >= 1 && num <= servers.len() {
                        return Ok(MenuChoice::Selected(servers[num - 1].clone()));
                    }
                }
                println!(
                    "{} Enter a server number (1-{}), 'm', 'r', or 'q'.",
                    theme.badge_warn(),
                    servers.len()
                );
            }
        }
    }
}

fn prompt_manual_server(theme: Theme) -> Result<Option<DiscoveredServer>> {
    println!();
    let input = prompt_line(theme, "Enter server hostname or IP > ")?;
    let trimmed = input.trim().trim_start_matches(['\\', '/']).trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(build_manual_server(trimmed)))
}

fn build_manual_server(raw_host: &str) -> DiscoveredServer {
    let clean = raw_host.trim().trim_start_matches(['\\', '/']).trim_end_matches(['\\', '/']);
    let ip = clean
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let hostname = if clean.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(clean.to_string())
    };
    DiscoveredServer::new(ip, hostname, DiscoverySource::Manual, false)
}

async fn setup_selected_server(
    theme: Theme,
    config: &mut Config,
    config_path: &Path,
    server: &DiscoveredServer,
) -> Result<Option<ReadyVault>> {
    let host = server.connect_host();
    println!();
    print!("{}", theme.section_header("SESSION & DESTINATION"));
    println!(
        "  {} {} {}",
        theme.badge_info(),
        theme.dim("Checking connectivity to"),
        theme.paint(&host, Theme::HIGHLIGHT, true)
    );

    if let Err(err) = probe_host_reachable(&host, Duration::from_secs(5)).await {
        println!("  {} {}", theme.badge_err(), err);
        return Ok(None);
    }
    println!(
        "  {} {} is reachable on SMB port 445.",
        theme.badge_ok(),
        theme.paint(&host, Theme::HIGHLIGHT, true)
    );

    // Best-effort share listing (never blocks or fails setup if guest listing is disabled)
    let shares = list_shares(&host).await;
    if !shares.is_empty() {
        println!(
            "  {} Visible shares: {}",
            theme.badge_info(),
            theme.paint(&shares.join(", "), Theme::ACCENT, false)
        );
    }

    // Destination Initialization (PLAN.md 1.4): auto-merge host prefix
    let normalized = loop {
        println!();
        println!(
            "  {} Enter Vault Storage Location (host {} is added automatically):",
            theme.badge_info(),
            theme.paint(&format!(r"\\{}", host), Theme::ACCENT, true)
        );
        println!(
            "{}",
            theme.dim("    Example: \\Storage\\VAULT  or  \\Games\\VAULT")
        );
        let raw = prompt_line(theme, &format!(r"\\{}\", host))?;
        if raw.trim().eq_ignore_ascii_case("q") {
            return Ok(None);
        }
        match normalize_vault_path(&host, &raw) {
            Ok(norm) => {
                println!();
                println!(
                    "  {} {}",
                    theme.dim("Resolved path:"),
                    theme.paint(&norm.full_path, Theme::HIGHLIGHT, true)
                );
                if confirm_default_yes(theme, "Confirm location?")? {
                    break norm;
                }
            }
            Err(err) => {
                println!("  {} {}", theme.badge_warn(), err);
            }
        }
    };

    // Establish secure SMB session & enforce encryption policy
    let target_key = credential_target_for_host(&host);
    let (session, used_username) = match establish_session_interactive(
        theme,
        &host,
        &normalized.share,
        &target_key,
        None,
        config.security.require_encryption,
    )
    .await?
    {
        Some(res) => res,
        None => return Ok(None),
    };

    print_security_status(theme, &session.security);

    // Ensure directory exists and verify real write/read/delete permissions
    println!(
        "  {} Verifying storage directory & write permissions...",
        theme.badge_info()
    );
    let create_if_missing = if !Path::new(&normalized.full_path).exists() {
        confirm_default_yes(
            theme,
            &format!(
                "Directory '{}' does not exist. Create it?",
                normalized.full_path
            ),
        )?
    } else {
        false
    };

    if let Err(err) = create_or_verify_vault_dir(&normalized.full_path, create_if_missing).await {
        println!("  {} {}", theme.badge_err(), err);
        return Ok(None);
    }
    println!(
        "  {} Write permissions verified.",
        theme.badge_ok()
    );

    // Handle `.valv` marker initialization / adoption (never silently overwrite!)
    let marker = match resolve_marker_on_init(theme, Path::new(&normalized.full_path))? {
        Some(m) => m,
        None => return Ok(None),
    };

    let server_ip = if server.ip.is_unspecified() {
        None
    } else {
        Some(server.ip.to_string())
    };

    let vault = SavedVault {
        server_name: host.clone(),
        server_ip,
        share: normalized.share.clone(),
        subpath: normalized.subpath.clone(),
        unc_path: normalized.full_path.clone(),
        vault_uuid: marker.vault_uuid,
        username: used_username,
        credential_target: target_key,
        last_connected: Utc::now(),
    };

    config.vault = Some(vault.clone());
    config.save_to(config_path)?;

    let ready = ReadyVault {
        config: config.clone(),
        vault,
        marker,
        security: session.security,
        config_path: config_path.to_path_buf(),
    };
    print_ready_summary(theme, &ready);
    Ok(Some(ready))
}

async fn connect_saved_vault(
    theme: Theme,
    config: &mut Config,
    config_path: &Path,
    saved: &SavedVault,
) -> Result<Option<ReadyVault>> {
    println!();
    print!("{}", theme.section_header("CONNECTING TO VAULT"));
    println!(
        "  {} Connecting to {}...",
        theme.badge_info(),
        theme.paint(&saved.unc_path, Theme::HIGHLIGHT, true)
    );

    probe_host_reachable(&saved.server_name, Duration::from_secs(5)).await?;

    let (session, used_username) = match establish_session_interactive(
        theme,
        &saved.server_name,
        &saved.share,
        &saved.credential_target,
        saved.username.as_deref(),
        config.security.require_encryption,
    )
    .await?
    {
        Some(res) => res,
        None => return Ok(None),
    };

    print_security_status(theme, &session.security);

    // Verify `.valv` marker per PLAN.md 1.5
    let vault_dir = Path::new(&saved.unc_path);
    let marker = match verify_marker(vault_dir, Some(saved.vault_uuid)) {
        MarkerCheckResult::Valid(m) => {
            println!(
                "  {} Vault marker (.valv) verified [{}].",
                theme.badge_ok(),
                theme.dim(&m.vault_uuid.to_string())
            );
            m
        }
        MarkerCheckResult::Missing => {
            println!(
                "  {} Marker file '.valv' is missing at '{}'.",
                theme.badge_warn(),
                saved.unc_path
            );
            let create_dir = !vault_dir.exists()
                && confirm_default_yes(theme, "Vault directory does not exist. Recreate it?")?;
            create_or_verify_vault_dir(&saved.unc_path, create_dir).await?;
            if !confirm_default_yes(theme, "Write permissions OK. Recreate '.valv' marker?")? {
                return Ok(None);
            }
            create_marker(vault_dir, false)?
        }
        MarkerCheckResult::Conflicting {
            existing,
            expected_uuid,
        } => {
            println!(
                "  {} Conflicting '.valv' marker detected!",
                theme.badge_err()
            );
            println!("      Expected UUID : {}", expected_uuid);
            println!("      Found UUID    : {}", existing.vault_uuid);
            println!("  {} Adopt existing vault marker into local config", theme.paint("[1]", Theme::ACCENT, true));
            println!("  {} Cancel (do NOT modify remote marker)", theme.paint("[2]", Theme::MUTED, true));
            match prompt_line(theme, "Select > ")?.trim() {
                "1" => existing,
                _ => {
                    println!("  {} Aborted without modifying remote marker.", theme.badge_info());
                    return Ok(None);
                }
            }
        }
        MarkerCheckResult::Malformed(reason) => {
            println!(
                "  {} Malformed '.valv' marker: {}",
                theme.badge_err(),
                reason
            );
            if !confirm_default_no(theme, "Replace malformed '.valv' with a new marker?")? {
                println!("  {} Aborted without modifying remote marker.", theme.badge_info());
                return Ok(None);
            }
            create_or_verify_vault_dir(&saved.unc_path, false).await?;
            create_marker(vault_dir, true)?
        }
        MarkerCheckResult::ValidExisting(m) => m,
    };

    create_or_verify_vault_dir(&saved.unc_path, false).await?;
    println!("  {} Write permissions verified.", theme.badge_ok());

    let mut updated = saved.clone();
    updated.vault_uuid = marker.vault_uuid;
    updated.username = used_username.or(updated.username);
    updated.last_connected = Utc::now();
    config.vault = Some(updated.clone());
    config.save_to(config_path)?;

    let ready = ReadyVault {
        config: config.clone(),
        vault: updated,
        marker,
        security: session.security,
        config_path: config_path.to_path_buf(),
    };
    print_ready_summary(theme, &ready);
    Ok(Some(ready))
}

fn resolve_marker_on_init(theme: Theme, vault_dir: &Path) -> Result<Option<VaultMarker>> {
    match verify_marker(vault_dir, None) {
        MarkerCheckResult::Missing => {
            let marker = create_marker(vault_dir, false)?;
            println!(
                "  {} Created '.valv' marker [{}].",
                theme.badge_ok(),
                theme.dim(&marker.vault_uuid.to_string())
            );
            Ok(Some(marker))
        }
        MarkerCheckResult::ValidExisting(existing) | MarkerCheckResult::Valid(existing) => {
            println!(
                "  {} Existing GVault marker found [{}].",
                theme.badge_info(),
                theme.dim(&existing.vault_uuid.to_string())
            );
            if confirm_default_yes(theme, "Link this client to the existing vault?")? {
                Ok(Some(existing))
            } else {
                Ok(None)
            }
        }
        MarkerCheckResult::Malformed(reason) => {
            println!(
                "  {} Existing '.valv' file is invalid: {}",
                theme.badge_warn(),
                reason
            );
            if confirm_default_no(theme, "Overwrite invalid '.valv' marker with a new one?")? {
                let marker = create_marker(vault_dir, true)?;
                Ok(Some(marker))
            } else {
                println!("  {} Aborted without overwriting '.valv'.", theme.badge_info());
                Ok(None)
            }
        }
        MarkerCheckResult::Conflicting { existing, .. } => Ok(Some(existing)),
    }
}

async fn establish_session_interactive(
    theme: Theme,
    host: &str,
    share: &str,
    target_key: &str,
    saved_username: Option<&str>,
    require_encryption: bool,
) -> Result<Option<(SmbSession, Option<String>)>> {
    // 1. Try stored OS credentials if username is known
    if let Some(user) = saved_username {
        match load_credentials(target_key, user) {
            Ok(Some(creds)) => {
                println!(
                    "  {} Loaded stored credentials for '{}' from OS credential store.",
                    theme.badge_info(),
                    user
                );
                match connect_share(host, share, Some(&creds)).await {
                    Ok(sess) => {
                        if !enforce_encryption_policy(theme, &sess, require_encryption)? {
                            let _ = disconnect_share(&sess.share_root).await;
                            return Ok(None);
                        }
                        return Ok(Some((sess, Some(user.to_string()))));
                    }
                    Err(SmbError::CredentialConflict(_)) => {
                        println!(
                            "  {} Windows already has an active session to '{}'. Reusing it.",
                            theme.badge_warn(),
                            host
                        );
                        let security = crate::connection::smb::inspect_security(host, share).await;
                        let sess = SmbSession {
                            host: host.to_string(),
                            share: share.to_string(),
                            share_root: format!(r"\\{}\{}", host, share),
                            security,
                            connected_by_gvault: false,
                        };
                        if !enforce_encryption_policy(theme, &sess, require_encryption)? {
                            return Ok(None);
                        }
                        return Ok(Some((sess, Some(user.to_string()))));
                    }
                    Err(SmbError::AuthFailed(msg)) => {
                        println!("  {} Stored credentials rejected: {}", theme.badge_warn(), msg);
                    }
                    Err(err) => {
                        println!("  {} Connection attempt failed: {}", theme.badge_warn(), err);
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                println!(
                    "  {} Could not read OS credential store: {}",
                    theme.badge_warn(),
                    err
                );
            }
        }
    }

    // 2. Try existing/default OS session (no explicit credentials)
    match connect_share(host, share, None).await {
        Ok(sess) => {
            if !enforce_encryption_policy(theme, &sess, require_encryption)? {
                return Ok(None);
            }
            return Ok(Some((sess, saved_username.map(str::to_string))));
        }
        Err(SmbError::AuthFailed(_)) | Err(SmbError::AccessDenied(_)) => {
            println!("  {} Authentication required for \\\\{}\\{}.", theme.badge_info(), host, share);
        }
        Err(SmbError::CredentialConflict(_)) => {
            println!(
                "  {} Existing SMB session already present for '{}'. Attempting to reuse.",
                theme.badge_warn(),
                host
            );
            let security = crate::connection::smb::inspect_security(host, share).await;
            let sess = SmbSession {
                host: host.to_string(),
                share: share.to_string(),
                share_root: format!(r"\\{}\{}", host, share),
                security,
                connected_by_gvault: false,
            };
            if !enforce_encryption_policy(theme, &sess, require_encryption)? {
                return Ok(None);
            }
            return Ok(Some((sess, saved_username.map(str::to_string))));
        }
        Err(err) => {
            println!("  {} {}", theme.badge_warn(), err);
            if !confirm_default_yes(theme, "Enter credentials and retry?")? {
                return Ok(None);
            }
        }
    }

    // 3. Interactive credential prompt with retry loop
    for attempt in 1..=3 {
        let username = prompt_line(theme, "Username (e.g. WORKGROUP\\user, blank to cancel) > ")?;
        let username = username.trim().to_string();
        if username.is_empty() {
            return Ok(None);
        }
        let password = prompt_password(theme, "Password > ")?;
        let creds = Credentials::new(username.clone(), password.as_str());

        match connect_share(host, share, Some(&creds)).await {
            Ok(sess) => {
                if !enforce_encryption_policy(theme, &sess, require_encryption)? {
                    let _ = disconnect_share(&sess.share_root).await;
                    return Ok(None);
                }
                if confirm_default_yes(
                    theme,
                    "Save credentials securely in OS credential manager?",
                )? {
                    match store_credentials(target_key, &creds) {
                        Ok(()) => println!(
                            "  {} Credentials saved in OS credential store.",
                            theme.badge_ok()
                        ),
                        Err(err) => println!(
                            "  {} Could not save credentials: {}",
                            theme.badge_warn(),
                            err
                        ),
                    }
                }
                return Ok(Some((sess, Some(username))));
            }
            Err(SmbError::AuthFailed(msg)) => {
                println!(
                    "  {} Authentication failed (attempt {}/3): {}",
                    theme.badge_err(),
                    attempt,
                    msg
                );
            }
            Err(SmbError::CredentialConflict(share_root)) => {
                println!(
                    "  {} Another Windows session already exists for this server.",
                    theme.badge_warn()
                );
                if confirm_default_no(theme, "Disconnect existing session and retry?")? {
                    let _ = disconnect_share(&share_root).await;
                    continue;
                }
                return Ok(None);
            }
            Err(err) => {
                println!("  {} {}", theme.badge_err(), err);
                return Ok(None);
            }
        }
    }

    bail!("maximum authentication attempts exceeded")
}

/// Strictly enforce `security.require_encryption` — NEVER silently downgrade.
fn enforce_encryption_policy(
    theme: Theme,
    session: &SmbSession,
    require_encryption: bool,
) -> Result<bool> {
    if !require_encryption {
        return Ok(true);
    }

    match session.security.encrypted {
        Some(true) => Ok(true),
        Some(false) => {
            let dialect = session.security.dialect.as_deref().unwrap_or("unknown");
            let err = SmbError::EncryptionNotNegotiated(session.host.clone(), dialect.to_string());
            println!("  {} {}", theme.badge_err(), err);
            println!(
                "{}",
                theme.dim("    Enable SMB encryption on the server (e.g. Set-SmbShare -Name <Share> -EncryptData $true)")
            );
            println!(
                "{}",
                theme.dim("    or explicitly set `require_encryption = false` under [security] in config.toml.")
            );
            Ok(false)
        }
        None => {
            println!(
                "  {} Could not verify SMB encryption state (OS query may require elevated privileges).",
                theme.badge_warn()
            );
            println!(
                "{}",
                theme.dim("    GVault will NOT silently bypass your security policy.")
            );
            confirm_default_no(
                theme,
                "Continue anyway without verified SMB encryption status?",
            )
        }
    }
}

fn print_security_status(theme: Theme, sec: &SmbSecurityInfo) {
    let badge = match sec.encrypted {
        Some(true) => theme.badge_ok(),
        Some(false) => theme.badge_warn(),
        None => theme.badge_warn(),
    };
    println!(
        "  {} Session negotiated: {}",
        badge,
        theme.paint(&sec.summary(), Theme::ACCENT, false)
    );
}

fn print_ready_summary(theme: Theme, ready: &ReadyVault) {
    println!();
    print!("{}", theme.section_header("VAULT INITIALIZED"));
    println!(
        "  {} {}",
        theme.dim("Server     :"),
        theme.paint(&ready.vault.server_name, Theme::HIGHLIGHT, true)
    );
    if let Some(ip) = &ready.vault.server_ip {
        println!("  {} {}", theme.dim("Address    :"), ip);
    }
    println!(
        "  {} {}",
        theme.dim("Vault Path :"),
        theme.paint(&ready.vault.unc_path, Theme::PRIMARY, true)
    );
    println!(
        "  {} {}",
        theme.dim("Vault UUID :"),
        ready.marker.vault_uuid
    );
    println!(
        "  {} {}",
        theme.dim("Security   :"),
        ready.security.summary()
    );
    println!(
        "  {} {}",
        theme.dim("Config     :"),
        theme.dim(&ready.config_path.display().to_string())
    );
    println!("{}", theme.divider());
    println!(
        "  {} Phase 1 complete. Ready for file analysis & transfer planning (Phase 2).",
        theme.badge_ok()
    );
    println!();
}

/// Interactive Phase 2 workflow:
/// game name -> source directory -> read-only enumeration -> representative sampling
/// -> integrity warnings -> compression comparison table / auto direct-transfer -> `TransferPlan`.
pub async fn run_phase2(
    theme: Theme,
    config: &Config,
    preset_game: Option<String>,
    preset_source: Option<std::path::PathBuf>,
) -> Result<Option<TransferPlan>> {
    println!();
    print!("{}", theme.section_header("PHASE 2 — SOURCE & COMPRESSION"));

    let game_name = match preset_game {
        Some(g) if !g.trim().is_empty() => {
            println!(
                "  {} {} {}",
                theme.dim("Game / Project:"),
                theme.paint(g.trim(), Theme::HIGHLIGHT, true),
                theme.dim(&format!("(package: {}.valv)", sanitize_package_name(&g)))
            );
            g.trim().to_string()
        }
        _ => loop {
            println!("  {} Enter Game Name:", theme.badge_info());
            let name = prompt_line(theme, "  > ")?;
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("q") {
                return Ok(None);
            }
            if !trimmed.is_empty() {
                break trimmed.to_string();
            }
            println!("  {} Game name cannot be empty.", theme.badge_warn());
        },
    };

    let source_path = match preset_source {
        Some(p) => {
            println!(
                "  {} {}",
                theme.dim("Source Dir    :"),
                theme.paint(&p.display().to_string(), Theme::HIGHLIGHT, true)
            );
            p
        }
        None => loop {
            println!();
            println!("  {} Enter Source Location (read-only scan):", theme.badge_info());
            let raw = prompt_line(theme, "  > ")?;
            let trimmed = raw.trim().trim_matches('"');
            if trimmed.eq_ignore_ascii_case("q") {
                return Ok(None);
            }
            let p = std::path::PathBuf::from(trimmed);
            if p.exists() && p.is_dir() {
                break p;
            }
            println!(
                "  {} Directory does not exist or is not a folder: {}",
                theme.badge_warn(),
                trimmed
            );
        },
    };

    println!();
    println!(
        "  {} Scanning directory tree (strictly read-only — source files are never modified)...",
        theme.badge_info()
    );

    let comp_cfg = config.compression.clone();
    let src_owned = source_path.clone();
    let interactive_tty = io::stdout().is_terminal();

    let analysis = tokio::task::spawn_blocking(move || {
        analyze_directory(
            &src_owned,
            &comp_cfg,
            |files, bytes| {
                if interactive_tty {
                    let _ = write!(
                        io::stdout(),
                        "\r  {} Enumerated {} files ({})...      ",
                        "*",
                        files,
                        format_bytes(bytes)
                    );
                    let _ = io::stdout().flush();
                }
            },
            |done, total, sampled_bytes| {
                if interactive_tty {
                    let _ = write!(
                        io::stdout(),
                        "\r  {} Sampling {}/{} files ({})...      ",
                        "*",
                        done,
                        total,
                        format_bytes(sampled_bytes)
                    );
                    let _ = io::stdout().flush();
                }
            },
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("analysis task panicked: {}", e))??;

    if interactive_tty {
        let mut out = io::stdout();
        write!(out, "\r{}\r", " ".repeat(72))?;
        out.flush()?;
    }

    // Integrity safety check BEFORE deciding transfer strategy
    if !check_source_integrity_warnings(theme, &analysis)? {
        return Ok(None);
    }

    print_phase2_inventory(theme, &analysis);
    let chosen_algo = select_compression_strategy(theme, &analysis)?;

    let plan = TransferPlan::from_analysis(
        game_name,
        analysis,
        chosen_algo,
        config.compression.zstd_level.clamp(1, 19),
    );
    print_transfer_plan_summary(theme, &plan);
    Ok(Some(plan))
}

fn check_source_integrity_warnings(theme: Theme, analysis: &Phase2Analysis) -> Result<bool> {
    let snap = &analysis.snapshot;
    let est = &analysis.estimate;

    if !snap.symlinks.is_empty() {
        println!(
            "  {} Detected {} symlink(s)/junction(s) — skipped recursion to prevent loops/external copies.",
            theme.badge_warn(),
            snap.symlinks.len()
        );
        for s in snap.symlinks.iter().take(5) {
            println!(
                "      {} {}",
                theme.dim("->"),
                theme.dim(&s.relative_path)
            );
        }
        if snap.symlinks.len() > 5 {
            println!(
                "      {}",
                theme.dim(&format!("...and {} more", snap.symlinks.len() - 5))
            );
        }
    }

    let has_inaccessible = !snap.skipped.is_empty() || !est.unreadable_samples.is_empty();
    if has_inaccessible {
        println!();
        println!(
            "  {} INTEGRITY WARNING: Some files could not be read!",
            theme.badge_err()
        );
        println!(
            "{}",
            theme.dim("    If the game or launcher is currently running, close it first to avoid corruption.")
        );
        for entry in snap.skipped.iter().take(5) {
            println!(
                "      {} {} ({})",
                theme.badge_err(),
                entry.relative_path,
                theme.dim(&entry.reason)
            );
        }
        for (path, reason) in est.unreadable_samples.iter().take(5) {
            println!(
                "      {} {} ({})",
                theme.badge_err(),
                path,
                theme.dim(reason)
            );
        }
        let extra = snap.skipped.len().saturating_sub(5)
            + est.unreadable_samples.len().saturating_sub(5);
        if extra > 0 {
            println!("      {}", theme.dim(&format!("...and {} more", extra)));
        }
        println!();
        if !confirm_default_no(
            theme,
            "Continue anyway with unreadable/skipped entries? (Not recommended)",
        )? {
            println!("  {} Aborted to protect game integrity.", theme.badge_info());
            return Ok(false);
        }
    }

    if snap.file_count() == 0 {
        println!(
            "  {} Source directory contains 0 files (only {} empty director{}).",
            theme.badge_warn(),
            snap.empty_dirs.len(),
            if snap.empty_dirs.len() == 1 { "y" } else { "ies" }
        );
    }

    Ok(true)
}

fn print_phase2_inventory(theme: Theme, analysis: &Phase2Analysis) {
    let snap = &analysis.snapshot;
    let est = &analysis.estimate;

    println!(
        "  {} Scan complete in {:.2}s — {} files, {} total, {} empty dir(s)",
        theme.badge_ok(),
        est.elapsed_ms as f64 / 1000.0,
        snap.file_count(),
        theme.paint(&format_bytes(snap.total_bytes), Theme::HIGHLIGHT, true),
        snap.empty_dirs.len()
    );
    println!(
        "  {} Sampled {} across {} representative file(s) (read-only)",
        theme.badge_info(),
        format_bytes(est.bytes_sampled),
        est.files_sampled
    );

    if !snap.category_bytes.is_empty() {
        println!();
        for (cat, &bytes) in &snap.category_bytes {
            let count = snap.category_counts.get(cat).copied().unwrap_or(0);
            let pct = if snap.total_bytes > 0 {
                (bytes as f64 / snap.total_bytes as f64) * 100.0
            } else {
                0.0
            };
            println!(
                "    {:<20} {:>10}  ({:>5.1}%)  {}",
                theme.dim(cat.label()),
                format_bytes(bytes),
                pct,
                theme.dim(&format!("{} files", count))
            );
        }
    }
}

fn select_compression_strategy(
    theme: Theme,
    analysis: &Phase2Analysis,
) -> Result<CompressionAlgorithm> {
    let est = &analysis.estimate;
    let rec = &analysis.recommendation;

    println!();
    print!("{}", theme.section_header("COMPRESSION ANALYSIS (ESTIMATES)"));
    println!(
        "  {} {}",
        theme.dim("Original Size:"),
        theme.paint(&format_bytes(est.original_bytes), Theme::HIGHLIGHT, true)
    );
    println!(
        "{}",
        theme.dim("  Note: Final sizes are estimates based on representative sampling.")
    );
    println!();

    let border = "+--------------+-------------+-------------+-----------+";
    println!("  {}", theme.paint(border, Theme::BEVEL, false));
    println!(
        "  {} {:<12} {} {:>11} {} {:>11} {} {:>9} {}",
        theme.paint("|", Theme::BEVEL, false),
        theme.paint("Technology", Theme::ACCENT, true),
        theme.paint("|", Theme::BEVEL, false),
        theme.paint("Est. Saved", Theme::ACCENT, true),
        theme.paint("|", Theme::BEVEL, false),
        theme.paint("Est. Final", Theme::ACCENT, true),
        theme.paint("|", Theme::BEVEL, false),
        theme.paint("Savings", Theme::ACCENT, true),
        theme.paint("|", Theme::BEVEL, false),
    );
    println!("  {}", theme.paint(border, Theme::BEVEL, false));

    let z_tag = if rec.algorithm == CompressionAlgorithm::Zstd {
        format!("  {}", theme.paint("← RECOMMENDED", Theme::PRIMARY, true))
    } else {
        String::new()
    };
    let l_tag = if rec.algorithm == CompressionAlgorithm::Lz4 {
        format!("  {}", theme.paint("← RECOMMENDED", Theme::PRIMARY, true))
    } else {
        String::new()
    };

    println!(
        "  {} {:<12} {} {:>11} {} {:>11} {} {:>8.1}% {}{}",
        theme.paint("|", Theme::BEVEL, false),
        "Zstandard",
        theme.paint("|", Theme::BEVEL, false),
        format_bytes(est.zstd.estimated_savings_bytes),
        theme.paint("|", Theme::BEVEL, false),
        format_bytes(est.zstd.estimated_final_bytes),
        theme.paint("|", Theme::BEVEL, false),
        est.zstd.savings_percent,
        theme.paint("|", Theme::BEVEL, false),
        z_tag
    );
    println!(
        "  {} {:<12} {} {:>11} {} {:>11} {} {:>8.1}% {}{}",
        theme.paint("|", Theme::BEVEL, false),
        "LZ4",
        theme.paint("|", Theme::BEVEL, false),
        format_bytes(est.lz4.estimated_savings_bytes),
        theme.paint("|", Theme::BEVEL, false),
        format_bytes(est.lz4.estimated_final_bytes),
        theme.paint("|", Theme::BEVEL, false),
        est.lz4.savings_percent,
        theme.paint("|", Theme::BEVEL, false),
        l_tag
    );
    println!("  {}", theme.paint(border, Theme::BEVEL, false));
    println!();

    // Per PLAN.md 4.3 & 2.4: skip the menu when compression is not recommended!
    if rec.skip_menu {
        println!(
            "  {} Recommended: {}",
            theme.badge_info(),
            theme.paint("Direct Transfer", Theme::PRIMARY, true)
        );
        println!("    {}", theme.dim(&rec.reason));
        println!(
            "    {}",
            theme.dim("Skipping compression selection menu and proceeding directly.")
        );
        return Ok(CompressionAlgorithm::None);
    }

    println!(
        "  {} Recommended: {}",
        theme.badge_ok(),
        theme.paint(rec.algorithm.display_name(), Theme::PRIMARY, true)
    );
    println!("    {}", theme.dim(&rec.reason));
    println!(
        "    {}",
        theme.dim(&format!(
            "Measured speed (1 thread): Zstd ~{:.0} MB/s  |  LZ4 ~{:.0} MB/s  |  Cores used: {}",
            est.zstd.measured_speed_mbps, est.lz4.measured_speed_mbps, rec.effective_cores
        ))
    );
    println!();

    let rec_badge = |algo: CompressionAlgorithm| {
        if rec.algorithm == algo {
            format!(" {}", theme.paint("[Recommended]", Theme::PRIMARY, true))
        } else {
            String::new()
        }
    };

    println!(
        "  {} Zstandard (level {}){}",
        theme.paint("[1]", Theme::ACCENT, true),
        est.zstd_level,
        rec_badge(CompressionAlgorithm::Zstd)
    );
    println!(
        "  {} LZ4 (high-speed){}",
        theme.paint("[2]", Theme::ACCENT, true),
        rec_badge(CompressionAlgorithm::Lz4)
    );
    println!(
        "  {} Direct Transfer (no compression){}",
        theme.paint("[3]", Theme::ACCENT, true),
        rec_badge(CompressionAlgorithm::None)
    );
    println!();

    loop {
        let choice = prompt_line(theme, "Select > ")?;
        match choice.trim() {
            "" => return Ok(rec.algorithm),
            "1" => return Ok(CompressionAlgorithm::Zstd),
            "2" => return Ok(CompressionAlgorithm::Lz4),
            "3" => return Ok(CompressionAlgorithm::None),
            _ => println!("  {} Enter 1, 2, or 3 (Enter accepts recommended).", theme.badge_warn()),
        }
    }
}

fn print_transfer_plan_summary(theme: Theme, plan: &TransferPlan) {
    let est_final = match plan.strategy.algorithm {
        CompressionAlgorithm::Zstd => plan.estimate.zstd.estimated_final_bytes,
        CompressionAlgorithm::Lz4 => plan.estimate.lz4.estimated_final_bytes,
        CompressionAlgorithm::None => plan.estimate.original_bytes,
    };

    println!();
    print!("{}", theme.section_header("TRANSFER PLAN READY"));
    println!(
        "  {} {}",
        theme.dim("Game         :"),
        theme.paint(&plan.game_name, Theme::HIGHLIGHT, true)
    );
    println!(
        "  {} {}",
        theme.dim("Package Name :"),
        theme.paint(&format!("{}.valv", plan.package_name), Theme::ACCENT, true)
    );
    println!(
        "  {} {}",
        theme.dim("Source       :"),
        plan.snapshot.root_path.display()
    );
    println!(
        "  {} {} across {} file(s) ({} empty dir(s))",
        theme.dim("Inventory    :"),
        format_bytes(plan.snapshot.total_bytes),
        plan.snapshot.file_count(),
        plan.snapshot.empty_dirs.len()
    );
    println!(
        "  {} {} (est. final: {})",
        theme.dim("Strategy     :"),
        theme.paint(plan.strategy.algorithm.display_name(), Theme::PRIMARY, true),
        format_bytes(est_final)
    );
    println!("{}", theme.divider());
    println!(
        "  {} Phase 2 complete. Source untouched; plan ready for streaming transfer (Phase 3).",
        theme.badge_ok()
    );
    println!();
}

/// Interactive Phase 3 streaming transfer workflow.
///
/// Streams the game directory into `<vault_root>/<package>.valv.partial/`,
/// verifies every chunk with BLAKE3, persists checkpoints for safe resume,
/// verifies the complete package, and atomically renames to `<package>.valv/`.
pub async fn run_phase3(
    theme: Theme,
    config: &Config,
    vault_root: &Path,
    vault_uuid: Option<uuid::Uuid>,
    plan: &TransferPlan,
) -> Result<Option<TransferResult>> {
    println!();
    print!("{}", theme.section_header("PHASE 3 — STREAMING TRANSFER"));

    let target_display = vault_root.join(format!("{}.valv", plan.package_name));
    let mut resume_cp = None;
    let mut discard_partial = false;

    match inspect_existing_package(vault_root, plan, &config.transfer) {
        ExistingPackageState::None => {}
        ExistingPackageState::CompletedExists(path) => {
            println!(
                "  {} Package already exists at '{}'.",
                theme.badge_err(),
                path.display()
            );
            println!(
                "{}",
                theme.dim("    GVault refuses to silently overwrite an existing completed package.")
            );
            return Ok(None);
        }
        ExistingPackageState::PartialCompatible(cp) => {
            println!(
                "  {} Interrupted transfer detected with {} verified chunk(s) on disk.",
                theme.badge_info(),
                cp.completed_chunks.len()
            );
            println!(
                "  {} Resume from verified chunks",
                theme.paint("[1]", Theme::ACCENT, true)
            );
            println!(
                "  {} Discard partial & start fresh",
                theme.paint("[2]", Theme::ACCENT, true)
            );
            println!(
                "  {} Cancel",
                theme.paint("[3]", Theme::MUTED, false)
            );
            println!();
            match prompt_line(theme, "Select > ")?.trim() {
                "" | "1" => {
                    resume_cp = Some(cp);
                }
                "2" => {
                    discard_partial = true;
                }
                _ => {
                    println!("  {} Cancelled; partial transfer left untouched.", theme.badge_info());
                    return Ok(None);
                }
            }
        }
        ExistingPackageState::PartialIncompatible(reason) => {
            println!(
                "  {} Existing '.partial/' folder cannot be resumed: {}",
                theme.badge_warn(),
                reason
            );
            if !confirm_default_no(theme, "Discard incompatible partial folder and start fresh?")? {
                println!("  {} Cancelled; partial transfer left untouched.", theme.badge_info());
                return Ok(None);
            }
            discard_partial = true;
        }
    }

    println!(
        "  {} {} -> {}",
        theme.dim("Target       :"),
        theme.paint(&plan.game_name, Theme::HIGHLIGHT, true),
        theme.paint(&target_display.display().to_string(), Theme::ACCENT, true)
    );
    println!(
        "  {} {} chunks of {} MB  |  {} compression workers  |  {} parallel writes  |  verify: {}{}",
        theme.dim("Pipeline     :"),
        crate::transfer::sender::expected_chunk_count(
            plan.snapshot.total_bytes,
            config.transfer.chunk_size_bytes()
        ),
        config.transfer.chunk_size_mb.clamp(1, 64),
        config.transfer.effective_compression_workers(),
        config.transfer.transfer_concurrency.max(1),
        config.transfer.verify_mode.label(),
        if config.transfer.sync_per_chunk { " + sync" } else { "" }
    );
    println!(
        "{}",
        theme.dim("  Tip: Press Ctrl+C anytime to pause cleanly — verified chunks are saved for resume.")
    );
    println!();

    if !confirm_default_yes(theme, "Start streaming transfer now?")? {
        return Ok(None);
    }

    let cancel = TransferCancel::new();
    let ctrl_c_cancel = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrl_c_cancel.cancel();
        }
    });

    let interactive_tty = io::stdout().is_terminal();
    let display = std::sync::Arc::new(std::sync::Mutex::new(TransferDisplay::new(
        theme,
        interactive_tty,
    )));
    let display_cb = display.clone();

    let result = execute_transfer(
        vault_root,
        vault_uuid,
        plan,
        &config.transfer,
        resume_cp,
        discard_partial,
        cancel,
        move |event| {
            let Ok(mut d) = display_cb.lock() else {
                return;
            };
            match event {
                TransferEvent::Started { .. } => {}
                TransferEvent::ChunkProgress {
                    completed_chunks,
                    total_chunks,
                    resumed_chunks,
                    raw_bytes_done,
                    stored_bytes_done,
                    total_raw_bytes,
                    elapsed,
                } => d.update_progress(
                    completed_chunks,
                    total_chunks,
                    resumed_chunks,
                    raw_bytes_done,
                    stored_bytes_done,
                    total_raw_bytes,
                    elapsed,
                ),
                TransferEvent::Verifying { verified, total } => {
                    d.update_verifying(verified, total);
                }
                TransferEvent::Finalizing => {
                    d.clear();
                }
            }
        },
    )
    .await;

    signal_task.abort();
    if let Ok(mut d) = display.lock() {
        d.clear();
    }

    match result? {
        ref res @ TransferResult::Completed {
            ref package_dir,
            package_uuid,
            total_files,
            total_chunks,
            resumed_chunks,
            total_raw_bytes,
            total_stored_bytes,
            verify_mode,
            transfer_elapsed,
            verify_elapsed,
            elapsed,
        } => {
            let saved_bytes = total_raw_bytes.saturating_sub(total_stored_bytes);
            let saved_pct = if total_raw_bytes > 0 {
                (saved_bytes as f64 / total_raw_bytes as f64) * 100.0
            } else {
                0.0
            };
            let avg_raw_mbps = if elapsed.as_secs_f64() > 0.01 {
                (total_raw_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
            } else {
                0.0
            };
            let avg_wire_mbps = if transfer_elapsed.as_secs_f64() > 0.01 {
                (total_stored_bytes as f64 / (1024.0 * 1024.0)) / transfer_elapsed.as_secs_f64()
            } else {
                0.0
            };

            println!();
            print!("{}", theme.section_header("TRANSFER VERIFIED & FINALIZED"));
            println!(
                "  {} {}",
                theme.dim("Package Path :"),
                theme.paint(&package_dir.display().to_string(), Theme::PRIMARY, true)
            );
            println!("  {} {}", theme.dim("Package UUID :"), package_uuid);
            println!(
                "  {} {} file(s) across {} verified chunk(s){}",
                theme.dim("Stored       :"),
                total_files,
                total_chunks,
                if resumed_chunks > 0 {
                    format!(" ({} resumed)", resumed_chunks)
                } else {
                    String::new()
                }
            );
            println!(
                "  {} {} -> {} (saved {}, {:.1}%)",
                theme.dim("Size         :"),
                format_bytes(total_raw_bytes),
                theme.paint(&format_bytes(total_stored_bytes), Theme::HIGHLIGHT, true),
                format_bytes(saved_bytes),
                saved_pct
            );
            println!(
                "  {} {:.2}s total (transfer: {:.2}s | final verify [{}]: {:.2}s)",
                theme.dim("Timing       :"),
                elapsed.as_secs_f32(),
                transfer_elapsed.as_secs_f32(),
                verify_mode.label(),
                verify_elapsed.as_secs_f32()
            );
            println!(
                "  {} {:.1} MB/s raw avg  |  {:.1} MB/s wire avg",
                theme.dim("Throughput   :"),
                avg_raw_mbps,
                avg_wire_mbps
            );
            println!("{}", theme.divider());
            println!(
                "  {} Integrity verified (BLAKE3). Original source directory was NOT modified or deleted.",
                theme.badge_ok()
            );
            println!();
            Ok(Some(res.clone()))
        }
        ref res @ TransferResult::Cancelled {
            ref partial_dir,
            saved_chunks,
            total_chunks,
        } => {
            println!();
            println!(
                "  {} Transfer paused safely ({}/{} verified chunks saved).",
                theme.badge_warn(),
                saved_chunks,
                total_chunks
            );
            println!(
                "  {} Partial staging kept at: {}",
                theme.dim("Checkpoint   :"),
                partial_dir.display()
            );
            println!(
                "{}",
                theme.dim("    Re-run GVault with the same game & destination to resume cleanly.")
            );
            println!();
            Ok(Some(res.clone()))
        }
    }
}

/// Action menu displayed after Phase 1 establishes a verified vault connection.
pub async fn run_vault_action_menu(
    theme: Theme,
    ready: &ReadyVault,
    preset_game: Option<String>,
) -> Result<()> {
    let vault_root = std::path::PathBuf::from(&ready.vault.unc_path);

    loop {
        println!();
        print!("{}", theme.section_header("VAULT ACTIONS"));
        println!(
            "  {} Transfer a game / directory to Vault",
            theme.paint("[1]", Theme::ACCENT, true)
        );
        println!(
            "  {} Browse Vault Library & Restore / Verify",
            theme.paint("[2]", Theme::ACCENT, true)
        );
        println!(
            "  {} Quit",
            theme.paint("[q]", Theme::MUTED, false)
        );
        println!();

        let choice = prompt_line(theme, "Select > ")?;
        match choice.trim().to_ascii_lowercase().as_str() {
            "1" => {
                if let Some(plan) =
                    run_phase2(theme, &ready.config, preset_game.clone(), None).await?
                {
                    let _ = run_phase3(
                        theme,
                        &ready.config,
                        &vault_root,
                        Some(ready.vault.vault_uuid),
                        &plan,
                    )
                    .await?;
                }
            }
            "2" => {
                run_phase4_library(theme, &vault_root).await?;
            }
            "q" | "quit" | "exit" => return Ok(()),
            _ => println!("  {} Enter 1, 2, or q.", theme.badge_warn()),
        }
    }
}

/// Interactive Phase 4 Vault Library browser with restore and deep integrity verify.
pub async fn run_phase4_library(theme: Theme, vault_root: &Path) -> Result<()> {
    loop {
        println!();
        print!("{}", theme.section_header("VAULT LIBRARY"));
        println!(
            "  {} {}",
            theme.dim("Vault:"),
            theme.paint(&vault_root.display().to_string(), Theme::HIGHLIGHT, true)
        );
        println!();

        let entries = scan_vault_library(vault_root);
        if entries.is_empty() {
            println!(
                "  {} No packages found in this vault yet.",
                theme.badge_info()
            );
            return Ok(());
        }

        let border = "+-----+----------------------+------------+------------+--------------+------------+------------------+";
        println!("  {}", theme.paint(border, Theme::BEVEL, false));
        println!(
            "  {} {:>3} {} {:<20} {} {:>10} {} {:>10} {} {:<12} {} {:<10} {} {:<16} {}",
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("#", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Package", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Original", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Stored", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Compression", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Created", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
            theme.paint("Status", Theme::ACCENT, true),
            theme.paint("|", Theme::BEVEL, false),
        );
        println!("  {}", theme.paint(border, Theme::BEVEL, false));

        for (i, entry) in entries.iter().enumerate() {
            let name = truncate_col(&entry.display_name, 20);
            let orig = if entry.original_bytes > 0 {
                format_bytes(entry.original_bytes)
            } else {
                "-".to_string()
            };
            let stored = if entry.stored_bytes > 0 {
                format_bytes(entry.stored_bytes)
            } else {
                "-".to_string()
            };
            let algo = entry
                .algorithm
                .map(|a| a.display_name().to_string())
                .unwrap_or_else(|| "-".to_string());
            let created = entry
                .created_at
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "-".to_string());
            let status_raw = truncate_col(&entry.status.label(), 16);
            let status_color = match entry.status {
                LibraryStatus::Verified => Theme::SUCCESS,
                LibraryStatus::IncompletePartial { .. } => Theme::WARNING,
                LibraryStatus::MissingChunks { .. } | LibraryStatus::InvalidManifest(_) => {
                    Theme::ERROR
                }
            };

            println!(
                "  {} {:>3} {} {:<20} {} {:>10} {} {:>10} {} {:<12} {} {:<10} {} {}{} {}",
                theme.paint("|", Theme::BEVEL, false),
                i + 1,
                theme.paint("|", Theme::BEVEL, false),
                name,
                theme.paint("|", Theme::BEVEL, false),
                orig,
                theme.paint("|", Theme::BEVEL, false),
                stored,
                theme.paint("|", Theme::BEVEL, false),
                truncate_col(&algo, 12),
                theme.paint("|", Theme::BEVEL, false),
                created,
                theme.paint("|", Theme::BEVEL, false),
                theme.paint(&format!("{:<16}", status_raw), status_color, false),
                "",
                theme.paint("|", Theme::BEVEL, false),
            );
        }
        println!("  {}", theme.paint(border, Theme::BEVEL, false));
        println!();
        println!("  {} Refresh library", theme.paint("[r]", Theme::ACCENT, false));
        println!("  {} Back", theme.paint("[b]", Theme::MUTED, false));
        println!();

        let input = prompt_line(theme, "Select package # > ")?;
        let trimmed = input.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "r" => continue,
            "b" | "q" | "back" | "quit" | "" => return Ok(()),
            _ => {
                if let Ok(num) = trimmed.parse::<usize>() {
                    if num >= 1 && num <= entries.len() {
                        handle_library_entry(theme, &entries[num - 1]).await?;
                        continue;
                    }
                }
                println!(
                    "  {} Enter 1-{}, 'r', or 'b'.",
                    theme.badge_warn(),
                    entries.len()
                );
            }
        }
    }
}

async fn handle_library_entry(theme: Theme, entry: &LibraryEntry) -> Result<()> {
    println!();
    println!(
        "  {} {} {}",
        theme.badge_info(),
        theme.paint(&entry.display_name, Theme::HIGHLIGHT, true),
        theme.dim(&format!("({})", entry.package_folder_name))
    );

    match &entry.status {
        LibraryStatus::IncompletePartial { saved_chunks } => {
            println!(
                "  {} Incomplete transfer ({} saved chunks). Resume it via Transfer (Phase 3) before restoring.",
                theme.badge_warn(),
                saved_chunks
            );
            return Ok(());
        }
        LibraryStatus::InvalidManifest(reason) => {
            println!(
                "  {} Invalid manifest: {}",
                theme.badge_err(),
                reason
            );
            return Ok(());
        }
        LibraryStatus::MissingChunks {
            missing_or_mismatch,
            total,
        } => {
            println!(
                "  {} Package is damaged ({}/{} chunk(s) missing or wrong size).",
                theme.badge_err(),
                missing_or_mismatch,
                total
            );
        }
        LibraryStatus::Verified => {}
    }

    if entry.original_bytes > 0 && entry.stored_bytes > 0 {
        println!(
            "  {} {} -> {} (saved {:.1}%) across {} file(s), {} chunk(s)",
            theme.dim("Summary :"),
            format_bytes(entry.original_bytes),
            format_bytes(entry.stored_bytes),
            entry.savings_percent(),
            entry.file_count,
            entry.chunk_count
        );
    }

    println!();
    if entry.status.is_restorable() {
        println!("  {} Restore package to local directory", theme.paint("[1]", Theme::ACCENT, true));
    }
    println!("  {} Deep verify integrity (read-only BLAKE3 + decompress)", theme.paint("[2]", Theme::ACCENT, true));
    println!("  {} Back", theme.paint("[b]", Theme::MUTED, false));
    println!();

    match prompt_line(theme, "Select > ")?.trim().to_ascii_lowercase().as_str() {
        "1" if entry.status.is_restorable() => {
            let dest = loop {
                let raw = prompt_line(theme, "Enter Restore Destination > ")?;
                let trimmed = raw.trim().trim_matches('"');
                if trimmed.eq_ignore_ascii_case("q") || trimmed.is_empty() {
                    return Ok(());
                }
                break std::path::PathBuf::from(trimmed);
            };
            run_phase4_restore(theme, &entry.package_dir, &dest).await
        }
        "2" => run_phase4_verify(theme, &entry.package_dir).await,
        _ => Ok(()),
    }
}

/// Interactive Phase 4 restoration pipeline with destination safety prompt and live progress.
pub async fn run_phase4_restore(
    theme: Theme,
    package_dir: &Path,
    dest_dir: &Path,
) -> Result<()> {
    println!();
    print!("{}", theme.section_header("PHASE 4 — RESTORE PACKAGE"));
    println!(
        "  {} {}",
        theme.dim("Package     :"),
        theme.paint(&package_dir.display().to_string(), Theme::ACCENT, true)
    );
    println!(
        "  {} {}",
        theme.dim("Destination :"),
        theme.paint(&dest_dir.display().to_string(), Theme::HIGHLIGHT, true)
    );

    // Guard against accidentally overwriting an existing non-empty folder
    if dest_dir.exists() {
        let non_empty = std::fs::read_dir(dest_dir)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false);
        if non_empty {
            println!();
            println!(
                "  {} Destination folder already exists and is NOT empty!",
                theme.badge_warn()
            );
            if !confirm_default_no(theme, "Restore into this non-empty folder anyway?")? {
                println!("  {} Restore cancelled.", theme.badge_info());
                return Ok(());
            }
        }
    }

    let cancel = RestoreCancel::new();
    let ctrl_c_cancel = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrl_c_cancel.cancel();
        }
    });

    let interactive_tty = io::stdout().is_terminal();
    let display = std::sync::Arc::new(std::sync::Mutex::new(RestoreDisplay::new(
        theme,
        interactive_tty,
    )));
    let display_cb = display.clone();

    let pkg_owned = package_dir.to_path_buf();
    let dest_owned = dest_dir.to_path_buf();
    let cancel_worker = cancel.clone();

    let res = tokio::task::spawn_blocking(move || {
        restore_package(&pkg_owned, &dest_owned, &cancel_worker, move |event| {
            let Ok(mut d) = display_cb.lock() else {
                return;
            };
            match event {
                RestoreEvent::Started { .. } => {}
                RestoreEvent::ChunkProgress {
                    completed_chunks,
                    total_chunks,
                    raw_bytes_done,
                    stored_bytes_done,
                    total_raw_bytes,
                    elapsed,
                } => d.update_chunks(
                    completed_chunks,
                    total_chunks,
                    raw_bytes_done,
                    stored_bytes_done,
                    total_raw_bytes,
                    elapsed,
                ),
                RestoreEvent::VerifyingFiles { verified, total } => {
                    d.update_verifying_files(verified, total);
                }
            }
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("restore task panicked: {}", e))??;

    signal_task.abort();
    if let Ok(mut d) = display.lock() {
        d.clear();
    }

    if res.cancelled {
        println!();
        println!(
            "  {} Restore cancelled after {} verified chunk(s). Vault package untouched.",
            theme.badge_warn(),
            res.chunks_verified
        );
        return Ok(());
    }

    let avg_raw_mbps = if res.elapsed.as_secs_f64() > 0.01 {
        (res.total_raw_bytes as f64 / (1024.0 * 1024.0)) / res.elapsed.as_secs_f64()
    } else {
        0.0
    };
    let avg_wire_mbps = if res.restore_elapsed.as_secs_f64() > 0.01 {
        (res.total_stored_bytes as f64 / (1024.0 * 1024.0)) / res.restore_elapsed.as_secs_f64()
    } else {
        0.0
    };

    println!();
    print!("{}", theme.section_header("RESTORE VERIFIED"));
    println!(
        "  {} {}",
        theme.dim("Game        :"),
        theme.paint(&res.game_name, Theme::HIGHLIGHT, true)
    );
    println!(
        "  {} {}",
        theme.dim("Restored To :"),
        theme.paint(&res.dest_dir.display().to_string(), Theme::PRIMARY, true)
    );
    println!(
        "  {} {} file(s), {} empty dir(s), {} chunk(s) verified",
        theme.dim("Contents    :"),
        res.files_restored,
        res.empty_dirs_restored,
        res.chunks_verified
    );
    println!(
        "  {} {:.2}s total (extract: {:.2}s | file verify: {:.2}s)",
        theme.dim("Timing      :"),
        res.elapsed.as_secs_f32(),
        res.restore_elapsed.as_secs_f32(),
        res.verify_elapsed.as_secs_f32()
    );
    println!(
        "  {} {:.1} MB/s raw avg  |  {:.1} MB/s wire avg",
        theme.dim("Throughput  :"),
        avg_raw_mbps,
        avg_wire_mbps
    );
    if res.symlinks_noted > 0 {
        println!(
            "  {} {} symlink(s)/junction(s) were noted in manifest and skipped for safety.",
            theme.badge_warn(),
            res.symlinks_noted
        );
    }
    println!("{}", theme.divider());
    println!(
        "  {} Every chunk and restored file passed BLAKE3 verification. Vault package untouched.",
        theme.badge_ok()
    );
    println!();
    Ok(())
}

/// Read-only deep integrity audit of a finalized `.valv/` package.
pub async fn run_phase4_verify(theme: Theme, package_dir: &Path) -> Result<()> {
    println!();
    print!("{}", theme.section_header("DEEP INTEGRITY AUDIT"));
    println!(
        "  {} {}",
        theme.dim("Package:"),
        theme.paint(&package_dir.display().to_string(), Theme::ACCENT, true)
    );

    let interactive_tty = io::stdout().is_terminal();
    let display = std::sync::Arc::new(std::sync::Mutex::new(RestoreDisplay::new(
        theme,
        interactive_tty,
    )));
    let display_cb = display.clone();
    let pkg_owned = package_dir.to_path_buf();

    let report = tokio::task::spawn_blocking(move || {
        verify_package_deep(&pkg_owned, move |done, total| {
            if let Ok(mut d) = display_cb.lock() {
                d.update_chunks(done, total, done as u64, done as u64, total as u64, Duration::from_secs(0));
            }
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("verify task panicked: {}", e))??;

    if let Ok(mut d) = display.lock() {
        d.clear();
    }

    println!(
        "  {} {} passed full BLAKE3 + decompression audit ({} chunks, {} files, {:.2}s).",
        theme.badge_ok(),
        theme.paint(&report.game_name, Theme::HIGHLIGHT, true),
        report.chunks_verified,
        report.files_declared,
        report.elapsed.as_secs_f32()
    );
    println!();
    Ok(())
}

fn truncate_col(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", prefix)
}

fn prompt_line(theme: Theme, label: &str) -> Result<String> {
    let mut out = io::stdout();
    write!(out, "{}", theme.paint(label, Theme::PRIMARY, true))?;
    out.flush()?;
    let mut line = String::new();
    let n = io::stdin().read_line(&mut line)?;
    if n == 0 {
        return Ok("q".to_string());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt_password(theme: Theme, label: &str) -> Result<Zeroizing<String>> {
    let mut out = io::stdout();
    write!(out, "{}", theme.paint(label, Theme::PRIMARY, true))?;
    out.flush()?;

    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string()));
    }

    let _raw = RawModeGuard::enter()?;
    let mut password = Zeroizing::new(String::new());

    loop {
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key {
                KeyEvent { code: KeyCode::Enter, .. } => {
                    writeln!(out)?;
                    out.flush()?;
                    break;
                }
                KeyEvent { code: KeyCode::Backspace, .. } => {
                    if password.pop().is_some() {
                        write!(out, "\x08 \x08")?;
                        out.flush()?;
                    }
                }
                KeyEvent { code: KeyCode::Char('c'), modifiers: KeyModifiers::CONTROL, .. } => {
                    writeln!(out)?;
                    out.flush()?;
                    bail!("cancelled by user");
                }
                KeyEvent { code: KeyCode::Char(ch), modifiers, .. }
                    if !modifiers.contains(KeyModifiers::CONTROL)
                        && !modifiers.contains(KeyModifiers::ALT) =>
                {
                    password.push(ch);
                    write!(out, "*")?;
                    out.flush()?;
                }
                _ => {}
            }
        }
    }

    Ok(password)
}

fn confirm_default_yes(theme: Theme, question: &str) -> Result<bool> {
    let ans = prompt_line(theme, &format!("{} [Y/n] ", question))?;
    let low = ans.trim().to_ascii_lowercase();
    Ok(low.is_empty() || low == "y" || low == "yes")
}

fn confirm_default_no(theme: Theme, question: &str) -> Result<bool> {
    let ans = prompt_line(theme, &format!("{} [y/N] ", question))?;
    let low = ans.trim().to_ascii_lowercase();
    Ok(low == "y" || low == "yes")
}
