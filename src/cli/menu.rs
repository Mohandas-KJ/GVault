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

use crate::cli::progress::DiscoveryDisplay;
use crate::cli::Theme;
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
use crate::utils::filesystem::normalize_vault_path;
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
        "  {} Phase 1 complete. Ready for file analysis & transfer (Phase 2).",
        theme.badge_ok()
    );
    println!();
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
