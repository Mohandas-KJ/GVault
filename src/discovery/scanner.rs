//! Multi-mechanism LAN SMB discovery scanner.
//!
//! Combines:
//! 1. WS-Discovery multicast SOAP probes (`239.255.255.250:3702`)
//! 2. mDNS / DNS-SD browsing for `_smb._tcp.local.` (`224.0.0.251:5353`)
//! 3. OS neighbor-cache / ARP table enumeration
//! 4. Bounded TCP port 445 probing on local private subnets (never blindly
//!    scanning the full `169.254.0.0/16` link-local space)
//! 5. NetBIOS Node Status (`UDP 137`) hostname resolution

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{sleep, timeout, Instant};
use tokio_util_cancel::CancelFlag;
use uuid::Uuid;

use crate::config::DiscoveryConfig;
use crate::discovery::{DiscoveredServer, DiscoveryEvent, DiscoverySource, SMB_PORT};

const WS_DISCOVERY_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const WS_DISCOVERY_PORT: u16 = 3702;

const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

const NETBIOS_NS_PORT: u16 = 137;

/// Lightweight cooperative cancellation flag (avoids adding `tokio-util`).
mod tokio_util_cancel {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[derive(Clone, Default)]
    pub struct CancelFlag(Arc<AtomicBool>);

    impl CancelFlag {
        pub fn new() -> Self {
            Self(Arc::new(AtomicBool::new(false)))
        }

        pub fn cancel(&self) {
            self.0.store(true, Ordering::Relaxed);
        }

        pub fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }
}

/// Handle allowing callers (such as the interactive CLI) to stop discovery early.
#[derive(Clone)]
pub struct DiscoveryCancel(CancelFlag);

impl DiscoveryCancel {
    pub fn new() -> Self {
        Self(CancelFlag::new())
    }

    pub fn cancel(&self) {
        self.0.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

impl Default for DiscoveryCancel {
    fn default() -> Self {
        Self::new()
    }
}

/// Active local IPv4 interface information.
#[derive(Debug, Clone)]
pub struct LocalInterface {
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub is_link_local: bool,
}

/// Enumerate active non-loopback IPv4 interfaces on the host.
pub fn local_ipv4_interfaces() -> Vec<LocalInterface> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            if v4.ip.is_unspecified() || v4.ip.is_multicast() {
                continue;
            }
            out.push(LocalInterface {
                ip: v4.ip,
                netmask: v4.netmask,
                is_link_local: v4.ip.is_link_local(),
            });
        }
    }
    out
}

/// Spawn all enabled discovery mechanisms concurrently and emit live events.
pub async fn run_discovery(
    config: DiscoveryConfig,
    tx: mpsc::Sender<DiscoveryEvent>,
    cancel: DiscoveryCancel,
) {
    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs.max(1));
    let interfaces = local_ipv4_interfaces();
    let local_ips: HashSet<Ipv4Addr> = interfaces.iter().map(|i| i.ip).collect();
    let probe_timeout = Duration::from_millis(config.tcp_probe_timeout_ms.max(100));
    let semaphore = Arc::new(Semaphore::new(config.tcp_probe_concurrency.max(4)));

    let mut handles = Vec::new();

    // 1. WS-Discovery multicast (works on ordinary LAN & direct PC-to-PC link-local)
    if config.enable_ws_discovery {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let ifaces = interfaces.clone();
        let locals = local_ips.clone();
        handles.push(tokio::spawn(async move {
            let _ = tx
                .send(DiscoveryEvent::Status("WS-Discovery multicast probe...".into()))
                .await;
            ws_discovery_loop(ifaces, locals, deadline, probe_timeout, tx, cancel).await;
        }));
    }

    // 2. mDNS / DNS-SD (`_smb._tcp.local.`)
    if config.enable_mdns {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let ifaces = interfaces.clone();
        let locals = local_ips.clone();
        handles.push(tokio::spawn(async move {
            let _ = tx
                .send(DiscoveryEvent::Status("mDNS (_smb._tcp.local) query...".into()))
                .await;
            mdns_discovery_loop(ifaces, locals, deadline, probe_timeout, tx, cancel).await;
        }));
    }

    // 3. Neighbor-cache / ARP discovery + link-local safe probing
    if config.enable_neighbor_cache {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let sem = semaphore.clone();
        let locals = local_ips.clone();
        let max_ll = config.max_link_local_probes;
        handles.push(tokio::spawn(async move {
            let _ = tx
                .send(DiscoveryEvent::Status("Reading ARP / neighbor cache...".into()))
                .await;
            let mut entries = read_neighbor_cache().await;
            entries.retain(|ip| !locals.contains(ip) && !ip.is_loopback());

            // Cap link-local entries strictly so we never flood 169.254.0.0/16
            let mut ll_count = 0usize;
            entries.retain(|ip| {
                if ip.is_link_local() {
                    if ll_count >= max_ll {
                        return false;
                    }
                    ll_count += 1;
                }
                true
            });

            probe_host_list(
                entries,
                DiscoverySource::NeighborCache,
                probe_timeout,
                sem,
                tx,
                cancel,
            )
            .await;
        }));
    }

    // 4. Bounded local subnet TCP:445 probing (skips link-local full-range scans!)
    if config.enable_subnet_probe {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let sem = semaphore.clone();
        let ifaces = interfaces.clone();
        let max_hosts = config.max_subnet_hosts;
        handles.push(tokio::spawn(async move {
            let mut targets = Vec::new();
            for iface in &ifaces {
                if iface.is_link_local {
                    // Explicitly avoid blindly scanning 169.254.0.0/16.
                    // Link-local peers are discovered via WS-Discovery, mDNS, and ARP cache.
                    continue;
                }
                targets.extend(enumerate_subnet_hosts(iface.ip, iface.netmask, max_hosts));
            }
            targets.sort();
            targets.dedup();
            if !targets.is_empty() {
                let _ = tx
                    .send(DiscoveryEvent::Status(format!(
                        "Probing {} LAN hosts on TCP:445...",
                        targets.len()
                    )))
                    .await;
                probe_host_list(
                    targets,
                    DiscoverySource::SubnetProbe,
                    probe_timeout,
                    sem,
                    tx,
                    cancel,
                )
                .await;
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Probe a list of IPv4 candidates on TCP:445 with bounded concurrency, resolving
/// hostnames via NetBIOS Node Status (`UDP 137`) when a port responds.
async fn probe_host_list(
    ips: Vec<Ipv4Addr>,
    source: DiscoverySource,
    probe_timeout: Duration,
    semaphore: Arc<Semaphore>,
    tx: mpsc::Sender<DiscoveryEvent>,
    cancel: DiscoveryCancel,
) {
    let mut tasks = Vec::with_capacity(ips.len());
    for ip in ips {
        if cancel.is_cancelled() {
            break;
        }
        let sem = semaphore.clone();
        let tx = tx.clone();
        let cancel = cancel.clone();
        tasks.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            if cancel.is_cancelled() {
                return;
            }
            if probe_tcp_445(ip, probe_timeout).await {
                let hostname = resolve_netbios_name(ip, Duration::from_millis(500)).await;
                let mut server =
                    DiscoveredServer::new(IpAddr::V4(ip), hostname.clone(), source, true);
                if hostname.is_some() {
                    server.sources.insert(DiscoverySource::NetBios);
                }
                let _ = tx.send(DiscoveryEvent::Found(server)).await;
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
}

/// Check whether TCP port 445 accepts connections on `ip`.
pub async fn probe_tcp_445(ip: Ipv4Addr, connect_timeout: Duration) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(ip), SMB_PORT);
    matches!(timeout(connect_timeout, TcpStream::connect(addr)).await, Ok(Ok(_)))
}

/// Enumerate usable IPv4 hosts in a subnet up to `max_hosts`, explicitly refusing
/// to enumerate link-local (`169.254.0.0/16`) ranges.
pub fn enumerate_subnet_hosts(ip: Ipv4Addr, netmask: Ipv4Addr, max_hosts: usize) -> Vec<Ipv4Addr> {
    if ip.is_link_local() || ip.is_loopback() || max_hosts == 0 {
        return Vec::new();
    }
    let ip_u32 = u32::from(ip);
    let mask_u32 = u32::from(netmask);
    if mask_u32 == 0 {
        return Vec::new();
    }

    let network = ip_u32 & mask_u32;
    let broadcast = network | !mask_u32;
    let host_span = broadcast.saturating_sub(network);

    if host_span <= 1 {
        return Vec::new();
    }

    // For large subnets (e.g. /16), narrow to the /24 window around our own IP
    // rather than scanning tens of thousands of addresses.
    let (start, end) = if host_span as usize > max_hosts + 1 {
        let local_24_net = ip_u32 & 0xFFFF_FF00;
        (local_24_net + 1, local_24_net + 254)
    } else {
        (network + 1, broadcast - 1)
    };

    let mut hosts = Vec::new();
    let mut addr = start;
    while addr <= end && hosts.len() < max_hosts {
        if addr != ip_u32 {
            hosts.push(Ipv4Addr::from(addr));
        }
        if addr == u32::MAX {
            break;
        }
        addr += 1;
    }
    hosts
}

/// Read the OS neighbor/ARP cache asynchronously.
async fn read_neighbor_cache() -> Vec<Ipv4Addr> {
    #[cfg(windows)]
    {
        let output = tokio::process::Command::new("arp")
            .arg("-a")
            .output()
            .await;
        match output {
            Ok(out) => parse_windows_arp(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => Vec::new(),
        }
    }
    #[cfg(unix)]
    {
        match tokio::fs::read_to_string("/proc/net/arp").await {
            Ok(text) => parse_linux_arp(&text),
            Err(_) => Vec::new(),
        }
    }
}

/// Parse `arp -a` output on Windows, filtering out interface headers, multicast,
/// broadcast, loopback, and incomplete entries.
pub fn parse_windows_arp(output: &str) -> Vec<Ipv4Addr> {
    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Interface:")
            || trimmed.starts_with("Internet Address")
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(ip_str) = parts.next() else { continue };
        let Some(mac_str) = parts.next() else { continue };

        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if is_ignored_neighbor_ip(ip) || is_invalid_mac(mac_str) {
            continue;
        }
        if seen.insert(ip) {
            results.push(ip);
        }
    }

    results
}

/// Parse Linux `/proc/net/arp` entries.
pub fn parse_linux_arp(output: &str) -> Vec<Ipv4Addr> {
    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for line in output.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(ip) = parts[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let flags = parts[2];
        let mac = parts[3];
        if flags == "0x0" || is_ignored_neighbor_ip(ip) || is_invalid_mac(mac) {
            continue;
        }
        if seen.insert(ip) {
            results.push(ip);
        }
    }

    results
}

fn is_ignored_neighbor_ip(ip: Ipv4Addr) -> bool {
    ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.octets()[3] == 255
}

fn is_invalid_mac(mac: &str) -> bool {
    let lower = mac.to_ascii_lowercase();
    lower == "ff-ff-ff-ff-ff-ff"
        || lower == "ff:ff:ff:ff:ff:ff"
        || lower == "00-00-00-00-00-00"
        || lower == "00:00:00:00:00:00"
        || lower.starts_with("01-00-5e")
        || lower.starts_with("01:00:5e")
}

/// Create a non-blocking UDP socket bound to `bind_ip:0` with reuse enabled.
fn make_udp_socket(bind_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(bind_ip, 0).into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
}

/// Periodically send WS-Discovery SOAP 1.2 Probe packets on each interface and
/// collect matching devices until timeout or cancellation.
async fn ws_discovery_loop(
    interfaces: Vec<LocalInterface>,
    local_ips: HashSet<Ipv4Addr>,
    deadline: Instant,
    probe_timeout: Duration,
    tx: mpsc::Sender<DiscoveryEvent>,
    cancel: DiscoveryCancel,
) {
    let bind_targets: Vec<Ipv4Addr> = if interfaces.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        interfaces.iter().map(|i| i.ip).collect()
    };

    let mut handles = Vec::new();
    for bind_ip in bind_targets {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let locals = local_ips.clone();
        handles.push(tokio::spawn(async move {
            let Ok(sock) = make_udp_socket(bind_ip) else {
                return;
            };
            let _ = sock.set_multicast_ttl_v4(4);
            let target = SocketAddrV4::new(WS_DISCOVERY_ADDR, WS_DISCOVERY_PORT);

            let mut buf = [0u8; 8192];
            let mut next_probe = Instant::now();
            let mut probes_sent = 0u32;
            let mut seen_ips = HashSet::new();

            // Send an immediate burst, then gently re-probe while waiting up to deadline.
            while Instant::now() < deadline && !cancel.is_cancelled() {
                if Instant::now() >= next_probe && probes_sent < 3 {
                    let msg = build_ws_discovery_probe();
                    let _ = sock.send_to(msg.as_bytes(), target).await;
                    probes_sent += 1;
                    next_probe = Instant::now() + Duration::from_secs(if probes_sent == 1 { 2 } else { 8 });
                }

                // Finish quickly once initial burst + listen window completes so normal LANs
                // don't stall for the full 120s when discovery has already settled.
                let wait_step = Duration::from_millis(350);
                match timeout(wait_step, sock.recv_from(&mut buf)).await {
                    Ok(Ok((len, src))) => {
                        let IpAddr::V4(src_ip) = src.ip() else { continue };
                        if locals.contains(&src_ip) || !seen_ips.insert(src_ip) {
                            continue;
                        }
                        let xml = String::from_utf8_lossy(&buf[..len]);
                        let parsed_host = parse_ws_discovery_hostname(&xml);
                        let verified = probe_tcp_445(src_ip, probe_timeout).await;
                        if verified {
                            let hostname = match parsed_host {
                                Some(h) => Some(h),
                                None => resolve_netbios_name(src_ip, Duration::from_millis(500)).await,
                            };
                            let server = DiscoveredServer::new(
                                IpAddr::V4(src_ip),
                                hostname,
                                DiscoverySource::WsDiscovery,
                                true,
                            );
                            let _ = tx.send(DiscoveryEvent::Found(server)).await;
                        }
                    }
                    _ => {
                        if probes_sent >= 3 && Instant::now() >= next_probe + Duration::from_secs(2) {
                            break;
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

fn build_ws_discovery_probe() -> String {
    let msg_id = Uuid::new_v4();
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:{msg_id}</wsa:MessageID></soap:Header><soap:Body><wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>"#
    )
}

/// Extract a best-effort device/computer hostname from a WS-Discovery XML response.
pub fn parse_ws_discovery_hostname(xml: &str) -> Option<String> {
    // Check XAddrs URLs like `http://DELL-INSPIRON:5357/...`
    if let Some(xaddrs) = extract_xml_tag_value(xml, "XAddrs") {
        for addr in xaddrs.split_whitespace() {
            if let Some(host_part) = addr
                .strip_prefix("http://")
                .or_else(|| addr.strip_prefix("https://"))
            {
                let host = host_part
                    .split(['/', ':', '?'])
                    .next()
                    .unwrap_or_default()
                    .trim();
                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                    return Some(host.to_string());
                }
            }
        }
    }

    // Fallback: check friendly computer name if present
    for tag in ["Computer", "FriendlyName"] {
        if let Some(val) = extract_xml_tag_value(xml, tag) {
            let clean = val.split('/').next().unwrap_or(&val).trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    // Handles both `<tag>...</tag>` and `<prefix:tag>...</prefix:tag>`
    let open_needle = format!(":{}", tag);
    let plain_open = format!("<{}>", tag);

    let start_pos = if let Some(idx) = xml.find(&plain_open) {
        idx + plain_open.len()
    } else if let Some(idx) = xml.find(&open_needle) {
        let rest = &xml[idx + open_needle.len()..];
        let gt = rest.find('>')?;
        idx + open_needle.len() + gt + 1
    } else {
        return None;
    };

    let tail = &xml[start_pos..];
    let end = tail.find('<')?;
    let val = tail[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Broadcast DNS-SD PTR queries for `_smb._tcp.local.` via mDNS multicast.
async fn mdns_discovery_loop(
    interfaces: Vec<LocalInterface>,
    local_ips: HashSet<Ipv4Addr>,
    deadline: Instant,
    probe_timeout: Duration,
    tx: mpsc::Sender<DiscoveryEvent>,
    cancel: DiscoveryCancel,
) {
    let bind_targets: Vec<Ipv4Addr> = if interfaces.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        interfaces.iter().map(|i| i.ip).collect()
    };

    let query = build_mdns_ptr_query("_smb._tcp.local");
    let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);

    let mut handles = Vec::new();
    for bind_ip in bind_targets {
        let tx = tx.clone();
        let cancel = cancel.clone();
        let locals = local_ips.clone();
        let query = query.clone();
        handles.push(tokio::spawn(async move {
            let Ok(sock) = make_udp_socket(bind_ip) else {
                return;
            };
            let _ = sock.set_multicast_ttl_v4(255);

            let mut buf = [0u8; 4096];
            let mut probes_sent = 0u32;
            let mut next_probe = Instant::now();
            let mut seen_ips = HashSet::new();

            while Instant::now() < deadline && !cancel.is_cancelled() {
                if Instant::now() >= next_probe && probes_sent < 3 {
                    let _ = sock.send_to(&query, target).await;
                    probes_sent += 1;
                    next_probe = Instant::now() + Duration::from_secs(if probes_sent == 1 { 2 } else { 6 });
                }

                match timeout(Duration::from_millis(350), sock.recv_from(&mut buf)).await {
                    Ok(Ok((len, src))) => {
                        let parsed = parse_mdns_smb_response(&buf[..len]);
                        let fallback_ip = match src.ip() {
                            IpAddr::V4(v4) => Some(v4),
                            IpAddr::V6(_) => None,
                        };

                        let candidates = if parsed.is_empty() {
                            fallback_ip.into_iter().map(|ip| (ip, None)).collect()
                        } else {
                            parsed
                        };

                        for (ip, name) in candidates {
                            if locals.contains(&ip) || !seen_ips.insert(ip) {
                                continue;
                            }
                            if probe_tcp_445(ip, probe_timeout).await {
                                let server = DiscoveredServer::new(
                                    IpAddr::V4(ip),
                                    name,
                                    DiscoverySource::Mdns,
                                    true,
                                );
                                let _ = tx.send(DiscoveryEvent::Found(server)).await;
                            }
                        }
                    }
                    _ => {
                        if probes_sent >= 3 && Instant::now() >= next_probe + Duration::from_secs(2) {
                            break;
                        }
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Build a DNS-SD PTR query packet for an mDNS service name (e.g. `_smb._tcp.local`).
pub fn build_mdns_ptr_query(service_name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

    for label in service_name.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR (12)
    pkt.extend_from_slice(&[0x80, 0x01]); // QCLASS = IN with QU (unicast-response) bit
    pkt
}

/// Parse an mDNS response containing PTR / SRV / A records for `_smb._tcp.local`.
pub fn parse_mdns_smb_response(pkt: &[u8]) -> Vec<(Ipv4Addr, Option<String>)> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR bit must be 1 (response)
    if (flags & 0x8000) == 0 {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        let Some((_, next)) = read_dns_name(pkt, pos) else {
            return Vec::new();
        };
        pos = next + 4; // QTYPE + QCLASS
        if pos > pkt.len() {
            return Vec::new();
        }
    }

    let mut host_ips: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    let mut srv_targets: Vec<(String, String)> = Vec::new(); // (instance, target_host)
    let mut ptr_instances: Vec<String> = Vec::new();

    let total_rr = ancount + nscount + arcount;
    for _ in 0..total_rr {
        let Some((name, next)) = read_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }

        match rtype {
            // A record
            1 if rdlen == 4 => {
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                host_ips.insert(name.to_ascii_lowercase(), ip);
            }
            // PTR record
            12 => {
                if let Some((ptr_name, _)) = read_dns_name(pkt, rdata_start) {
                    if name.to_ascii_lowercase().contains("_smb._tcp") {
                        ptr_instances.push(ptr_name);
                    }
                }
            }
            // SRV record
            33 if rdlen >= 6 => {
                if let Some((target, _)) = read_dns_name(pkt, rdata_start + 6) {
                    srv_targets.push((name, target));
                }
            }
            _ => {}
        }

        pos = rdata_end;
    }

    let mut results = Vec::new();
    let mut added_ips = HashSet::new();

    for (instance, target) in &srv_targets {
        if let Some(&ip) = host_ips.get(&target.to_ascii_lowercase()) {
            let pretty = instance
                .split("._smb._tcp")
                .next()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| target.trim_end_matches(".local").to_string());
            if added_ips.insert(ip) {
                results.push((ip, Some(pretty)));
            }
        }
    }

    for (host, ip) in host_ips {
        if added_ips.insert(ip) && !ptr_instances.is_empty() {
            let pretty = host.trim_end_matches(".local").to_string();
            results.push((ip, Some(pretty)));
        }
    }

    results
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut jumps = 0;

    loop {
        if pos >= pkt.len() || jumps > 16 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        // Compression pointer (top two bits = 11)
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let offset = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = offset;
            jumps += 1;
            continue;
        }
        let label_end = pos + 1 + (len as usize);
        if label_end > pkt.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&pkt[pos + 1..label_end]).into_owned();
        labels.push(label);
        pos = label_end;
    }

    Some((labels.join("."), end_pos))
}

/// Send a NetBIOS Node Status (`NBSTAT`) query to `UDP 137` to resolve the Windows/Samba
/// computer name — essential on direct PC-to-PC links where no DNS server exists.
pub async fn resolve_netbios_name(ip: Ipv4Addr, req_timeout: Duration) -> Option<String> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let target = SocketAddrV4::new(ip, NETBIOS_NS_PORT);
    let query = build_nbstat_query();
    sock.send_to(&query, target).await.ok()?;

    let mut buf = [0u8; 1024];
    let (len, _) = timeout(req_timeout, sock.recv_from(&mut buf)).await.ok()?.ok()?;
    parse_nbstat_response(&buf[..len])
}

fn build_nbstat_query() -> [u8; 50] {
    let mut pkt = [0u8; 50];
    // Transaction ID
    pkt[0] = 0x47;
    pkt[1] = 0x56;
    // Flags: 0x0000, QDCOUNT: 1
    pkt[5] = 0x01;
    // Encoded wildcard name `*` followed by 15 null bytes (length = 32)
    pkt[12] = 0x20;
    pkt[13] = 0x43; // 'C'
    pkt[14] = 0x4B; // 'K'
    for byte in &mut pkt[15..45] {
        *byte = 0x41; // 'A'
    }
    pkt[45] = 0x00;
    // QTYPE = NBSTAT (0x0021), QCLASS = IN (0x0001)
    pkt[46] = 0x00;
    pkt[47] = 0x21;
    pkt[48] = 0x00;
    pkt[49] = 0x01;
    pkt
}

/// Extract the unique workstation/server NetBIOS name (suffix `0x00` or `0x20`, non-group)
/// from an NBSTAT UDP response packet.
pub fn parse_nbstat_response(pkt: &[u8]) -> Option<String> {
    // Skip 12-byte header, then encoded name in answer section
    if pkt.len() < 57 {
        return None;
    }
    let mut pos = 12;
    while pos < pkt.len() && pkt[pos] != 0 {
        let len = pkt[pos];
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len as usize;
    }
    if pos < pkt.len() && pkt[pos] == 0 {
        pos += 1;
    }
    // TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2) + NUM_NAMES (1)
    pos += 10;
    if pos >= pkt.len() {
        return None;
    }
    let num_names = pkt[pos] as usize;
    pos += 1;

    let mut fallback: Option<String> = None;
    for _ in 0..num_names {
        if pos + 18 > pkt.len() {
            break;
        }
        let name_bytes = &pkt[pos..pos + 15];
        let suffix = pkt[pos + 15];
        let flags = u16::from_be_bytes([pkt[pos + 16], pkt[pos + 17]]);
        let is_group = (flags & 0x8000) != 0;
        pos += 18;

        if !is_group {
            let name = String::from_utf8_lossy(name_bytes).trim().to_string();
            if !name.is_empty() {
                if suffix == 0x20 {
                    // File Server Service name — strongest indicator of SMB host
                    return Some(name);
                }
                if suffix == 0x00 && fallback.is_none() {
                    fallback = Some(name);
                }
            }
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_blindly_scans_link_local_subnet() {
        let hosts = enumerate_subnet_hosts(
            Ipv4Addr::new(169, 254, 45, 12),
            Ipv4Addr::new(255, 255, 0, 0),
            512,
        );
        assert!(hosts.is_empty());
    }

    #[test]
    fn enumerates_slash24_skipping_network_self_and_broadcast() {
        let hosts = enumerate_subnet_hosts(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 0),
            512,
        );
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 255)));
        assert!(hosts.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(hosts.contains(&Ipv4Addr::new(192, 168, 1, 254)));
    }

    #[test]
    fn parses_windows_arp_and_filters_noise() {
        let sample = "\
Interface: 192.168.1.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.42          11-22-33-44-55-66     dynamic
  169.254.12.7          aa-11-22-33-44-55     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
";
        let ips = parse_windows_arp(sample);
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 42),
                Ipv4Addr::new(169, 254, 12, 7),
            ]
        );
    }

    #[test]
    fn parses_linux_arp() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.20     0x1         0x2         de:ad:be:ef:00:01     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
";
        assert_eq!(parse_linux_arp(sample), vec![Ipv4Addr::new(192, 168, 1, 20)]);
    }

    #[test]
    fn parses_ws_discovery_xml_hostname() {
        let xml = r#"<soap:Envelope><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsd:XAddrs>http://DELL-INSPIRON:5357/abc http://192.168.1.42:5357/abc</wsd:XAddrs></wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>"#;
        assert_eq!(parse_ws_discovery_hostname(xml).as_deref(), Some("DELL-INSPIRON"));
    }

    #[test]
    fn builds_and_parses_mdns_response() {
        let query = build_mdns_ptr_query("_smb._tcp.local");
        assert!(query.len() > 20);
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);

        // Minimal synthetic mDNS response: PTR + SRV + A for SAMBA-NAS
        let mut pkt = vec![
            0x00, 0x00, 0x84, 0x00, // response flags
            0x00, 0x00, 0x00, 0x03, // 0 Q, 3 Answers
            0x00, 0x00, 0x00, 0x00,
        ];
        // RR1: PTR _smb._tcp.local -> SAMBA-NAS._smb._tcp.local
        let ptr_owner = b"\x04_smb\x04_tcp\x05local\x00";
        let instance = b"\x09SAMBA-NAS\x04_smb\x04_tcp\x05local\x00";
        pkt.extend_from_slice(ptr_owner);
        pkt.extend_from_slice(&[0x00, 12, 0x00, 0x01, 0, 0, 0, 120]);
        pkt.extend_from_slice(&(instance.len() as u16).to_be_bytes());
        pkt.extend_from_slice(instance);

        // RR2: SRV SAMBA-NAS._smb._tcp.local -> samba-nas.local:445
        let target = b"\x09samba-nas\x05local\x00";
        pkt.extend_from_slice(instance);
        pkt.extend_from_slice(&[0x00, 33, 0x00, 0x01, 0, 0, 0, 120]);
        pkt.extend_from_slice(&((6 + target.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0, 0x01, 0xBD]);
        pkt.extend_from_slice(target);

        // RR3: A samba-nas.local -> 192.168.1.50
        pkt.extend_from_slice(target);
        pkt.extend_from_slice(&[0x00, 1, 0x00, 0x01, 0, 0, 0, 120, 0x00, 0x04]);
        pkt.extend_from_slice(&[192, 168, 1, 50]);

        let parsed = parse_mdns_smb_response(&pkt);
        assert_eq!(parsed, vec![(Ipv4Addr::new(192, 168, 1, 50), Some("SAMBA-NAS".into()))]);
    }

    #[test]
    fn merges_discovered_servers() {
        let mut s1 = DiscoveredServer::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            None,
            DiscoverySource::SubnetProbe,
            true,
        );
        let s2 = DiscoveredServer::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            Some("DELL-INSPIRON".into()),
            DiscoverySource::WsDiscovery,
            true,
        );
        s1.merge(s2);
        assert_eq!(s1.display_name(), "DELL-INSPIRON");
        assert!(s1.sources.contains(&DiscoverySource::SubnetProbe));
        assert!(s1.sources.contains(&DiscoverySource::WsDiscovery));
    }

    #[test]
    fn parses_nbstat_file_server_name() {
        let mut pkt = vec![0u8; 12];
        // Encoded name terminator
        pkt.push(0x00);
        // TYPE, CLASS, TTL, RDLENGTH
        pkt.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 0, 0, 37]);
        // NUM_NAMES = 2
        pkt.push(2);
        // Entry 1: WORKGROUP (group flag 0x8000)
        pkt.extend_from_slice(b"WORKGROUP      ");
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x80, 0x00]);
        // Entry 2: LAPTOP-ROG (file server 0x20, unique)
        pkt.extend_from_slice(b"LAPTOP-ROG     ");
        pkt.push(0x20);
        pkt.extend_from_slice(&[0x04, 0x00]);

        assert_eq!(parse_nbstat_response(&pkt).as_deref(), Some("LAPTOP-ROG"));
    }
}
