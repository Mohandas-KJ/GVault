//! LAN SMB server discovery types and orchestration.

pub mod scanner;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

pub const SMB_PORT: u16 = 445;

/// Mechanism through which a server was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySource {
    WsDiscovery,
    Mdns,
    NeighborCache,
    SubnetProbe,
    NetBios,
    Manual,
}

impl DiscoverySource {
    pub fn label(self) -> &'static str {
        match self {
            Self::WsDiscovery => "WS-Discovery",
            Self::Mdns => "mDNS",
            Self::NeighborCache => "ARP",
            Self::SubnetProbe => "TCP:445",
            Self::NetBios => "NetBIOS",
            Self::Manual => "Manual",
        }
    }
}

/// Discovered SMB server entry with merged evidence across discovery mechanisms.
#[derive(Debug, Clone)]
pub struct DiscoveredServer {
    pub hostname: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
    pub sources: BTreeSet<DiscoverySource>,
    pub is_link_local: bool,
    pub smb_verified: bool,
    pub first_seen: Instant,
}

impl DiscoveredServer {
    pub fn new(ip: IpAddr, hostname: Option<String>, source: DiscoverySource, smb_verified: bool) -> Self {
        let mut sources = BTreeSet::new();
        sources.insert(source);
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        Self {
            hostname: hostname.map(|h| h.trim_end_matches('.').to_string()).filter(|h| !h.is_empty()),
            ip,
            port: SMB_PORT,
            sources,
            is_link_local,
            smb_verified,
            first_seen: Instant::now(),
        }
    }

    /// Best human-readable identifier (hostname when resolved, else IP).
    pub fn display_name(&self) -> String {
        self.hostname
            .clone()
            .unwrap_or_else(|| self.ip.to_string())
    }

    /// Target host string to use in UNC paths (`\\HOST\Share`).
    pub fn connect_host(&self) -> String {
        self.hostname
            .clone()
            .unwrap_or_else(|| self.ip.to_string())
    }

    pub fn sources_summary(&self) -> String {
        self.sources
            .iter()
            .map(|s| s.label())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Merge newly discovered information about the same IP address.
    pub fn merge(&mut self, other: DiscoveredServer) {
        self.sources.extend(other.sources);
        self.smb_verified |= other.smb_verified;
        if let Some(new_host) = other.hostname {
            let replace = match &self.hostname {
                None => true,
                Some(existing) => {
                    // Prefer real hostnames over raw IP strings or `.local` duplicates.
                    existing == &self.ip.to_string()
                        || (existing.ends_with(".local") && !new_host.ends_with(".local"))
                }
            };
            if replace {
                self.hostname = Some(new_host);
            }
        }
    }
}

/// Real-time events emitted by the discovery engine.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    Status(String),
    Found(DiscoveredServer),
}
