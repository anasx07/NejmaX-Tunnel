//! Windows Firewall Kill Switch
//! Blocks all non-tunnel traffic when enabled to prevent DNS and IP leaks.

use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const RULE_PREFIX: &str = "NPV_TUNNEL_KILLSWITCH_";

pub struct KillSwitchManager {
    is_active: bool,
    server_ip: Option<String>,
    server_port: Option<u16>,
}

impl KillSwitchManager {
    pub fn new() -> Self {
        Self {
            is_active: false,
            server_ip: None,
            server_port: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.is_active
    }

    /// Engage the Windows Firewall Kill Switch
    pub fn enable(&mut self, server_ip: Option<&str>, server_port: Option<u16>) -> Result<(), String> {
        self.server_ip = server_ip.map(|s| s.to_string());
        self.server_port = server_port;

        // Clean any existing rules first to avoid duplicates
        self.cleanup_firewall_rules();

        log::info!("Engaging Kill Switch for server: {:?}:{:?}", server_ip, server_port);

        // 1. Allow local loopback traffic (essential for local proxy and internal IPC)
        Self::run_netsh(&[
            "advfirewall", "firewall", "add", "rule",
            &format!("name={}ALLOW_LOOPBACK", RULE_PREFIX),
            "dir=out",
            "action=allow",
            "remoteip=127.0.0.1,::1",
            "enable=yes",
        ])?;

        // 2. Allow local LAN traffic (printer, router, gateway)
        Self::run_netsh(&[
            "advfirewall", "firewall", "add", "rule",
            &format!("name={}ALLOW_LAN", RULE_PREFIX),
            "dir=out",
            "action=allow",
            "remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16",
            "enable=yes",
        ])?;

        // 3. Allow DHCP / DNS broadcasts to gateway
        Self::run_netsh(&[
            "advfirewall", "firewall", "add", "rule",
            &format!("name={}ALLOW_DHCP", RULE_PREFIX),
            "dir=out",
            "action=allow",
            "protocol=UDP",
            "remoteport=67,68,53",
            "enable=yes",
        ])?;

        // 4. Allow VPN Server endpoint specifically (resolve hostname if needed)
        if let Some(target) = server_ip {
            let ip_resolved = if target.parse::<std::net::IpAddr>().is_ok() {
                Some(target.to_string())
            } else {
                use std::net::ToSocketAddrs;
                let addr_str = format!("{}:{}", target, server_port.unwrap_or(443));
                addr_str
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next())
                    .map(|sa| sa.ip().to_string())
            };

            if let Some(ip) = ip_resolved {
                let port_str = server_port.map(|p| p.to_string()).unwrap_or_else(|| "443".to_string());
                Self::run_netsh(&[
                    "advfirewall", "firewall", "add", "rule",
                    &format!("name={}ALLOW_VPN", RULE_PREFIX),
                    "dir=out",
                    "action=allow",
                    &format!("remoteip={}", ip),
                    &format!("remoteport={}", port_str),
                    "enable=yes",
                ])?;
            }
        }

        // 5. Block all remaining outbound IPv4 & IPv6 traffic
        Self::run_netsh(&[
            "advfirewall", "firewall", "add", "rule",
            &format!("name={}BLOCK_ALL", RULE_PREFIX),
            "dir=out",
            "action=block",
            "enable=yes",
        ])?;

        self.is_active = true;
        log::info!("Kill Switch engaged successfully");
        Ok(())
    }

    /// Disengage the Kill Switch and remove all rules
    pub fn disable(&mut self) -> Result<(), String> {
        self.cleanup_firewall_rules();
        self.is_active = false;
        log::info!("Kill Switch disengaged");
        Ok(())
    }

    fn cleanup_firewall_rules(&self) {
        let rules = [
            format!("{}BLOCK_ALL", RULE_PREFIX),
            format!("{}ALLOW_VPN", RULE_PREFIX),
            format!("{}ALLOW_DHCP", RULE_PREFIX),
            format!("{}ALLOW_LAN", RULE_PREFIX),
            format!("{}ALLOW_LOOPBACK", RULE_PREFIX),
        ];

        for rule in &rules {
            let _ = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule)])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    fn run_netsh(args: &[&str]) -> Result<(), String> {
        let output = Command::new("netsh")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to run netsh: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            log::warn!("netsh warning: {} (stdout: {})", err, String::from_utf8_lossy(&output.stdout));
        }
        Ok(())
    }
}

impl Drop for KillSwitchManager {
    fn drop(&mut self) {
        if self.is_active {
            let _ = self.disable();
        }
    }
}
