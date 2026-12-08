//! Windows Wintun Kernel Driver & TUN Mode Orchestrator
//! Integrates kernel TUN adapter routing for full-system VPN tunneling.

use std::os::windows::process::CommandExt;
use std::process::Command;
use serde_json::{json, Value};

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub struct WintunManager {
    interface_name: String,
    inet4_address: String,
}

impl WintunManager {
    pub fn new() -> Self {
        Self {
            interface_name: "wintun-npv".to_string(),
            inet4_address: "172.19.0.1/30".to_string(),
        }
    }

    /// Check if current process has Administrator privileges (required for TUN / Wintun)
    pub fn is_elevated() -> bool {
        let output = Command::new("net")
            .arg("session")
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        match output {
            Ok(out) => out.status.success(),
            Err(_) => false,
        }
    }

    /// Generate Sing-box TUN inbound JSON block with automatic routing & gVisor stack
    pub fn generate_singbox_tun_inbound(&self) -> Value {
        json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": self.interface_name,
            "address": [self.inet4_address],
            "auto_route": true,
            "strict_route": true,
            "stack": "gvisor",
            "mtu": 1500
        })
    }

    /// Generate Sing-box System Proxy inbound JSON block (HTTP + SOCKS5)
    pub fn generate_singbox_proxy_inbounds(http_port: u16, socks_port: u16) -> Vec<Value> {
        vec![
            json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": http_port
            }),
            json!({
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port
            })
        ]
    }

    /// Reset any lingering routes on TUN adapter
    pub fn reset_tun_adapter(&self) {
        let _ = Command::new("netsh")
            .args(["interface", "ip", "set", "address", &format!("name=\"{}\"", self.interface_name), "source=dhcp"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}
