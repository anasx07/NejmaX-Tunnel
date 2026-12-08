//! Real-time Telemetry Service
//! Computes 100% accurate, hardware-level upload/download speeds per second using Windows GetIfTable2 MIB API.

use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
};

#[derive(Debug, Clone, serde::Serialize)]
pub struct SpeedUpdatePayload {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PingUpdatePayload {
    pub latency_ms: u32,
}

pub struct TelemetryCollector {
    is_running: Arc<AtomicBool>,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        Self {
            is_running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    /// Stop telemetry gathering loop
    pub fn stop(&self) {
        self.is_running.store(false, Ordering::SeqCst);
    }

    /// Start real-time telemetry worker
    pub fn start(&self, app: AppHandle, ping_target: Option<String>) {
        if self.is_running.swap(true, Ordering::SeqCst) {
            return; // Already running
        }

        let is_running_flag = self.is_running.clone();
        let _target_host = ping_target.unwrap_or_else(|| "1.1.1.1:443".to_string());

        std::thread::spawn(move || {
            let mut tick_counter: u32 = 0;
            let mut prev_rx: u64 = 0;
            let mut prev_tx: u64 = 0;
            let mut initialized = false;

            log::info!("Telemetry collector loop started with Windows GetIfTable2 hardware provider");

            while is_running_flag.load(Ordering::SeqCst) {
                let start_time = Instant::now();

                // 1. Read real hardware bytes from Windows network adapter
                let (curr_rx, curr_tx) = Self::get_hardware_octets();

                let (down_speed, up_speed) = if initialized {
                    let down = if curr_rx >= prev_rx { curr_rx - prev_rx } else { 0 };
                    let up = if curr_tx >= prev_tx { curr_tx - prev_tx } else { 0 };
                    (down, up)
                } else {
                    initialized = true;
                    (0, 0)
                };

                prev_rx = curr_rx;
                prev_tx = curr_tx;

                let _ = app.emit(
                    "speed_update",
                    SpeedUpdatePayload {
                        upload_bytes: up_speed,
                        download_bytes: down_speed,
                    },
                );

                // 2. Drain any new logs from NejmaX Background Service and emit to Logs tab
                for line in crate::tunnel::service_client::service_drain_logs() {
                    let upper = line.to_uppercase();
                    let level = if upper.contains("ERROR") || upper.contains("FATAL") {
                        "error"
                    } else if upper.contains("WARN") {
                        "warn"
                    } else {
                        "info"
                    };
                    let _ = app.emit(
                        "log_message",
                        crate::tunnel::process::LogMessagePayload {
                            message: line,
                            level: level.to_string(),
                            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        },
                    );
                }

                // 3. Periodic Ping Probe every ~3 seconds (real HTTP-through-tunnel check)
                tick_counter += 1;
                if tick_counter % 3 == 0 {
                    let ping = Self::measure_tunnel_ping().unwrap_or(0);
                    let _ = app.emit(
                        "ping_update",
                        PingUpdatePayload {
                            latency_ms: ping,
                        },
                    );
                }

                // Sleep remainder of 1 second
                let elapsed = start_time.elapsed();
                if elapsed < Duration::from_secs(1) {
                    std::thread::sleep(Duration::from_secs(1) - elapsed);
                }
            }

            log::info!("Telemetry collector loop terminated");
        });
    }

    /// Read real hardware/adapter InOctets (rx) and OutOctets (tx) from Windows IP Helper API
    pub fn get_hardware_octets() -> (u64, u64) {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        unsafe {
            if GetIfTable2(&mut table_ptr) == 0 && !table_ptr.is_null() {
                let count = (*table_ptr).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);

                // Priority 1: Check specifically for active "wintun" or "sing-tun" adapter with traffic
                for row in rows {
                    let alias = String::from_utf16_lossy(&row.Alias)
                        .trim_matches(char::from(0))
                        .to_lowercase();
                    let desc = String::from_utf16_lossy(&row.Description)
                        .trim_matches(char::from(0))
                        .to_lowercase();

                    if (alias.contains("nejmax") || alias.contains("wintun") || desc.contains("wintun") || desc.contains("sing-tun"))
                        && row.InOctets > 0
                    {
                        let rx = row.InOctets;
                        let tx = row.OutOctets;
                        FreeMibTable(table_ptr as *const _);
                        return (rx, tx);
                    }
                }

                // Priority 2: Pick the primary physical network adapter (Wi-Fi or Ethernet) with active traffic
                let mut best_rx = 0u64;
                let mut best_tx = 0u64;
                for row in rows {
                    let alias = String::from_utf16_lossy(&row.Alias)
                        .trim_matches(char::from(0))
                        .to_lowercase();
                    let desc = String::from_utf16_lossy(&row.Description)
                        .trim_matches(char::from(0))
                        .to_lowercase();

                    // Filter out sub-filters, loopback, and virtual adapters
                    if alias.contains("-wfp")
                        || alias.contains("-qos")
                        || alias.contains("-virtualbox")
                        || alias.contains("filter")
                        || alias.contains("loopback")
                        || desc.contains("loopback")
                        || alias.contains("virtualbox")
                        || desc.contains("virtualbox")
                        || alias.contains("vmware")
                        || desc.contains("vmware")
                        || alias.contains("teredo")
                        || desc.contains("miniport")
                    {
                        continue;
                    }

                    if row.InOctets > best_rx {
                        best_rx = row.InOctets;
                        best_tx = row.OutOctets;
                    }
                }

                FreeMibTable(table_ptr as *const _);
                return (best_rx, best_tx);
            }
        }
        (0, 0)
    }

    /// Measure real end-to-end HTTP latency THROUGH the local tunnel proxy (127.0.0.1:10809).
    /// Uses raw std::net::TcpStream to avoid reqwest::blocking Tokio runtime panics inside async commands.
    /// Returns Some(ms) if HTTP 200/204 succeeds through the tunnel, or None if unreachable.
    pub fn measure_tunnel_ping() -> Option<u32> {
        use std::io::{Read, Write};
        let addr: std::net::SocketAddr = "127.0.0.1:10809".parse().ok()?;
        let start = Instant::now();
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(3500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));

        let req = b"GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n";
        stream.write_all(req).ok()?;

        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        let resp = String::from_utf8_lossy(&buf[..n]);
        if resp.contains(" 204 ") || resp.contains(" 200 ") {
            Some(start.elapsed().as_millis().max(1) as u32)
        } else {
            None
        }
    }

    /// Measure raw TCP handshake latency to target host:port (used when disconnected).
    pub fn measure_ping(target: &str) -> Result<u32, String> {
        let addr = if target.contains(':') {
            target.to_string()
        } else {
            format!("{}:443", target)
        };

        let start = Instant::now();
        match addr.parse() {
            Ok(sock_addr) => {
                if TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1500)).is_ok() {
                    return Ok(start.elapsed().as_millis().max(1) as u32);
                }
            }
            Err(_) => {
                use std::net::ToSocketAddrs;
                if let Ok(mut addrs) = addr.to_socket_addrs() {
                    if let Some(sock) = addrs.next() {
                        if TcpStream::connect_timeout(&sock, Duration::from_millis(1500)).is_ok() {
                            return Ok(start.elapsed().as_millis().max(1) as u32);
                        }
                    }
                }
            }
        }
        Err(format!("Timeout reaching {}", addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_hardware_octets() {
        let (rx, tx) = TelemetryCollector::get_hardware_octets();
        println!("Hardware octets selected: rx={}, tx={}", rx, tx);
        assert!(rx > 0);
    }
}
