pub mod kill_switch;
pub mod process;
pub mod service_client;
pub mod system_proxy;
pub mod telemetry;
pub mod wintun;

use std::sync::Arc;
use parking_lot::RwLock;
use tauri::{AppHandle, Emitter};

pub use kill_switch::KillSwitchManager;
pub use process::CoreProcessManager;
pub use system_proxy::SystemProxyManager;
pub use telemetry::TelemetryCollector;
pub use wintun::WintunManager;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    Proxy,
    Tun,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

pub struct TunnelController {
    state: Arc<RwLock<TunnelState>>,
    mode: Arc<RwLock<TunnelMode>>,
    kill_switch_enabled: Arc<RwLock<bool>>,
    proxy_manager: Arc<RwLock<SystemProxyManager>>,
    wintun_manager: Arc<WintunManager>,
    kill_switch: Arc<RwLock<KillSwitchManager>>,
    process_manager: Arc<RwLock<CoreProcessManager>>,
    telemetry: Arc<TelemetryCollector>,
    cancel_requested: Arc<std::sync::atomic::AtomicBool>,
}

impl TunnelController {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(TunnelState::Disconnected)),
            mode: Arc::new(RwLock::new(TunnelMode::Tun)),
            kill_switch_enabled: Arc::new(RwLock::new(false)),
            proxy_manager: Arc::new(RwLock::new(SystemProxyManager::new())),
            wintun_manager: Arc::new(WintunManager::new()),
            kill_switch: Arc::new(RwLock::new(KillSwitchManager::new())),
            process_manager: Arc::new(RwLock::new(CoreProcessManager::new())),
            telemetry: Arc::new(TelemetryCollector::new()),
            cancel_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn get_state(&self) -> TunnelState {
        self.state.read().clone()
    }

    pub fn get_mode(&self) -> TunnelMode {
        *self.mode.read()
    }

    pub fn set_mode(&self, mode: TunnelMode) {
        *self.mode.write() = mode;
    }

    pub fn is_kill_switch_enabled(&self) -> bool {
        *self.kill_switch_enabled.read()
    }

    pub fn set_kill_switch(&self, enabled: bool) -> Result<bool, String> {
        *self.kill_switch_enabled.write() = enabled;
        if enabled {
            if *self.state.read() == TunnelState::Connected {
                // Engage rules
                self.kill_switch.write().enable(None, None)?;
            }
        } else {
            self.kill_switch.write().disable()?;
        }
        Ok(enabled)
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.process_manager.read().get_logs()
    }

    /// Connect to tunnel using profile configuration
    pub fn connect(
        &self,
        app: AppHandle,
        server_ip: Option<&str>,
        server_port: Option<u16>,
        config_json: &str,
        use_xray: bool,
    ) -> Result<(), String> {
        // Reset cancellation flag & update state to connecting
        self.cancel_requested.store(false, std::sync::atomic::Ordering::SeqCst);
        *self.state.write() = TunnelState::Connecting;
        let _ = app.emit(
            "tunnel_state",
            serde_json::json!({ "state": "connecting" }),
        );

        let current_mode = *self.mode.read();

        // 1. If TUN mode, check privileges OR background service
        let use_service = !WintunManager::is_elevated() && service_client::is_service_available();
        if current_mode == TunnelMode::Tun && !WintunManager::is_elevated() && !use_service {
            let err = "TUN mode requires Administrator privileges or NejmaX Background Service. Click 'Enable No-Admin TUN' in the header.".to_string();
            *self.state.write() = TunnelState::Error(err.clone());
            let _ = app.emit(
                "tunnel_state",
                serde_json::json!({ "state": "error", "details": err }),
            );
            return Err(err);
        }

        // 2. Start Core Process (via Background Service if non-admin, else direct)
        if use_service {
            if let Err(e) = service_client::service_start(config_json, use_xray) {
                *self.state.write() = TunnelState::Error(e.clone());
                let _ = app.emit(
                    "tunnel_state",
                    serde_json::json!({ "state": "error", "details": e }),
                );
                return Err(e);
            }
        } else if let Err(e) = self.process_manager.write().start(app.clone(), config_json, use_xray) {
            *self.state.write() = TunnelState::Error(e.clone());
            let _ = app.emit(
                "tunnel_state",
                serde_json::json!({ "state": "error", "details": e }),
            );
            return Err(e);
        }

        // 3. Apply Network Mode
        match current_mode {
            TunnelMode::Proxy => {
                // Enable Windows WinINET proxy on 127.0.0.1:10809 (HTTP)
                if let Err(e) = self.proxy_manager.write().enable_proxy("127.0.0.1:10809") {
                    log::error!("Failed to set Windows system proxy: {}", e);
                }
            }
            TunnelMode::Tun => {
                // Ensure Windows system proxy is cleanly disabled so traffic routes via Wintun adapter
                let _ = self.proxy_manager.write().disable_proxy();
                log::info!("Wintun TUN mode active via sing-box kernel adapter (gVisor stack)");
            }
        }

        // 4. Kill Switch activation if user enabled it
        if *self.kill_switch_enabled.read() {
            if use_service {
                let _ = service_client::service_kill_switch(true, server_ip, server_port);
            } else {
                let _ = self.kill_switch.write().enable(server_ip, server_port);
            }
        }

        // 2.5. Verify core process stayed alive & actually passes traffic through the tunnel
        for _ in 0..12 {
            if self.cancel_requested.load(std::sync::atomic::Ordering::SeqCst) {
                if use_service {
                    let _ = service_client::service_stop();
                } else {
                    let _ = self.process_manager.write().stop(Some(&app));
                }
                let _ = self.proxy_manager.write().disable_proxy();
                let _ = self.kill_switch.write().disable();
                *self.state.write() = TunnelState::Disconnected;
                let _ = app.emit("tunnel_state", serde_json::json!({ "state": "disconnected" }));
                return Err("Connection cancelled by user".to_string());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let core_alive = if use_service {
            service_client::service_is_running()
        } else {
            self.process_manager.read().is_running()
        };
        if !core_alive {
            let err = "Core process exited immediately. Check your config or Logs tab.".to_string();
            let _ = self.proxy_manager.write().disable_proxy();
            let _ = self.kill_switch.write().disable();
            *self.state.write() = TunnelState::Error(err.clone());
            let _ = app.emit(
                "tunnel_state",
                serde_json::json!({ "state": "error", "details": err }),
            );
            return Err(err);
        }

        // Verify real HTTP connectivity through the tunnel (up to 2 attempts)
        let mut verified = false;
        for _ in 0..2 {
            if self.cancel_requested.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            if TelemetryCollector::measure_tunnel_ping().is_some() {
                verified = true;
                break;
            }
            for _ in 0..10 {
                if self.cancel_requested.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }

        if self.cancel_requested.load(std::sync::atomic::Ordering::SeqCst) {
            if use_service {
                let _ = service_client::service_stop();
            } else {
                let _ = self.process_manager.write().stop(Some(&app));
            }
            let _ = self.proxy_manager.write().disable_proxy();
            let _ = self.kill_switch.write().disable();
            *self.state.write() = TunnelState::Disconnected;
            let _ = app.emit("tunnel_state", serde_json::json!({ "state": "disconnected" }));
            return Err("Connection cancelled by user".to_string());
        }

        if !verified {
            let err = "Tunnel started but failed connectivity check (no internet through tunnel). Check UUID/SNI/Server.".to_string();
            if use_service {
                let _ = service_client::service_stop();
            } else {
                let _ = self.process_manager.write().stop(Some(&app));
            }
            let _ = self.proxy_manager.write().disable_proxy();
            let _ = self.kill_switch.write().disable();
            *self.state.write() = TunnelState::Error(err.clone());
            let _ = app.emit(
                "tunnel_state",
                serde_json::json!({ "state": "error", "details": err }),
            );
            return Err(err);
        }

        // 5. Start Telemetry
        let ping_target = server_ip.map(|ip| format!("{}:{}", ip, server_port.unwrap_or(443)));
        self.telemetry.start(app.clone(), ping_target);

        // Update state to connected
        *self.state.write() = TunnelState::Connected;
        let _ = app.emit(
            "tunnel_state",
            serde_json::json!({ "state": "connected" }),
        );

        Ok(())
    }

    /// Disconnect tunnel and restore network settings cleanly
    pub fn disconnect(&self, app: AppHandle) -> Result<(), String> {
        self.cancel_requested.store(true, std::sync::atomic::Ordering::SeqCst);
        self.telemetry.stop();

        // Stop core process (direct + background service if running)
        let _ = self.process_manager.write().stop(Some(&app));
        if service_client::is_service_available() {
            let _ = service_client::service_stop();
            let _ = service_client::service_kill_switch(false, None, None);
        }

        // Restore WinINET Proxy
        let _ = self.proxy_manager.write().disable_proxy();

        // Reset Wintun adapter if in TUN mode
        if *self.mode.read() == TunnelMode::Tun {
            self.wintun_manager.reset_tun_adapter();
        }

        // Remove Kill Switch rules
        let _ = self.kill_switch.write().disable();

        *self.state.write() = TunnelState::Disconnected;
        let _ = app.emit(
            "tunnel_state",
            serde_json::json!({ "state": "disconnected" }),
        );

        Ok(())
    }

    /// Clean up all system proxy settings, firewall rules, and core processes on app exit
    pub fn cleanup(&self) {
        log::info!("Executing emergency/clean exit shutdown of tunnel subsystems...");
        self.cancel_requested.store(true, std::sync::atomic::Ordering::SeqCst);
        self.telemetry.stop();
        let _ = self.process_manager.write().stop(None);
        if service_client::is_service_available() {
            let _ = service_client::service_stop();
            let _ = service_client::service_kill_switch(false, None, None);
        }
        let _ = self.proxy_manager.write().disable_proxy();
        if *self.mode.read() == TunnelMode::Tun {
            self.wintun_manager.reset_tun_adapter();
        }
        let _ = self.kill_switch.write().disable();
        *self.state.write() = TunnelState::Disconnected;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_controller_initial_state() {
        let controller = TunnelController::new();
        assert_eq!(controller.get_state(), TunnelState::Disconnected);
        assert_eq!(controller.get_mode(), TunnelMode::Tun);
        assert!(!controller.is_kill_switch_enabled());
    }

    #[test]
    fn test_controller_mode_switch() {
        let controller = TunnelController::new();
        controller.set_mode(TunnelMode::Tun);
        assert_eq!(controller.get_mode(), TunnelMode::Tun);
        controller.set_mode(TunnelMode::Proxy);
        assert_eq!(controller.get_mode(), TunnelMode::Proxy);
    }

    #[test]
    fn test_kill_switch_toggle() {
        let controller = TunnelController::new();
        let res = controller.set_kill_switch(false);
        assert!(res.is_ok());
        assert!(!controller.is_kill_switch_enabled());
    }

    #[test]
    fn test_wintun_inbound_generation() {
        let mgr = WintunManager::new();
        let inbound = mgr.generate_singbox_tun_inbound();
        assert_eq!(inbound["type"], "tun");
        assert_eq!(inbound["interface_name"], "wintun-npv");
        assert_eq!(inbound["auto_route"], true);
        assert_eq!(inbound["stack"], "gvisor");
    }

    #[test]
    fn test_system_proxy_read() {
        let current = SystemProxyManager::get_current_proxy();
        assert!(current.is_ok());
    }

    #[test]
    fn test_telemetry_ping() {
        // Probe localhost (which will return quickly either dead or open)
        let latency = TelemetryCollector::measure_ping("127.0.0.1:80");
        if let Ok(ms) = latency {
            assert!(ms <= 5000);
        }
    }
}
