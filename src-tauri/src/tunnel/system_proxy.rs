//! Windows WinINET System Proxy Controller
//! Directly controls Windows system proxy via Registry and refreshes WinINET options.

use winreg::enums::*;
use winreg::RegKey;
use std::io;

const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const DEFAULT_BYPASS: &str = "<local>;localhost;127.*;10.*;172.16.*;192.168.*";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyConfig {
    pub enabled: bool,
    pub server: String,
    pub bypass: String,
}

pub struct SystemProxyManager {
    previous_state: Option<ProxyConfig>,
}

impl SystemProxyManager {
    pub fn new() -> Self {
        Self {
            previous_state: None,
        }
    }

    /// Read current Windows proxy settings
    pub fn get_current_proxy() -> io::Result<ProxyConfig> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey(INTERNET_SETTINGS_KEY)?;

        let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let server: String = key.get_value("ProxyServer").unwrap_or_default();
        let bypass: String = key.get_value("ProxyOverride").unwrap_or_else(|_| DEFAULT_BYPASS.to_string());

        Ok(ProxyConfig {
            enabled: enabled != 0,
            server,
            bypass,
        })
    }

    /// Enable system proxy pointing to host:port (e.g. 127.0.0.1:10809)
    pub fn enable_proxy(&mut self, server: &str) -> Result<(), String> {
        // Save previous settings if not already saved
        if self.previous_state.is_none() {
            if let Ok(current) = Self::get_current_proxy() {
                self.previous_state = Some(current);
            }
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_KEY)
            .map_err(|e| format!("Failed to open registry key: {}", e))?;

        key.set_value("ProxyEnable", &1u32)
            .map_err(|e| format!("Failed to set ProxyEnable: {}", e))?;
        key.set_value("ProxyServer", &server)
            .map_err(|e| format!("Failed to set ProxyServer: {}", e))?;
        key.set_value("ProxyOverride", &DEFAULT_BYPASS)
            .map_err(|e| format!("Failed to set ProxyOverride: {}", e))?;

        Self::refresh_wininet()?;
        log::info!("System proxy successfully enabled -> {}", server);
        Ok(())
    }

    /// Disable system proxy and restore previous settings or clean proxy
    pub fn disable_proxy(&mut self) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_KEY)
            .map_err(|e| format!("Failed to open registry key: {}", e))?;

        key.set_value("ProxyEnable", &0u32)
            .map_err(|e| format!("Failed to set ProxyEnable to 0: {}", e))?;

        if let Some(prev) = self.previous_state.take() {
            if !prev.server.is_empty() {
                let _ = key.set_value("ProxyServer", &prev.server);
            }
            if !prev.bypass.is_empty() {
                let _ = key.set_value("ProxyOverride", &prev.bypass);
            }
            if prev.enabled {
                let _ = key.set_value("ProxyEnable", &1u32);
            }
        }

        Self::refresh_wininet()?;
        log::info!("System proxy disabled and refreshed");
        Ok(())
    }

    /// Tell WinINET subsystem that settings have changed and refresh all open sessions
    fn refresh_wininet() -> Result<(), String> {
        unsafe {
            let res1 = windows_sys::Win32::Networking::WinInet::InternetSetOptionW(
                core::ptr::null_mut(),
                windows_sys::Win32::Networking::WinInet::INTERNET_OPTION_SETTINGS_CHANGED,
                core::ptr::null_mut(),
                0,
            );
            let res2 = windows_sys::Win32::Networking::WinInet::InternetSetOptionW(
                core::ptr::null_mut(),
                windows_sys::Win32::Networking::WinInet::INTERNET_OPTION_REFRESH,
                core::ptr::null_mut(),
                0,
            );
            if res1 == 0 || res2 == 0 {
                log::warn!("WinINET InternetSetOptionW returned non-zero error, but registry updated");
            }
        }
        Ok(())
    }
}

impl Drop for SystemProxyManager {
    fn drop(&mut self) {
        let _ = self.disable_proxy();
    }
}
