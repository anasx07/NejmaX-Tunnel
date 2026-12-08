//! Sing-box & Xray Core Process Lifecycle Manager
//! Spawns, monitors, and streams stdout/stderr logs from the tunneling core.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use parking_lot::Mutex;
use tauri::{AppHandle, Emitter};

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct LogMessagePayload {
    pub message: String,
    pub level: String,
    pub timestamp: String,
}

pub struct CoreProcessManager {
    child_process: Arc<Mutex<Option<Child>>>,
    is_running: Arc<AtomicBool>,
    log_buffer: Arc<Mutex<Vec<String>>>,
    temp_config_path: Option<PathBuf>,
}

impl CoreProcessManager {
    pub fn new() -> Self {
        Self {
            child_process: Arc::new(Mutex::new(None)),
            is_running: Arc::new(AtomicBool::new(false)),
            log_buffer: Arc::new(Mutex::new(Vec::new())),
            temp_config_path: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.log_buffer.lock().clone()
    }

    /// Strip ANSI escape sequences (e.g. \x1b[36m) and detect log level from core output.
    fn clean_core_line(raw: &str) -> (String, &'static str) {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    while let Some(&nc) = chars.peek() {
                        chars.next();
                        if nc.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
            } else {
                out.push(c);
            }
        }
        let upper = out.to_uppercase();
        let level = if upper.contains("ERROR") || upper.contains("FATAL") || upper.contains("PANIC") {
            "error"
        } else if upper.contains("WARN") {
            "warn"
        } else {
            "info"
        };
        (out.trim().to_string(), level)
    }

    /// Add a log entry and keep up to 500 lines in history
    pub fn append_log(&self, app: Option<&AppHandle>, level: &str, msg: &str) {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let formatted = format!("[{}] [{}] {}", timestamp, level.to_uppercase(), msg);

        {
            let mut logs = self.log_buffer.lock();
            if logs.len() >= 500 {
                logs.remove(0);
            }
            logs.push(formatted.clone());
        }

        if let Some(app_handle) = app {
            let _ = app_handle.emit(
                "log_message",
                LogMessagePayload {
                    message: msg.to_string(),
                    level: level.to_string(),
                    timestamp,
                },
            );
        }
    }

    /// Locate sing-box or xray executable in common system or app paths
    pub fn find_core_binary(&self) -> Option<PathBuf> {
        let mut candidates = vec![
            // Current working directory or subdirs
            PathBuf::from("bin/sing-box.exe"),
            PathBuf::from("../bin/sing-box.exe"),
            PathBuf::from("sing-box.exe"),
            PathBuf::from("bin/xray.exe"),
            PathBuf::from("../bin/xray.exe"),
            PathBuf::from("xray.exe"),
        ];

        // Current executable directory (target/debug or release)
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join("bin").join("sing-box.exe"));
                candidates.push(parent.join("sing-box.exe"));
                candidates.push(parent.join("bin").join("xray.exe"));
                candidates.push(parent.join("xray.exe"));
            }
        }

        // Current dir
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("bin").join("sing-box.exe"));
            candidates.push(cwd.join("..").join("bin").join("sing-box.exe"));
            candidates.push(cwd.join("bin").join("xray.exe"));
            candidates.push(cwd.join("..").join("bin").join("xray.exe"));
        }

        // AppData
        if let Some(d) = dirs::data_dir() {
            candidates.push(d.join("pc_tunnel_app").join("bin").join("sing-box.exe"));
            candidates.push(d.join("pc_tunnel_app").join("bin").join("xray.exe"));
        }

        for path in &candidates {
            if path.exists() {
                return Some(path.clone());
            }
        }

        // Check system PATH
        if let Ok(path) = which::which("sing-box") {
            return Some(path);
        }
        if let Ok(path) = which::which("xray") {
            return Some(path);
        }

        None
    }

    /// Locate nejmax-core.exe specifically (used for IAM *6 VLESS-WS in System Proxy mode)
    pub fn find_nejmax_core_binary(&self) -> Option<PathBuf> {
        let mut candidates = vec![
            PathBuf::from("bin/nejmax-core.exe"),
            PathBuf::from("../bin/nejmax-core.exe"),
            PathBuf::from("nejmax-core.exe"),
        ];
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(parent) = exe_path.parent() {
                candidates.push(parent.join("bin").join("nejmax-core.exe"));
                candidates.push(parent.join("nejmax-core.exe"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("bin").join("nejmax-core.exe"));
            candidates.push(cwd.join("..").join("bin").join("nejmax-core.exe"));
        }
        for c in candidates {
            if c.exists() && c.is_file() {
                return Some(c);
            }
        }
        None
    }

    /// Locate xray.exe specifically (used for VLESS Reality profiles)
    pub fn find_xray_binary(&self) -> Option<PathBuf> {
        let mut candidates = vec![
            PathBuf::from("bin/xray.exe"),
            PathBuf::from("../bin/xray.exe"),
            PathBuf::from("xray.exe"),
        ];
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(parent) = exe_path.parent() {
                candidates.push(parent.join("bin").join("xray.exe"));
                candidates.push(parent.join("xray.exe"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("bin").join("xray.exe"));
            candidates.push(cwd.join("..").join("bin").join("xray.exe"));
        }
        if let Some(d) = dirs::desktop_dir() {
            candidates.push(d.join("pc_tunnel_app").join("bin").join("xray.exe"));
        }
        for c in candidates {
            if c.exists() && c.is_file() {
                return Some(c);
            }
        }
        which::which("xray").ok()
    }

    /// Start core process with provided JSON configuration string
    pub fn start(
        &mut self,
        app: AppHandle,
        config_json: &str,
        use_xray: bool,
    ) -> Result<(), String> {
        if self.is_running() {
            self.stop(Some(&app))?;
        }

        // Save config to temporary file
        let temp_dir = std::env::temp_dir();
        let config_file = temp_dir.join(format!("npv_core_config_{}.json", uuid::Uuid::new_v4()));
        fs::write(&config_file, config_json)
            .map_err(|e| format!("Failed to write runtime config: {}", e))?;
        self.temp_config_path = Some(config_file.clone());

        self.append_log(Some(&app), "info", "Starting tunnel core engine...");

        let is_nejmax_core_cfg = config_json.contains("\"http_port\"") && config_json.contains("\"socks_port\"");
        let core_path = if is_nejmax_core_cfg {
            self.find_nejmax_core_binary().or_else(|| self.find_core_binary())
        } else if use_xray {
            self.find_xray_binary().or_else(|| self.find_core_binary())
        } else {
            self.find_core_binary()
        };

        let mut child = if let Some(binary) = core_path {
            let binary_str = binary.to_string_lossy().to_string();
            self.append_log(Some(&app), "info", &format!("Executing core: {}", binary_str));

            let mut cmd = Command::new(&binary);
            if let Some(parent) = binary.parent() {
                cmd.current_dir(parent);
            }
            if binary_str.contains("sing-box") {
                cmd.args(["run", "-c", config_file.to_str().unwrap()]);
            } else {
                cmd.args(["run", "-c", config_file.to_str().unwrap()]);
            }

            cmd.creation_flags(CREATE_NO_WINDOW);
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());

            cmd.spawn().map_err(|e| format!("Failed to spawn {}: {}", binary_str, e))?
        } else {
            let err_msg = if use_xray {
                "xray.exe not found in bin/ or PATH. Cannot start Reality tunnel."
            } else {
                "sing-box.exe / xray.exe not found in bin/ or PATH. Cannot start tunnel."
            };
            self.append_log(Some(&app), "error", err_msg);
            return Err(err_msg.to_string());
        };

        // Pipe stdout
        if let Some(stdout) = child.stdout.take() {
            let app_clone = app.clone();
            let log_buf_clone = self.log_buffer.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for raw_line in reader.lines().flatten() {
                    let (line, level) = Self::clean_core_line(&raw_line);
                    if line.is_empty() {
                        continue;
                    }
                    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                    let formatted = format!("[{}] [CORE] {}", ts, line);
                    {
                        let mut logs = log_buf_clone.lock();
                        if logs.len() >= 500 {
                            logs.remove(0);
                        }
                        logs.push(formatted);
                    }
                    let _ = app_clone.emit(
                        "log_message",
                        LogMessagePayload {
                            message: line,
                            level: level.to_string(),
                            timestamp: ts,
                        },
                    );
                }
            });
        }

        // Pipe stderr
        if let Some(stderr) = child.stderr.take() {
            let app_clone = app.clone();
            let log_buf_clone = self.log_buffer.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for raw_line in reader.lines().flatten() {
                    let (line, level) = Self::clean_core_line(&raw_line);
                    if line.is_empty() {
                        continue;
                    }
                    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                    let formatted = format!("[{}] [CORE] {}", ts, line);
                    {
                        let mut logs = log_buf_clone.lock();
                        if logs.len() >= 500 {
                            logs.remove(0);
                        }
                        logs.push(formatted);
                    }
                    let _ = app_clone.emit(
                        "log_message",
                        LogMessagePayload {
                            message: line,
                            level: level.to_string(),
                            timestamp: ts,
                        },
                    );
                }
            });
        }

        *self.child_process.lock() = Some(child);
        self.is_running.store(true, Ordering::SeqCst);
        self.append_log(Some(&app), "info", "Tunnel process successfully initiated");

        // Spawn watchdog thread to detect unexpected termination
        let is_running_flag = self.is_running.clone();
        let child_arc = self.child_process.clone();
        let app_handle = app.clone();
        thread::spawn(move || {
            loop {
                thread::sleep(std::time::Duration::from_millis(500));
                if !is_running_flag.load(Ordering::SeqCst) {
                    break;
                }

                let mut lock = child_arc.lock();
                if let Some(child_ref) = lock.as_mut() {
                    match child_ref.try_wait() {
                        Ok(Some(status)) => {
                            is_running_flag.store(false, Ordering::SeqCst);
                            let _ = app_handle.emit(
                                "tunnel_state",
                                serde_json::json!({
                                    "state": "error",
                                    "details": format!("Core process exited with status: {}", status)
                                }),
                            );
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                } else {
                    break;
                }
            }
        });

        Ok(())
    }

    /// Stop the running core process and clean temp config files
    pub fn stop(&mut self, app: Option<&AppHandle>) -> Result<(), String> {
        self.is_running.store(false, Ordering::SeqCst);

        let mut lock = self.child_process.lock();
        if let Some(mut child) = lock.take() {
            let pid = child.id();
            let _ = child.kill();
            let _ = child.wait();
            // Forcefully terminate any orphaned process tree on Windows
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }

        if let Some(path) = self.temp_config_path.take() {
            let _ = fs::remove_file(path);
        }

        self.append_log(app, "info", "Tunnel core engine stopped.");
        Ok(())
    }
}

impl Drop for CoreProcessManager {
    fn drop(&mut self) {
        let _ = self.stop(None);
    }
}
