//! Fast Concurrent Clean IP & SNI Scanner
//! Tests latency of Cloudflare, Google, and SNI hosts for bypass optimization.

use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanResult {
    pub host: String,
    pub latency_ms: u32,
    pub status: String, // "alive" | "dead" | "timeout"
}

pub struct IpScanner;

impl IpScanner {
    /// Scan a list of target IPs/hosts concurrently and stream results via Tauri events
    pub async fn scan_targets(
        app: AppHandle,
        targets: Vec<String>,
        port: u16,
    ) -> Vec<ScanResult> {
        let semaphore = Arc::new(Semaphore::new(25)); // Max 25 concurrent checks
        let mut handles = Vec::new();

        for host in targets {
            let sem = semaphore.clone();
            let app_clone = app.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let res = Self::probe_target(&host, port).await;
                let _ = app_clone.emit("scan_result", &res);
                res
            }));
        }

        let mut results = Vec::new();
        for h in handles {
            if let Ok(res) = h.await {
                results.push(res);
            }
        }

        // Sort by lowest latency
        results.sort_by_key(|r| r.latency_ms);
        results
    }

    /// Measure TCP connection time to a single host:port
    async fn probe_target(host: &str, port: u16) -> ScanResult {
        let addr = format!("{}:{}", host, port);
        let start = Instant::now();

        let connect_fut = TcpStream::connect(&addr);
        match tokio::time::timeout(Duration::from_millis(1500), connect_fut).await {
            Ok(Ok(_stream)) => {
                let latency = start.elapsed().as_millis() as u32;
                ScanResult {
                    host: host.to_string(),
                    latency_ms: latency,
                    status: "alive".to_string(),
                }
            }
            Ok(Err(_err)) => ScanResult {
                host: host.to_string(),
                latency_ms: 999,
                status: "dead".to_string(),
            },
            Err(_timeout) => ScanResult {
                host: host.to_string(),
                latency_ms: 999,
                status: "timeout".to_string(),
            },
        }
    }
}
