//! Fast Concurrent Clean IP & SNI Scanner
//! Supports single-probe Quick Scan and multi-probe Gaming Jitter Mode (Avg Ping, Jitter, Loss%).

use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanResult {
    pub host: String,
    pub latency_ms: u32,
    pub status: String, // "alive" | "slow" | "dead" | "timeout"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samples: Option<u8>,
}

pub struct IpScanner;

impl IpScanner {
    /// Scan a list of target IPs/hosts concurrently (1 probe per host)
    pub async fn scan_targets(
        app: AppHandle,
        targets: Vec<String>,
        port: u16,
    ) -> Vec<ScanResult> {
        Self::scan_targets_with_options(app, targets, port, 1).await
    }

    /// Scan targets with configurable probe count.
    /// When `probes > 1` (Gaming Jitter Mode), measures Avg Ping, Jitter, and Packet Loss%.
    pub async fn scan_targets_with_options(
        app: AppHandle,
        targets: Vec<String>,
        port: u16,
        probes: u8,
    ) -> Vec<ScanResult> {
        let probe_count = probes.clamp(1, 20);
        let max_concurrent = if probe_count > 1 { 15 } else { 25 };
        let semaphore = Arc::new(Semaphore::new(max_concurrent));
        let mut handles = Vec::new();

        for host in targets {
            let sem = semaphore.clone();
            let app_clone = app.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem.acquire().await else {
                    return ScanResult {
                        host,
                        latency_ms: 999,
                        status: "timeout".to_string(),
                        jitter_ms: None,
                        loss_pct: None,
                        samples: None,
                    };
                };
                let res = if probe_count <= 1 {
                    Self::probe_target(&host, port).await
                } else {
                    Self::probe_target_jitter(&host, port, probe_count).await
                };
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

        // Best gaming IPs first: lowest loss%, then lowest jitter, then lowest avg ping
        results.sort_by_key(|r| {
            (
                r.loss_pct.unwrap_or(if r.status == "alive" || r.status == "slow" { 0 } else { 100 }),
                r.jitter_ms.unwrap_or(0),
                r.latency_ms,
            )
        });
        results
    }

    /// Measure single TCP connection time to host:port
    async fn probe_target(host: &str, port: u16) -> ScanResult {
        let addr = format!("{}:{}", host, port);
        let start = Instant::now();

        match tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(&addr)).await {
            Ok(Ok(_stream)) => {
                let latency = start.elapsed().as_millis() as u32;
                let status = if latency <= 150 { "alive" } else { "slow" };
                ScanResult {
                    host: host.to_string(),
                    latency_ms: latency,
                    status: status.to_string(),
                    jitter_ms: None,
                    loss_pct: None,
                    samples: Some(1),
                }
            }
            Ok(Err(_)) => ScanResult {
                host: host.to_string(),
                latency_ms: 999,
                status: "dead".to_string(),
                jitter_ms: None,
                loss_pct: Some(100),
                samples: Some(1),
            },
            Err(_) => ScanResult {
                host: host.to_string(),
                latency_ms: 999,
                status: "timeout".to_string(),
                jitter_ms: None,
                loss_pct: Some(100),
                samples: Some(1),
            },
        }
    }

    /// Measure `probes` sequential TCP handshakes to compute Avg Ping, Jitter, and Loss%
    async fn probe_target_jitter(host: &str, port: u16, probes: u8) -> ScanResult {
        let addr = format!("{}:{}", host, port);
        let mut times: Vec<u32> = Vec::with_capacity(probes as usize);
        let mut failed: u8 = 0;

        for i in 0..probes {
            let start = Instant::now();
            match tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(&addr)).await
            {
                Ok(Ok(stream)) => {
                    let ms = start.elapsed().as_millis() as u32;
                    drop(stream);
                    times.push(ms);
                }
                _ => {
                    failed += 1;
                }
            }
            if i + 1 < probes {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }

        let loss_pct = ((failed as u32 * 100) / probes as u32) as u8;
        if times.is_empty() {
            return ScanResult {
                host: host.to_string(),
                latency_ms: 999,
                status: "timeout".to_string(),
                jitter_ms: Some(0),
                loss_pct: Some(100),
                samples: Some(probes),
            };
        }

        let sum: u64 = times.iter().map(|&t| t as u64).sum();
        let avg_ms = (sum / times.len() as u64) as u32;

        // Mean consecutive absolute latency difference (standard gaming jitter metric)
        let jitter_ms = if times.len() >= 2 {
            let diff_sum: u64 = times
                .windows(2)
                .map(|w| w[0].abs_diff(w[1]) as u64)
                .sum();
            (diff_sum / (times.len() - 1) as u64) as u32
        } else {
            0
        };

        let status = if loss_pct == 0 && jitter_ms <= 25 && avg_ms <= 160 {
            "alive"
        } else {
            "slow"
        };

        ScanResult {
            host: host.to_string(),
            latency_ms: avg_ms,
            status: status.to_string(),
            jitter_ms: Some(jitter_ms),
            loss_pct: Some(loss_pct),
            samples: Some(probes),
        }
    }
}
