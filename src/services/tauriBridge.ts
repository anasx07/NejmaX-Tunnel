import { isTauri, invoke } from '@tauri-apps/api/core';
import { listen, UnlistenFn } from '@tauri-apps/api/event';
import { Profile } from '../types';

export class TauriBridge {
  private static mockListeners: { [event: string]: ((payload: any) => void)[] } = {};
  private static mockInterval: number | null = null;
  private static isConnectedMock = false;
  private static totalUp = 0;
  private static totalDown = 0;

  static checkIsTauri(): boolean {
    return isTauri();
  }

  // --- IPC Commands ---

  static async connect(profileId?: string, configJson?: string, mode?: string): Promise<boolean> {
    if (this.checkIsTauri()) {
      try {
        await invoke('connect', { profileId, configJson, mode });
        return true;
      } catch (err) {
        console.error('Tauri connect error:', err);
        throw err;
      }
    } else {
      // Mock mode
      this.isConnectedMock = true;
      this.emitMock('tunnel_state', { state: 'connecting' });
      this.emitMock('log_message', {
        message: `[Core] Initializing tunnel process for profile ${profileId || 'default'}...`,
        level: 'info',
        timestamp: new Date().toLocaleTimeString(),
      });

      setTimeout(() => {
        if (this.isConnectedMock) {
          this.emitMock('tunnel_state', { state: 'connected' });
          this.emitMock('log_message', {
            message: `[Tunnel] Handshake established. Routes applied successfully.`,
            level: 'info',
            timestamp: new Date().toLocaleTimeString(),
          });
          this.startMockTelemetry();
        }
      }, 1200);
      return true;
    }
  }

  static async disconnect(): Promise<boolean> {
    if (this.checkIsTauri()) {
      try {
        await invoke('disconnect');
        return true;
      } catch (err) {
        console.error('Tauri disconnect error:', err);
        throw err;
      }
    } else {
      this.isConnectedMock = false;
      this.stopMockTelemetry();
      this.emitMock('tunnel_state', { state: 'disconnected' });
      this.emitMock('speed_update', { upload_bytes: 0, download_bytes: 0 });
      this.emitMock('log_message', {
        message: `[Tunnel] Disconnected by user. Cleared routing table and DNS.`,
        level: 'warn',
        timestamp: new Date().toLocaleTimeString(),
      });
      return true;
    }
  }

  static async toggleMode(mode: 'tun' | 'proxy'): Promise<string> {
    if (this.checkIsTauri()) {
      try {
        return await invoke<string>('toggle_mode', { mode });
      } catch (err) {
        // Fallback to switch_mode if named differently
        try {
          return await invoke<string>('switch_mode', { mode });
        } catch {
          throw err;
        }
      }
    } else {
      this.emitMock('log_message', {
        message: `[Routing] Switched routing mode to ${mode.toUpperCase()} (${
          mode === 'tun' ? 'Wintun Virtual Adapter' : 'Windows System WinINET Proxy'
        })`,
        level: 'info',
        timestamp: new Date().toLocaleTimeString(),
      });
      return mode;
    }
  }

  static async importConfig(input: string): Promise<Profile> {
    if (this.checkIsTauri()) {
      try {
        return await invoke<Profile>('import_config', { input });
      } catch (err) {
        console.error('Tauri import_config error:', err);
        throw err;
      }
    } else {
      // Mock parser parsing URI or raw content
      const sample = this.parseMockConfig(input);
      return sample;
    }
  }

  static async testPing(target?: string): Promise<number> {
    if (this.checkIsTauri()) {
      try {
        return await invoke<number>('test_ping', { target });
      } catch (err) {
        console.error('Tauri test_ping error:', err);
        return 999;
      }
    } else {
      // Mock ping between 28ms and 75ms
      const ping = Math.floor(25 + Math.random() * 45);
      return ping;
    }
  }

  static async startScan(targets: string[], port?: number, probes?: number, sni?: string): Promise<void> {
    const p = probes || 1;
    if (this.checkIsTauri()) {
      try {
        await invoke('start_scan', { targets, port: port || 443, probes: p, sni: sni || null });
      } catch (err) {
        console.error('Tauri start_scan error:', err);
        throw err;
      }
    } else {
      // Mock scanner emitting results progressively
      const mockColos = ['MRS', 'MAD', 'LIS', 'CMN', 'CDG', 'LHR'];
      let index = 0;
      const interval = setInterval(() => {
        if (index >= targets.length) {
          clearInterval(interval);
          return;
        }
        const host = targets[index];
        const isFast = Math.random() > 0.3;
        const latency = isFast ? Math.floor(20 + Math.random() * 60) : Math.floor(140 + Math.random() * 150);
        const jitter = p > 1 ? (isFast ? Math.floor(2 + Math.random() * 18) : Math.floor(25 + Math.random() * 60)) : undefined;
        const loss = p > 1 ? (isFast ? 0 : Math.floor(Math.random() * 3) * 10) : undefined;
        const status = loss === 0 && (jitter ?? 0) <= 25 && latency < 140 ? 'alive' : latency < 220 ? 'slow' : 'timeout';
        const colo = port === 443 || !port ? mockColos[Math.floor(Math.random() * mockColos.length)] : undefined;

        this.emitMock('scan_result', {
          host,
          latency_ms: latency,
          status,
          jitter_ms: jitter,
          loss_pct: loss,
          samples: p,
          colo,
        });
        index++;
      }, 150);
    }
  }

  static async getLogs(): Promise<string[]> {
    if (this.checkIsTauri()) {
      try {
        return await invoke<string[]>('get_logs');
      } catch (err) {
        return [];
      }
    } else {
      return [
        '[Core] NPV Tunnel Engine v1.0.0 (Windows x64)',
        '[Config] Loaded 4 initial profiles from database',
        '[Proxy] WinINET listener ready on 127.0.0.1:10808',
        '[TUN] Wintun driver v0.14.1 initialized',
      ];
    }
  }

  // --- Split Tunneling (Bypass Domains) ---

  static async getBypassDomains(): Promise<string[]> {
    if (this.checkIsTauri()) {
      return await invoke<string[]>('get_bypass_domains');
    }
    try {
      return JSON.parse(localStorage.getItem('nejmax_bypass_domains') || '[]');
    } catch {
      return [];
    }
  }

  static async setBypassDomains(domains: string[]): Promise<void> {
    if (this.checkIsTauri()) {
      await invoke('set_bypass_domains', { domains });
    } else {
      localStorage.setItem('nejmax_bypass_domains', JSON.stringify(domains));
    }
  }

  static async getBypassApps(): Promise<string[]> {
    if (this.checkIsTauri()) {
      return await invoke<string[]>('get_bypass_apps');
    }
    try {
      return JSON.parse(localStorage.getItem('nejmax_bypass_apps') || '[]');
    } catch {
      return [];
    }
  }

  static async setBypassApps(apps: string[]): Promise<void> {
    if (this.checkIsTauri()) {
      await invoke('set_bypass_apps', { apps });
    } else {
      localStorage.setItem('nejmax_bypass_apps', JSON.stringify(apps));
    }
  }

  static async listRunningApps(): Promise<{ exe: string; title: string }[]> {
    if (this.checkIsTauri()) {
      return await invoke<{ exe: string; title: string }[]>('list_running_apps');
    }
    return [
      { exe: 'chrome.exe', title: 'Google Chrome' },
      { exe: 'Discord.exe', title: 'Discord' },
      { exe: 'steam.exe', title: 'Steam' },
      { exe: 'eFootball.exe', title: 'eFootball' },
    ];
  }

  static async browseExecutable(): Promise<string | null> {
    if (this.checkIsTauri()) {
      return await invoke<string | null>('browse_executable');
    }
    return null;
  }

  static async getSplitMode(): Promise<'exclude' | 'include'> {
    if (this.checkIsTauri()) {
      const m = await invoke<string>('get_split_mode');
      return m === 'include' ? 'include' : 'exclude';
    }
    return localStorage.getItem('nejmax_split_mode') === 'include' ? 'include' : 'exclude';
  }

  static async setSplitMode(mode: 'exclude' | 'include'): Promise<void> {
    if (this.checkIsTauri()) {
      await invoke('set_split_mode', { mode });
    } else {
      localStorage.setItem('nejmax_split_mode', mode);
    }
  }

  // --- Real-time Listeners ---

  static async onSpeedUpdate(callback: (data: { upload_bytes: number; download_bytes: number }) => void): Promise<UnlistenFn> {
    if (this.checkIsTauri()) {
      return await listen<{ upload_bytes: number; download_bytes: number }>('speed_update', (event) => {
        callback(event.payload);
      });
    } else {
      return this.subscribeMock('speed_update', callback);
    }
  }

  static async onPingUpdate(callback: (data: { latency_ms: number }) => void): Promise<UnlistenFn> {
    if (this.checkIsTauri()) {
      return await listen<{ latency_ms: number }>('ping_update', (event) => {
        callback(event.payload);
      });
    } else {
      return this.subscribeMock('ping_update', callback);
    }
  }

  static async onLogMessage(callback: (data: { message: string; level: string; timestamp: string }) => void): Promise<UnlistenFn> {
    if (this.checkIsTauri()) {
      return await listen<{ message: string; level: string; timestamp: string }>('log_message', (event) => {
        callback(event.payload);
      });
    } else {
      return this.subscribeMock('log_message', callback);
    }
  }

  static async onTunnelState(callback: (data: { state: string; details?: string }) => void): Promise<UnlistenFn> {
    if (this.checkIsTauri()) {
      return await listen<{ state: string; details?: string }>('tunnel_state', (event) => {
        callback(event.payload);
      });
    } else {
      return this.subscribeMock('tunnel_state', callback);
    }
  }

  static async onScanResult(
    callback: (data: {
      host: string;
      latency_ms: number;
      status: string;
      jitter_ms?: number;
      loss_pct?: number;
      samples?: number;
      colo?: string;
    }) => void
  ): Promise<UnlistenFn> {
    if (this.checkIsTauri()) {
      return await listen<{
        host: string;
        latency_ms: number;
        status: string;
        jitter_ms?: number;
        loss_pct?: number;
        samples?: number;
        colo?: string;
      }>('scan_result', (event) => {
        callback(event.payload);
      });
    } else {
      return this.subscribeMock('scan_result', callback);
    }
  }

  // --- Mock Helpers ---

  private static subscribeMock(event: string, callback: (payload: any) => void): UnlistenFn {
    if (!this.mockListeners[event]) {
      this.mockListeners[event] = [];
    }
    this.mockListeners[event].push(callback);
    return () => {
      this.mockListeners[event] = this.mockListeners[event].filter((cb) => cb !== callback);
    };
  }

  private static emitMock(event: string, payload: any) {
    const list = this.mockListeners[event] || [];
    for (const cb of list) {
      cb(payload);
    }
  }

  private static startMockTelemetry() {
    this.stopMockTelemetry();
    this.mockInterval = window.setInterval(() => {
      if (!this.isConnectedMock) return;
      // Generate realistic upload / download fluctuation
      const downBytes = Math.floor(1024 * 1024 * (1.5 + Math.random() * 4.2)); // 1.5 - 5.7 MB/s
      const upBytes = Math.floor(1024 * 256 * (0.8 + Math.random() * 2.1));    // 200 - 800 KB/s
      this.totalDown += downBytes;
      this.totalUp += upBytes;

      this.emitMock('speed_update', {
        upload_bytes: upBytes,
        download_bytes: downBytes,
      });

      // Occasional ping jitter
      if (Math.random() > 0.6) {
        this.emitMock('ping_update', {
          latency_ms: Math.floor(32 + Math.random() * 18),
        });
      }
    }, 1000);
  }

  private static stopMockTelemetry() {
    if (this.mockInterval) {
      clearInterval(this.mockInterval);
      this.mockInterval = null;
    }
  }

  private static parseMockConfig(input: string): Profile {
    const trimmed = input.trim();
    const id = 'cfg_' + Date.now().toString(36);

    if (trimmed.startsWith('vless://')) {
      const url = new URL(trimmed);
      return {
        id,
        name: decodeURIComponent(url.hash ? url.hash.slice(1) : 'Imported VLESS'),
        protocol: 'vless',
        server: url.hostname,
        port: parseInt(url.port || '443', 10),
        uuid: url.username,
        security: url.searchParams.get('security') || 'tls',
        sni: url.searchParams.get('sni') || url.hostname,
        path: url.searchParams.get('path') || '/',
        transport: (url.searchParams.get('type') as any) || 'ws',
        operatorTag: url.hostname.includes('orange') ? 'Orange' : url.hostname.includes('inwi') ? 'Inwi' : 'IAM',
        rawUri: trimmed,
        ping: 38,
      };
    }

    if (trimmed.startsWith('darktunnel://')) {
      return {
        id,
        name: 'DarkTunnel Premium Morocco',
        protocol: 'darktunnel',
        server: '104.18.23.45',
        port: 443,
        security: 'tls',
        sni: 'vpn.example.com',
        operatorTag: 'Orange',
        rawUri: trimmed,
        ping: 42,
      };
    }

    if (trimmed.includes('[Interface]') && trimmed.includes('[Peer]')) {
      return {
        id,
        name: 'Orange6 WireGuard Full',
        protocol: 'wireguard',
        server: '203.0.113.10',
        port: 1194,
        operatorTag: 'Orange',
        rawUri: trimmed,
        ping: 31,
      };
    }

    // Default parsed fallback
    return {
      id,
      name: trimmed.length > 25 ? trimmed.substring(0, 22) + '...' : trimmed || 'Imported Profile',
      protocol: 'http_custom',
      server: '104.16.89.201',
      port: 80,
      sni: 'instagram.com',
      operatorTag: 'IAM',
      rawUri: trimmed,
      ping: 45,
    };
  }

  static async isServiceRunning(): Promise<boolean> {
    if (isTauri()) {
      return await invoke<boolean>('is_service_running');
    }
    return false;
  }

  static async installBackgroundService(): Promise<void> {
    if (isTauri()) {
      return await invoke<void>('install_background_service');
    }
  }

  static async getExitIp(): Promise<string | null> {
    if (isTauri()) {
      try {
        return await invoke<string>('get_exit_ip');
      } catch {
        return null;
      }
    }
    return null;
  }

  static async syncSubscription(url: string): Promise<Profile[]> {
    if (isTauri()) {
      return await invoke<Profile[]>('sync_subscription', { url });
    }
    return [];
  }

  static async checkForUpdates(repo = 'anasx07/NejmaX-Tunnel'): Promise<{
    current_version: string;
    latest_version: string;
    has_update: boolean;
    download_url: string;
    release_url: string;
  } | null> {
    if (isTauri()) {
      try {
        return await invoke('check_for_updates', { repo });
      } catch {
        return null;
      }
    }
    return null;
  }

  static async setKillSwitch(enabled: boolean): Promise<boolean> {
    if (isTauri()) {
      return await invoke<boolean>('set_kill_switch', { enabled });
    }
    return enabled;
  }

  static async getAutoStart(): Promise<boolean> {
    if (isTauri()) {
      return await invoke<boolean>('get_auto_start');
    }
    return false;
  }

  static async setAutoStart(enabled: boolean): Promise<boolean> {
    if (isTauri()) {
      return await invoke<boolean>('set_auto_start', { enabled });
    }
    return enabled;
  }

  static async downloadUpdate(url: string, version: string): Promise<string> {
    if (isTauri()) {
      return await invoke<string>('download_update', { url, version });
    }
    throw new Error('Not running in Tauri');
  }

  static async installUpdateAndRestart(installerPath: string): Promise<void> {
    if (isTauri()) {
      return await invoke<void>('install_update_and_restart', { installerPath });
    }
  }
}
