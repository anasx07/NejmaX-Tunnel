import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';
import { Profile, TunnelMode, TunnelState, TelemetryData, LogEntry } from '../types';
import { TauriBridge } from '../services/tauriBridge';

const INITIAL_PROFILES: Profile[] = [];

interface TunnelContextType {
  profiles: Profile[];
  activeProfile: Profile | null;
  activeProfileId: string;
  tunnelState: TunnelState;
  mode: TunnelMode;
  killSwitchEnabled: boolean;
  telemetry: TelemetryData;
  uptimeSeconds: number;
  logs: LogEntry[];
  activeTab: 'dashboard' | 'configs' | 'scanner' | 'injector' | 'logs';
  setActiveTab: (tab: 'dashboard' | 'configs' | 'scanner' | 'injector' | 'logs') => void;
  setMode: (mode: TunnelMode) => Promise<void>;
  setKillSwitchEnabled: (enabled: boolean) => void;
  setActiveProfileId: (id: string) => void;
  toggleConnect: () => Promise<void>;
  importConfig: (data: string) => Promise<Profile>;
  deleteProfile: (id: string) => void;
  testPing: (profileId?: string) => Promise<number>;
  clearLogs: () => void;
  addLog: (message: string, level?: LogEntry['level']) => void;
  updateProfilePayload: (profileId: string, payload: string, proxyHost?: string, proxyPort?: number) => void;
  updateProfile: (updated: Profile) => void;
}

const TunnelContext = createContext<TunnelContextType | undefined>(undefined);

export const TunnelProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [profiles, setProfiles] = useState<Profile[]>(() => {
    const saved = localStorage.getItem('npv_profiles');
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch {
        return INITIAL_PROFILES;
      }
    }
    return INITIAL_PROFILES;
  });

  const [activeProfileId, setActiveProfileId] = useState<string>(() => {
    const saved = localStorage.getItem('npv_active_id');
    return saved || '';
  });

  const [tunnelState, setTunnelState] = useState<TunnelState>('disconnected');
  const [mode, setTunnelModeState] = useState<TunnelMode>('tun');
  const [killSwitchEnabled, setKillSwitchState] = useState<boolean>(false);

  const setKillSwitchEnabled = (enabled: boolean) => {
    setKillSwitchState(enabled);
    TauriBridge.setKillSwitch(enabled)
      .then((res) => {
        setKillSwitchState(res);
        addLog(`Kill Switch ${res ? 'ARMED (Firewall blocking non-VPN traffic)' : 'DISABLED'}`, res ? 'warn' : 'info');
      })
      .catch((err) => {
        addLog(`Kill Switch error: ${err?.message || err}`, 'error');
      });
  };
  const [activeTab, setActiveTab] = useState<'dashboard' | 'configs' | 'scanner' | 'injector' | 'logs'>('dashboard');

  const [telemetry, setTelemetry] = useState<TelemetryData>({
    uploadBytesPerSec: 0,
    downloadBytesPerSec: 0,
    totalUploadedBytes: 0,
    totalDownloadedBytes: 0,
    pingMs: 0,
  });

  const [uptimeSeconds, setUptimeSeconds] = useState<number>(0);

  const [logs, setLogs] = useState<LogEntry[]>([
    {
      id: 'init_1',
      timestamp: new Date().toLocaleTimeString(),
      level: 'info',
      message: 'NejmaX Tunnel initialized. Ready.',
    },
    {
      id: 'init_2',
      timestamp: new Date().toLocaleTimeString(),
      level: 'info',
      message: 'Loaded Wintun Virtual Network Adapter driver & WinINET system proxy hooks.',
    },
  ]);

  // Persist profiles
  useEffect(() => {
    localStorage.setItem('npv_profiles', JSON.stringify(profiles));
  }, [profiles]);

  useEffect(() => {
    localStorage.setItem('npv_active_id', activeProfileId);
  }, [activeProfileId]);

  const activeProfile = profiles.find((p) => p.id === activeProfileId) || profiles[0] || null;

  const addLog = useCallback((message: string, level: LogEntry['level'] = 'info') => {
    const entry: LogEntry = {
      id: 'log_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6),
      timestamp: new Date().toLocaleTimeString(),
      level,
      message,
    };
    setLogs((prev) => [...prev.slice(-499), entry]); // keep max 500 entries
  }, []);

  const clearLogs = useCallback(() => {
    setLogs([]);
  }, []);

  // Timer for uptime
  useEffect(() => {
    let timer: number | null = null;
    if (tunnelState === 'connected') {
      timer = window.setInterval(() => {
        setUptimeSeconds((prev) => prev + 1);
      }, 1000);
    } else {
      setUptimeSeconds(0);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [tunnelState]);

  // Listen to Tauri backend events
  useEffect(() => {
    let cancelled = false;
    let unlistenSpeed: (() => void) | null = null;
    let unlistenPing: (() => void) | null = null;
    let unlistenLog: (() => void) | null = null;
    let unlistenState: (() => void) | null = null;

    TauriBridge.onSpeedUpdate((data) => {
      setTelemetry((prev) => ({
        ...prev,
        uploadBytesPerSec: data.upload_bytes,
        downloadBytesPerSec: data.download_bytes,
        totalUploadedBytes: prev.totalUploadedBytes + data.upload_bytes,
        totalDownloadedBytes: prev.totalDownloadedBytes + data.download_bytes,
      }));
    }).then((un) => {
      if (cancelled) un();
      else unlistenSpeed = un;
    });

    TauriBridge.onPingUpdate((data) => {
      setTelemetry((prev) => ({
        ...prev,
        pingMs: data.latency_ms,
      }));
    }).then((un) => {
      if (cancelled) un();
      else unlistenPing = un;
    });

    TauriBridge.onLogMessage((data) => {
      addLog(data.message, (data.level as any) || 'info');
    }).then((un) => {
      if (cancelled) un();
      else unlistenLog = un;
    });

    TauriBridge.onTunnelState((data) => {
      setTunnelState(data.state as TunnelState);
      if (data.details) {
        addLog(`[State] ${data.details}`, data.state === 'error' ? 'error' : 'info');
      }
    }).then((un) => {
      if (cancelled) un();
      else unlistenState = un;
    });

    return () => {
      cancelled = true;
      if (unlistenSpeed) unlistenSpeed();
      if (unlistenPing) unlistenPing();
      if (unlistenLog) unlistenLog();
      if (unlistenState) unlistenState();
    };
  }, [addLog]);

  // Sync initial mode with backend on mount
  useEffect(() => {
    TauriBridge.toggleMode('tun').catch(() => {});
  }, []);

  const toggleConnect = async () => {
    if (tunnelState === 'disconnected' || tunnelState === 'error') {
      try {
        setTunnelState('connecting');
        addLog(`Initiating tunnel connection to [${activeProfile?.name || 'Selected Server'}] (Mode: ${mode.toUpperCase()})...`, 'info');
        await TauriBridge.connect(activeProfile?.id, undefined, mode);
      } catch (err: any) {
        setTunnelState('error');
        addLog(`Connection failed: ${err?.message || err}`, 'error');
      }
    } else if (tunnelState === 'connected' || tunnelState === 'connecting') {
      try {
        addLog('Disconnecting tunnel...', 'warn');
        await TauriBridge.disconnect();
        setTunnelState('disconnected');
      } catch (err: any) {
        addLog(`Disconnect error: ${err?.message || err}`, 'error');
      }
    }
  };

  const setMode = async (newMode: TunnelMode) => {
    try {
      await TauriBridge.toggleMode(newMode);
      setTunnelModeState(newMode);
      addLog(`Routing mode changed to: ${newMode === 'tun' ? 'Full PC (TUN)' : 'System Proxy'}`, 'info');

      // If already connected, re-apply tunnel mode dynamically
      if (tunnelState === 'connected') {
        addLog(`Reconnecting tunnel to switch to ${newMode === 'tun' ? 'Full PC (TUN)' : 'System Proxy'}...`, 'info');
        setTunnelState('connecting');
        await TauriBridge.disconnect();
        await TauriBridge.connect(activeProfile?.id, undefined, newMode);
      }
    } catch (err: any) {
      addLog(`Failed to switch mode: ${err?.message || err}`, 'error');
    }
  };

  const importConfig = async (data: string): Promise<Profile> => {
    try {
      addLog('Importing new configuration...', 'info');
      const imported = await TauriBridge.importConfig(data);
      setProfiles((prev) => [imported, ...prev]);
      setActiveProfileId(imported.id);
      addLog(`Successfully imported [${imported.name}] (${imported.protocol.toUpperCase()})`, 'info');
      return imported;
    } catch (err: any) {
      addLog(`Import failed: ${err?.message || err}`, 'error');
      throw err;
    }
  };

  const deleteProfile = (id: string) => {
    setProfiles((prev) => prev.filter((p) => p.id !== id));
    if (activeProfileId === id) {
      const remaining = profiles.filter((p) => p.id !== id);
      if (remaining.length > 0) {
        setActiveProfileId(remaining[0].id);
      }
    }
    addLog(`Deleted profile ${id}`, 'warn');
  };

  const testPing = async (profileId?: string): Promise<number> => {
    const target = profileId ? profiles.find((p) => p.id === profileId)?.server : activeProfile?.server;
    const latency = await TauriBridge.testPing(target);
    if (profileId) {
      setProfiles((prev) =>
        prev.map((p) => (p.id === profileId ? { ...p, ping: latency } : p))
      );
    } else {
      setTelemetry((prev) => ({ ...prev, pingMs: latency }));
    }
    return latency;
  };

  const updateProfilePayload = (profileId: string, payload: string, proxyHost?: string, proxyPort?: number) => {
    setProfiles((prev) =>
      prev.map((p) => {
        if (p.id === profileId) {
          return {
            ...p,
            payload,
            customProxy: proxyHost ? { host: proxyHost, port: proxyPort || 8080, enabled: true } : undefined,
          };
        }
        return p;
      })
    );
    addLog(`Updated custom payload for ${profileId}`, 'info');
  };

  const updateProfile = (updated: Profile) => {
    setProfiles((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
    addLog(`Updated configuration for [${updated.name}] (Server: ${updated.server}, SNI: ${updated.sni || 'none'})`, 'info');
  };

  return (
    <TunnelContext.Provider
      value={{
        profiles,
        activeProfile,
        activeProfileId,
        tunnelState,
        mode,
        killSwitchEnabled,
        telemetry,
        uptimeSeconds,
        logs,
        activeTab,
        setActiveTab,
        setMode,
        setKillSwitchEnabled,
        setActiveProfileId,
        toggleConnect,
        importConfig,
        deleteProfile,
        testPing,
        clearLogs,
        addLog,
        updateProfilePayload,
        updateProfile,
      }}
    >
      {children}
    </TunnelContext.Provider>
  );
};

export const useTunnel = () => {
  const context = useContext(TunnelContext);
  if (!context) {
    throw new Error('useTunnel must be used within a TunnelProvider');
  }
  return context;
};
