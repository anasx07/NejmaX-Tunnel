import React, { useEffect, useRef, useState } from 'react';
import { useTunnel } from '../context/TunnelContext';
import { TauriBridge } from '../services/tauriBridge';
import { SplitTunnelModal } from './SplitTunnelModal';
import {
  LayoutDashboard,
  Server,
  Radar,
  Code2,
  Terminal,
  Shield,
  ShieldAlert,
  ServerCog,
  CheckCircle2,
  Power,
  Download,
  Split,
} from 'lucide-react';

export const Navigation: React.FC = () => {
  const {
    activeTab,
    setActiveTab,
    profiles,
    logs,
    tunnelState,
    killSwitchEnabled,
    setKillSwitchEnabled,
    addLog,
  } = useTunnel();
  const [serviceActive, setServiceActive] = useState(false);
  const [installingService, setInstallingService] = useState(false);
  const [autoStart, setAutoStart] = useState(false);
  const [autoUpdate, setAutoUpdate] = useState<boolean>(() => {
    const saved = localStorage.getItem('nejmax_auto_update');
    return saved !== null ? saved === 'true' : true;
  });
  const [readyUpdate, setReadyUpdate] = useState<{ version: string; path: string } | null>(null);
  const [downloadingUpdate, setDownloadingUpdate] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [splitModalOpen, setSplitModalOpen] = useState(false);
  const [splitCount, setSplitCount] = useState(0);

  useEffect(() => {
    Promise.all([TauriBridge.getBypassDomains(), TauriBridge.getBypassApps()])
      .then(([d, a]) => setSplitCount(d.length + a.length))
      .catch(() => {});
  }, []);

  const handleToggleAutoUpdate = () => {
    const next = !autoUpdate;
    setAutoUpdate(next);
    localStorage.setItem('nejmax_auto_update', String(next));
    addLog(`Auto-Update ${next ? 'ENABLED' : 'DISABLED'}`, 'info');
  };

  const runUpdateCheck = async (silent = false) => {
    if (checkingUpdate || downloadingUpdate) return;
    setCheckingUpdate(true);
    try {
      const res = await TauriBridge.checkForUpdates();
      if (res?.has_update && res.download_url) {
        addLog(`Update v${res.latest_version} found — downloading in background...`, 'info');
        setDownloadingUpdate(true);
        const installerPath = await TauriBridge.downloadUpdate(res.download_url, res.latest_version);
        setReadyUpdate({ version: res.latest_version, path: installerPath });
        addLog(`Update v${res.latest_version} downloaded and ready to install.`, 'info');
      } else if (!silent) {
        addLog('NejmaX Tunnel is up to date (v0.1.0).', 'info');
      }
    } catch (err: any) {
      if (!silent) addLog(`Update check failed: ${err?.message || err}`, 'warn');
    } finally {
      setCheckingUpdate(false);
      setDownloadingUpdate(false);
    }
  };

  const handleRestartToUpdate = async () => {
    if (!readyUpdate) return;
    try {
      await TauriBridge.installUpdateAndRestart(readyUpdate.path);
    } catch (err: any) {
      addLog(`Failed to launch installer: ${err?.message || err}`, 'error');
    }
  };

  const handleToggleAutoStart = async () => {
    try {
      const next = await TauriBridge.setAutoStart(!autoStart);
      setAutoStart(next);
      addLog(`Auto-Start with Windows ${next ? 'ENABLED (minimized to Tray)' : 'DISABLED'}`, 'info');
    } catch (err: any) {
      addLog(`Auto-Start error: ${err?.message || err}`, 'error');
    }
  };

  useEffect(() => {
    TauriBridge.isServiceRunning().then(setServiceActive).catch(() => {});
    TauriBridge.getAutoStart().then(setAutoStart).catch(() => {});
  }, []);

  // Silent background update check on startup if Auto-Update is enabled
  useEffect(() => {
    if (!autoUpdate) return;
    const timer = window.setTimeout(() => {
      runUpdateCheck(true);
    }, 3000);
    return () => window.clearTimeout(timer);
  }, []);

  // Also trigger silent update check once after first successful Connect (for *6 users who have no GitHub access before connecting)
  const checkedAfterConnectRef = useRef(false);
  useEffect(() => {
    if (
      tunnelState === 'connected' &&
      autoUpdate &&
      !checkedAfterConnectRef.current &&
      !readyUpdate
    ) {
      checkedAfterConnectRef.current = true;
      const timer = window.setTimeout(() => {
        runUpdateCheck(true);
      }, 3000);
      return () => window.clearTimeout(timer);
    }
  }, [tunnelState, autoUpdate, readyUpdate]);

  const handleInstallService = async () => {
    setInstallingService(true);
    try {
      await TauriBridge.installBackgroundService();
      setServiceActive(true);
      addLog('NejmaX Background Service installed. No-Admin TUN Mode is active.', 'info');
    } catch (err: any) {
      addLog(`Service install failed: ${err?.message || err}`, 'error');
    } finally {
      setInstallingService(false);
    }
  };

  const navItems = [
    { id: 'dashboard', label: 'Overview', icon: LayoutDashboard },
    { id: 'configs', label: 'Profiles', icon: Server, badge: profiles.length },
    { id: 'scanner', label: 'Scanner', icon: Radar },
    { id: 'injector', label: 'Injector', icon: Code2 },
    { id: 'logs', label: 'Logs', icon: Terminal, badge: logs.length > 0 ? logs.length : undefined },
  ] as const;

  const statusDot =
    tunnelState === 'connected'
      ? 'bg-emerald-500'
      : tunnelState === 'connecting'
      ? 'bg-amber-400 animate-pulse'
      : tunnelState === 'error'
      ? 'bg-rose-500'
      : 'bg-zinc-600';

  const statusLabel =
    tunnelState === 'connected'
      ? 'Connected'
      : tunnelState === 'connecting'
      ? 'Connecting...'
      : tunnelState === 'error'
      ? 'Error'
      : 'Disconnected';

  return (
    <aside className="w-56 shrink-0 h-full bg-[#111113] border-r border-zinc-800/80 flex flex-col justify-between p-3">
      {/* Top: Brand + Nav */}
      <div className="flex flex-col gap-6">
        {/* Brand Header */}
        <div className="flex items-center justify-between px-2 pt-1">
          <div className="flex items-center gap-2.5">
            <img
              src="/logo.svg"
              alt="NejmaX"
              className="w-7 h-7 rounded-lg shrink-0"
            />
            <div className="leading-tight">
              <div className="text-sm font-semibold text-zinc-100 tracking-tight">NejmaX Tunnel</div>
              <div className="flex items-center gap-1.5 text-[11px] text-zinc-400">
                <span className={`w-1.5 h-1.5 rounded-full ${statusDot}`} />
                <span>{statusLabel}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Nav Links */}
        <nav className="flex flex-col gap-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center justify-between px-2.5 py-2 rounded-lg text-[13px] font-medium transition-colors cursor-pointer ${
                  isActive
                    ? 'bg-zinc-800/90 text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/40'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`w-4 h-4 ${isActive ? 'text-zinc-100' : 'text-zinc-500'}`} />
                  <span>{item.label}</span>
                </span>
                {'badge' in item && item.badge !== undefined && (
                  <span className="text-[11px] font-mono text-zinc-500 bg-zinc-900/80 px-1.5 py-0.5 rounded">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom: System Controls */}
      <div className="flex flex-col gap-2 pt-3 border-t border-zinc-800/80">
        {/* Ready-to-Install Update Banner */}
        {readyUpdate && (
          <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 flex flex-col gap-2">
            <div className="text-[11px] font-medium text-emerald-300">
              Update v{readyUpdate.version} ready
            </div>
            <div className="flex items-center gap-1.5">
              <button
                onClick={handleRestartToUpdate}
                className="flex-1 py-1 px-2 rounded bg-zinc-100 hover:bg-white text-zinc-950 text-[11px] font-medium transition-colors cursor-pointer"
              >
                Restart & Update
              </button>
              <button
                onClick={() => setReadyUpdate(null)}
                className="py-1 px-2 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-400 text-[11px] transition-colors cursor-pointer"
              >
                Later
              </button>
            </div>
          </div>
        )}

        {/* Split Tunneling (Domains & Applications) */}
        <button
          onClick={() => setSplitModalOpen(true)}
          title="Bypass specific domains or Windows apps (.exe) directly without VPN"
          className={`flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
            splitCount > 0
              ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400'
              : 'bg-zinc-900/60 border-zinc-800 text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <span className="flex items-center gap-2">
            <Split className={`w-3.5 h-3.5 ${splitCount > 0 ? 'text-emerald-400' : 'text-zinc-500'}`} />
            <span>Split Tunnel</span>
          </span>
          <span className="text-[10px] font-mono uppercase">
            {splitCount > 0 ? `${splitCount}` : 'OFF'}
          </span>
        </button>

        {/* Auto-Update Toggle */}
        <button
          onClick={handleToggleAutoUpdate}
          title="Automatically check & download updates in the background on startup"
          className={`flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
            autoUpdate
              ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400'
              : 'bg-zinc-900/60 border-zinc-800 text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <span className="flex items-center gap-2">
            <Download className={`w-3.5 h-3.5 ${autoUpdate ? 'text-emerald-400' : 'text-zinc-500'}`} />
            <span>Auto-Update</span>
          </span>
          <span className="text-[10px] font-mono uppercase">
            {autoUpdate ? 'ON' : 'OFF'}
          </span>
        </button>

        {/* Auto-Start with Windows (Minimized to Tray) */}
        <button
          onClick={handleToggleAutoStart}
          title="Launch NejmaX Tunnel minimized to System Tray when Windows starts"
          className={`flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
            autoStart
              ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400'
              : 'bg-zinc-900/60 border-zinc-800 text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <span className="flex items-center gap-2">
            <Power className={`w-3.5 h-3.5 ${autoStart ? 'text-emerald-400' : 'text-zinc-500'}`} />
            <span>Auto-Start</span>
          </span>
          <span className="text-[10px] font-mono uppercase">
            {autoStart ? 'ON' : 'OFF'}
          </span>
        </button>

        {/* Kill Switch */}
        <button
          onClick={() => setKillSwitchEnabled(!killSwitchEnabled)}
          className={`flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
            killSwitchEnabled
              ? 'bg-rose-500/10 border-rose-500/30 text-rose-400'
              : 'bg-zinc-900/60 border-zinc-800 text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <span className="flex items-center gap-2">
            {killSwitchEnabled ? (
              <ShieldAlert className="w-3.5 h-3.5" />
            ) : (
              <Shield className="w-3.5 h-3.5 text-zinc-500" />
            )}
            <span>Kill Switch</span>
          </span>
          <span className="text-[10px] font-mono uppercase">
            {killSwitchEnabled ? 'ON' : 'OFF'}
          </span>
        </button>

        {/* Background Service */}
        {serviceActive ? (
          <div className="flex items-center justify-between px-2.5 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs">
            <span className="flex items-center gap-1.5 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>TUN Service</span>
            </span>
            <span className="text-[10px] font-mono">ACTIVE</span>
          </div>
        ) : (
          <button
            onClick={handleInstallService}
            disabled={installingService}
            className="flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 text-xs font-medium transition-colors cursor-pointer disabled:opacity-50"
          >
            <ServerCog className="w-3.5 h-3.5 text-zinc-400" />
            <span>{installingService ? 'Installing...' : 'Enable No-Admin TUN'}</span>
          </button>
        )}

        <div className="flex items-center justify-between px-2 pt-1 text-[11px] text-zinc-600 font-mono">
          <span>v0.1.3</span>
          <button
            onClick={() => runUpdateCheck(false)}
            disabled={checkingUpdate || downloadingUpdate}
            className="text-zinc-500 hover:text-zinc-300 transition-colors cursor-pointer disabled:opacity-50"
          >
            {downloadingUpdate ? 'Downloading...' : checkingUpdate ? 'Checking...' : 'Check update'}
          </button>
        </div>
      </div>

      <SplitTunnelModal
        open={splitModalOpen}
        onClose={() => setSplitModalOpen(false)}
        onSaved={(domainsCount, appsCount) => setSplitCount(domainsCount + appsCount)}
      />
    </aside>
  );
};
