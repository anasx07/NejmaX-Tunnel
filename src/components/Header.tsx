import React, { useEffect, useState } from 'react';
import { useTunnel } from '../context/TunnelContext';
import { TauriBridge } from '../services/tauriBridge';
import { Shield, ShieldAlert, Zap, Activity, Globe, Wifi, ServerCog, CheckCircle2 } from 'lucide-react';

export const Header: React.FC = () => {
  const { tunnelState, mode, killSwitchEnabled, setKillSwitchEnabled, telemetry, addLog } = useTunnel();
  const [serviceActive, setServiceActive] = useState<boolean>(false);
  const [installingService, setInstallingService] = useState<boolean>(false);

  useEffect(() => {
    TauriBridge.isServiceRunning().then(setServiceActive).catch(() => {});
  }, []);

  const handleInstallService = async () => {
    setInstallingService(true);
    try {
      await TauriBridge.installBackgroundService();
      setServiceActive(true);
      addLog('NejmaX Background Service installed & started! No-Admin TUN Mode is now enabled.', 'info');
    } catch (err: any) {
      addLog(`Service install failed: ${err?.message || err}`, 'error');
    } finally {
      setInstallingService(false);
    }
  };

  const getStatusColor = () => {
    switch (tunnelState) {
      case 'connected':
        return 'bg-emerald-500 shadow-[0_0_12px_rgba(16,185,129,0.5)]';
      case 'connecting':
        return 'bg-amber-400 animate-pulse shadow-[0_0_12px_rgba(251,191,36,0.5)]';
      case 'error':
        return 'bg-rose-500 shadow-[0_0_12px_rgba(244,63,94,0.5)]';
      default:
        return 'bg-slate-600';
    }
  };

  const getStatusText = () => {
    switch (tunnelState) {
      case 'connected':
        return 'SECURE & CONNECTED';
      case 'connecting':
        return 'ESTABLISHING TUNNEL...';
      case 'error':
        return 'CONNECTION ERROR';
      default:
        return 'DISCONNECTED';
    }
  };

  return (
    <header className="h-16 border-b border-zinc-800/90 bg-[#09090B] backdrop-blur-xl px-6 flex items-center justify-between select-none z-30">
      {/* Brand */}
      <div className="flex items-center gap-3">
        <div className="relative flex items-center justify-center w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-600 to-indigo-600 shadow-lg shadow-cyan-950/50">
          <Zap className="w-5 h-5 text-white" />
          <span className={`absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full border-2 border-slate-950 ${getStatusColor()}`} />
        </div>
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-base font-bold tracking-wider text-zinc-100">
              NejmaX
            </h1>
            <span className="px-1.5 py-0.5 text-[10px] font-semibold tracking-wide rounded bg-zinc-800/80 text-zinc-300 border border-cyan-500/20">
              UNIVERSAL
            </span>
          </div>
          <p className="text-[11px] text-zinc-400 tracking-tight flex items-center gap-1.5 font-medium">
            <span className={`w-1.5 h-1.5 rounded-full ${getStatusColor()}`} />
            {getStatusText()}
          </p>
        </div>
      </div>

      {/* Middle Status Badges */}
      <div className="hidden md:flex items-center gap-3">
        {/* Mode Indicator */}
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#111113] border border-zinc-800/90 text-xs font-medium">
          <Globe className="w-3.5 h-3.5 text-zinc-300" />
          <span className="text-zinc-400">Route:</span>
          <span className="font-semibold text-zinc-200 uppercase">
            {mode === 'tun' ? 'Full PC (TUN)' : 'System Proxy'}
          </span>
        </div>

        {/* Background Service Status / One-Click No-Admin TUN */}
        {serviceActive ? (
          <div
            title="NejmaX Background Service is active — TUN Mode works without Administrator"
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-950/40 border border-emerald-800/50 text-emerald-400 text-xs font-medium"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Service: ON</span>
          </div>
        ) : (
          <button
            onClick={handleInstallService}
            disabled={installingService}
            title="Install NejmaX Background Service once to use Full PC (TUN Mode) without Run as Administrator"
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyan-950/50 hover:bg-cyan-900/60 border border-cyan-700/50 text-cyan-300 text-xs font-medium transition cursor-pointer disabled:opacity-50"
          >
            <ServerCog className="w-3.5 h-3.5" />
            <span>{installingService ? 'Installing...' : 'Enable No-Admin TUN'}</span>
          </button>
        )}

        {/* Kill Switch Toggle Button */}
        <button
          onClick={() => setKillSwitchEnabled(!killSwitchEnabled)}
          title="Kill Switch: Block non-tunnel internet traffic if tunnel unexpectedly disconnects"
          className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium transition-all ${
            killSwitchEnabled
              ? 'bg-rose-950/40 border-rose-800/60 text-rose-300 hover:bg-rose-900/50'
              : 'bg-[#111113] border-zinc-800/90 text-zinc-400 hover:text-zinc-300'
          }`}
        >
          {killSwitchEnabled ? (
            <ShieldAlert className="w-3.5 h-3.5 text-rose-400 animate-pulse" />
          ) : (
            <Shield className="w-3.5 h-3.5 text-zinc-500" />
          )}
          <span>Kill Switch:</span>
          <span className="font-bold">{killSwitchEnabled ? 'ARMED' : 'OFF'}</span>
        </button>

        {/* Ping latency */}
        <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111113] border border-zinc-800/90 text-xs font-mono">
          <Wifi className="w-3.5 h-3.5 text-emerald-400" />
          <span className="text-zinc-400">Ping:</span>
          <span
            className={`font-semibold ${
              telemetry.pingMs < 60
                ? 'text-emerald-400'
                : telemetry.pingMs < 140
                ? 'text-amber-400'
                : 'text-rose-400'
            }`}
          >
            {telemetry.pingMs > 0 ? `${telemetry.pingMs}ms` : '--'}
          </span>
        </div>
      </div>

      {/* Network Traffic Pill */}
      <div className="flex items-center gap-4 text-xs font-mono text-zinc-300">
        <div className="flex items-center gap-1 text-zinc-400">
          <Activity className="w-3.5 h-3.5 text-indigo-400" />
          <span className="text-[11px] text-zinc-400">v1.0.0</span>
        </div>
      </div>
    </header>
  );
};
