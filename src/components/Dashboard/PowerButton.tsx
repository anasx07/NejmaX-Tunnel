import React from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { Power, ShieldCheck, RefreshCw, AlertCircle } from 'lucide-react';

export const PowerButton: React.FC = () => {
  const { tunnelState, toggleConnect, uptimeSeconds } = useTunnel();

  const formatUptime = (seconds: number) => {
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    return `${hrs.toString().padStart(2, '0')}:${mins
      .toString()
      .padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  };

  const isConnected = tunnelState === 'connected';
  const isConnecting = tunnelState === 'connecting';
  const isError = tunnelState === 'error';

  return (
    <div className="flex flex-col items-center justify-center py-6 select-none">
      <div className="relative group">
        {/* Outer glowing pulsing halo */}
        <div
          className={`absolute -inset-4 rounded-full blur-2xl transition-all duration-700 pointer-events-none ${
            isConnected
              ? 'bg-emerald-500/25 opacity-100 scale-105'
              : isConnecting
              ? 'bg-amber-500/30 opacity-100 animate-pulse'
              : isError
              ? 'bg-rose-500/30 opacity-100'
              : 'bg-zinc-800/80 opacity-30 group-hover:opacity-60'
          }`}
        />

        {/* Outer orbital decorative ring */}
        <div
          className={`absolute -inset-2.5 rounded-full border border-dashed transition-all duration-1000 pointer-events-none ${
            isConnected
              ? 'border-emerald-500/40 animate-[spin_12s_linear_infinite]'
              : isConnecting
              ? 'border-amber-400/60 animate-[spin_3s_linear_infinite]'
              : 'border-zinc-800/90'
          }`}
        />

        {/* Main interactive button */}
        <button
          onClick={toggleConnect}
          title={isConnecting ? 'Click to cancel connection' : undefined}
          className={`relative w-44 h-44 rounded-full flex flex-col items-center justify-center p-6 transition-all duration-300 transform active:scale-95 shadow-2xl cursor-pointer ${
            isConnected
              ? 'bg-gradient-to-b from-emerald-950 via-slate-900 to-slate-950 border-2 border-emerald-500/80 shadow-[0_0_35px_rgba(16,185,129,0.35)] hover:border-emerald-400'
              : isConnecting
              ? 'bg-gradient-to-b from-amber-950/60 via-slate-900 to-slate-950 border-2 border-amber-500/70 shadow-[0_0_25px_rgba(245,158,11,0.3)] hover:border-amber-400'
              : isError
              ? 'bg-gradient-to-b from-rose-950/60 via-slate-900 to-slate-950 border-2 border-rose-500/70 shadow-[0_0_25px_rgba(244,63,94,0.3)]'
              : 'bg-gradient-to-b from-slate-850 via-slate-900 to-slate-950 border-2 border-zinc-800/90 hover:border-zinc-600 shadow-[0_0_25px_rgba(0,0,0,0.6)] group-hover:shadow-[0_0_25px_rgba(6,182,212,0.2)]'
          }`}
        >
          {/* Inner ring */}
          <div
            className={`w-28 h-28 rounded-full flex flex-col items-center justify-center transition-all ${
              isConnected
                ? 'bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 shadow-inner'
                : isConnecting
                ? 'bg-amber-500/15 border border-amber-500/30 text-amber-400'
                : isError
                ? 'bg-rose-500/15 border border-rose-500/30 text-rose-400'
                : 'bg-zinc-900/40 border border-zinc-800/90/50 text-zinc-400 group-hover:text-zinc-300 group-hover:border-zinc-600'
            }`}
          >
            {isConnecting ? (
              <RefreshCw className="w-12 h-12 animate-spin text-amber-400" />
            ) : isConnected ? (
              <Power className="w-12 h-12 text-emerald-400 animate-pulse" />
            ) : isError ? (
              <AlertCircle className="w-12 h-12 text-rose-400" />
            ) : (
              <Power className="w-12 h-12 text-zinc-400 group-hover:text-zinc-300 transition-colors" />
            )}
          </div>
        </button>
      </div>

      {/* Status label under button */}
      <div className="mt-5 text-center">
        <div className="flex items-center justify-center gap-2">
          {isConnected && <ShieldCheck className="w-4 h-4 text-emerald-400" />}
          <h2
            className={`text-sm font-bold tracking-widest uppercase ${
              isConnected
                ? 'text-emerald-400'
                : isConnecting
                ? 'text-amber-400'
                : isError
                ? 'text-rose-400'
                : 'text-zinc-400'
            }`}
          >
            {isConnected
              ? 'TUNNEL ACTIVE'
              : isConnecting
              ? 'CONNECTING...'
              : isError
              ? 'CONNECTION FAILED'
              : 'READY TO CONNECT'}
          </h2>
        </div>

        {isConnected ? (
          <div className="mt-1 text-xs font-mono font-semibold tracking-wider text-emerald-300/80 bg-emerald-950/40 px-3 py-1 rounded-full border border-emerald-800/50 inline-block">
            UPTIME {formatUptime(uptimeSeconds)}
          </div>
        ) : (
          <p className="mt-1 text-xs text-zinc-500 font-medium">
            Click power button to secure connection
          </p>
        )}
      </div>
    </div>
  );
};
