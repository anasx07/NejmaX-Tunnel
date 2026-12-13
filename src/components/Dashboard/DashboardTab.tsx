import React, { useEffect, useState } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { TauriBridge } from '../../services/tauriBridge';
import {
  Power,
  RefreshCw,
  ArrowDown,
  ArrowUp,
  Activity,
  Globe,
  Cpu,
  Copy,
  Check,
  ChevronRight,
  Clock,
} from 'lucide-react';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 1)} ${sizes[i]}`;
}

function formatUptime(seconds: number): string {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  return `${hrs.toString().padStart(2, '0')}:${mins
    .toString()
    .padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
}

function Sparkline({ data, color }: { data: number[]; color: string }) {
  const max = Math.max(...data, 1024);
  const w = 160;
  const h = 28;
  const step = w / Math.max(data.length - 1, 1);
  const points = data
    .map((v, i) => `${(i * step).toFixed(1)},${(h - (v / max) * (h - 4) - 2).toFixed(1)}`)
    .join(' ');
  const areaPoints = `0,${h} ${points} ${w},${h}`;

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-7 overflow-visible mt-2">
      <polygon points={areaPoints} fill={color} fillOpacity="0.08" />
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={points}
      />
    </svg>
  );
}

export const DashboardTab: React.FC = () => {
  const {
    mode,
    setMode,
    tunnelState,
    toggleConnect,
    uptimeSeconds,
    telemetry,
    activeProfile,
    setActiveTab,
    testPing,
  } = useTunnel();

  const [exitIp, setExitIp] = useState<string | null>(null);
  const [isPinging, setIsPinging] = useState(false);
  const [copied, setCopied] = useState(false);
  const [downHistory, setDownHistory] = useState<number[]>(() => Array(30).fill(0));
  const [upHistory, setUpHistory] = useState<number[]>(() => Array(30).fill(0));

  useEffect(() => {
    setDownHistory((prev) => [...prev.slice(1), telemetry.downloadBytesPerSec]);
    setUpHistory((prev) => [...prev.slice(1), telemetry.uploadBytesPerSec]);
  }, [telemetry.downloadBytesPerSec, telemetry.uploadBytesPerSec]);

  useEffect(() => {
    if (tunnelState === 'connected') {
      TauriBridge.getExitIp().then(setExitIp);
    } else {
      setExitIp(null);
    }
  }, [tunnelState]);

  const isConnected = tunnelState === 'connected';
  const isConnecting = tunnelState === 'connecting';
  const isError = tunnelState === 'error';

  const handlePing = async () => {
    if (!activeProfile) return;
    setIsPinging(true);
    try {
      await testPing(activeProfile.id);
    } finally {
      setIsPinging(false);
    }
  };

  const handleCopyUri = () => {
    if (!activeProfile?.rawUri) return;
    navigator.clipboard.writeText(activeProfile.rawUri);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="flex-1 min-w-0 overflow-y-auto px-6 md:px-8 py-7 max-w-4xl w-full mx-auto flex flex-col gap-6">
      {/* Top Bar: Title + Routing Mode Segmented Control */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-zinc-100 tracking-tight">Overview</h1>
          <p className="text-xs text-zinc-500 mt-0.5">
            Manage your active tunnel connection and routing mode
          </p>
        </div>

        {/* Segmented Control */}
        <div className="inline-flex items-center p-1 rounded-lg bg-[#111113] border border-zinc-800/90">
          <button
            onClick={() => setMode('tun')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              mode === 'tun'
                ? 'bg-zinc-800 text-zinc-100 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>TUN Mode</span>
          </button>
          <button
            onClick={() => setMode('proxy')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              mode === 'proxy'
                ? 'bg-zinc-800 text-zinc-100 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            <span>System Proxy</span>
          </button>
        </div>
      </div>

      {/* Hero Connection Card */}
      <div className="rounded-xl bg-[#111113] border border-zinc-800/90 p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1.5 min-w-0">
          <div className="flex items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                isConnected
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                  : isConnecting
                  ? 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                  : isError
                  ? 'bg-rose-500/10 text-rose-400 border-rose-500/25'
                  : 'bg-zinc-800/80 text-zinc-400 border-zinc-700/60'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isConnected
                    ? 'bg-emerald-400'
                    : isConnecting
                    ? 'bg-amber-400 animate-pulse'
                    : isError
                    ? 'bg-rose-400'
                    : 'bg-zinc-500'
                }`}
              />
              {isConnected
                ? 'Connected'
                : isConnecting
                ? 'Connecting...'
                : isError
                ? 'Connection Failed'
                : 'Disconnected'}
            </span>

            {exitIp && (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-zinc-300">
                <Globe className="w-3 h-3 text-emerald-400" />
                {exitIp}
              </span>
            )}

            {isConnected && telemetry.pingMs === 0 && uptimeSeconds > 5 && (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-amber-500/10 border border-amber-500/25 text-[11px] font-medium text-amber-400">
                <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
                High Latency
              </span>
            )}
          </div>

          <div className="text-base font-semibold text-zinc-100 truncate mt-1">
            {activeProfile ? activeProfile.name : 'No Profile Selected'}
          </div>
          <div className="text-xs font-mono text-zinc-500 truncate">
            {activeProfile
              ? `${activeProfile.protocol.toUpperCase()} · ${activeProfile.server}:${activeProfile.port}`
              : 'Select or create a profile in the Profiles tab'}
          </div>
        </div>

        {/* Tactile Primary Action Button */}
        <button
          onClick={toggleConnect}
          disabled={!activeProfile}
          className={`shrink-0 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-medium transition-all cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
            isConnected
              ? 'bg-emerald-500/15 hover:bg-rose-500/15 text-emerald-400 hover:text-rose-400 border border-emerald-500/30 hover:border-rose-500/30'
              : isConnecting
              ? 'bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30'
              : 'bg-zinc-100 hover:bg-white text-zinc-950 shadow-sm'
          }`}
        >
          {isConnecting ? (
            <>
              <RefreshCw className="w-4 h-4 animate-spin" />
              <span>Cancel</span>
            </>
          ) : isConnected ? (
            <>
              <Power className="w-4 h-4" />
              <span>Disconnect</span>
            </>
          ) : (
            <>
              <Power className="w-4 h-4" />
              <span>Connect</span>
            </>
          )}
        </button>
      </div>

      {/* Metrics Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        {/* Download */}
        <div className="rounded-xl bg-[#111113] border border-zinc-800/90 p-4 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between text-xs text-zinc-500">
            <span>Download</span>
            <ArrowDown className="w-3.5 h-3.5 text-zinc-400" />
          </div>
          <div>
            <div className="text-xl font-semibold font-mono text-zinc-100 tracking-tight">
              {formatBytes(telemetry.downloadBytesPerSec)}/s
            </div>
            <div className="text-[11px] font-mono text-zinc-500 mt-1">
              Total {formatBytes(telemetry.totalDownloadedBytes)}
            </div>
            <Sparkline data={downHistory} color="#10B981" />
          </div>
        </div>

        {/* Upload */}
        <div className="rounded-xl bg-[#111113] border border-zinc-800/90 p-4 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between text-xs text-zinc-500">
            <span>Upload</span>
            <ArrowUp className="w-3.5 h-3.5 text-zinc-400" />
          </div>
          <div>
            <div className="text-xl font-semibold font-mono text-zinc-100 tracking-tight">
              {formatBytes(telemetry.uploadBytesPerSec)}/s
            </div>
            <div className="text-[11px] font-mono text-zinc-500 mt-1">
              Total {formatBytes(telemetry.totalUploadedBytes)}
            </div>
            <Sparkline data={upHistory} color="#A1A1AA" />
          </div>
        </div>

        {/* Latency & Session */}
        <div className="rounded-xl bg-[#111113] border border-zinc-800/90 p-4 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between text-xs text-zinc-500">
            <span>Latency</span>
            <button
              onClick={handlePing}
              disabled={isPinging || !activeProfile}
              className="inline-flex items-center gap-1 text-[11px] text-zinc-400 hover:text-zinc-200 transition-colors cursor-pointer"
              title="Measure ping"
            >
              <Activity className={`w-3.5 h-3.5 ${isPinging ? 'animate-spin text-amber-400' : ''}`} />
              <span>Test</span>
            </button>
          </div>
          <div>
            <div className="text-xl font-semibold font-mono text-zinc-100 tracking-tight">
              {telemetry.pingMs > 0
                ? `${telemetry.pingMs} ms`
                : activeProfile?.ping
                ? `${activeProfile.ping} ms`
                : '—'}
            </div>
            <div className="text-[11px] font-mono text-zinc-500 mt-1 flex items-center gap-1">
              <Clock className="w-3 h-3" />
              <span>{isConnected ? formatUptime(uptimeSeconds) : '00:00:00'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Active Configuration Details */}
      {activeProfile && (
        <div className="rounded-xl bg-[#111113] border border-zinc-800/90 overflow-hidden">
          <div className="px-4 py-3 border-b border-zinc-800/80 flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-300">Active Configuration</span>
            <div className="flex items-center gap-2">
              {activeProfile.rawUri && (
                <button
                  onClick={handleCopyUri}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/70 transition-colors cursor-pointer"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span>{copied ? 'Copied' : 'Copy URI'}</span>
                </button>
              )}
              <button
                onClick={() => setActiveTab('configs')}
                className="inline-flex items-center gap-0.5 px-2 py-1 rounded-md text-[11px] text-zinc-300 hover:bg-zinc-800/70 transition-colors cursor-pointer"
              >
                <span>Switch</span>
                <ChevronRight className="w-3 h-3" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-4 divide-x divide-zinc-800/80 text-xs">
            <div className="p-3.5">
              <div className="text-[11px] text-zinc-500">SNI / Host</div>
              <div className="font-mono text-zinc-200 truncate mt-1" title={activeProfile.sni || 'Direct'}>
                {activeProfile.sni || 'Direct'}
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-zinc-500">Security</div>
              <div className="font-mono text-zinc-200 uppercase mt-1">
                {activeProfile.security || 'None'}
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-zinc-500">Transport</div>
              <div className="font-mono text-zinc-200 uppercase mt-1">
                {activeProfile.transport || 'TCP'}
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-zinc-500">Core Engine</div>
              <div className="font-mono text-zinc-200 mt-1">
                {activeProfile.security?.toLowerCase() === 'reality'
                  ? 'Xray'
                  : activeProfile.protocol?.toLowerCase() === 'vless'
                  ? 'NejmaX Core'
                  : 'Sing-box'}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
