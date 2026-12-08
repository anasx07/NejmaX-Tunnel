import React from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { ArrowDownCircle, ArrowUpCircle, Database } from 'lucide-react';

export const SpeedGauge: React.FC = () => {
  const { telemetry, tunnelState } = useTunnel();

  const formatSpeed = (bytesPerSec: number) => {
    const bitsPerSec = bytesPerSec * 8;
    const mbps = (bitsPerSec / (1000 * 1000)).toFixed(1);

    if (bytesPerSec < 1024) {
      return { value: bytesPerSec.toFixed(0), unit: 'B/s', mbps: `${mbps} Mbps` };
    }
    if (bytesPerSec < 1024 * 1024) {
      return { value: (bytesPerSec / 1024).toFixed(1), unit: 'KB/s', mbps: `${mbps} Mbps` };
    }
    return { value: (bytesPerSec / (1024 * 1024)).toFixed(2), unit: 'MB/s', mbps: `${mbps} Mbps` };
  };

  const formatTotal = (bytes: number) => {
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(1)} KB`;
    }
    if (bytes < 1024 * 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  };

  const isConnected = tunnelState === 'connected';
  const dl = formatSpeed(isConnected ? telemetry.downloadBytesPerSec : 0);
  const ul = formatSpeed(isConnected ? telemetry.uploadBytesPerSec : 0);

  return (
    <div className="grid grid-cols-2 gap-4 w-full max-w-xl mx-auto">
      {/* Download Card */}
      <div className="relative overflow-hidden rounded-2xl bg-gradient-to-b from-slate-900/90 to-slate-950/90 border border-zinc-800/90 p-4 shadow-xl">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-2">
            <div className="p-2 rounded-xl bg-zinc-800/80 border border-cyan-500/20 text-zinc-300">
              <ArrowDownCircle className="w-5 h-5" />
            </div>
            <div>
              <span className="text-[11px] font-bold tracking-wider uppercase text-zinc-400">
                Download
              </span>
              <div className="text-[10px] text-zinc-500 flex items-center gap-1 font-mono">
                <Database className="w-2.5 h-2.5" />
                {formatTotal(telemetry.totalDownloadedBytes)}
              </div>
            </div>
          </div>
          {/* Animated activity indicator */}
          <div className="flex items-end gap-1 h-5">
            {[40, 70, 50, 90, 60].map((h, i) => (
              <span
                key={i}
                className={`w-1 rounded-full transition-all duration-300 ${
                  isConnected && telemetry.downloadBytesPerSec > 0
                    ? 'bg-cyan-400 animate-pulse'
                    : 'bg-zinc-900'
                }`}
                style={{
                  height: isConnected ? `${h}%` : '20%',
                  animationDelay: `${i * 120}ms`,
                }}
              />
            ))}
          </div>
        </div>

        <div className="mt-2 flex items-baseline justify-between font-mono">
          <div className="flex items-baseline gap-1.5">
            <span className="text-2xl font-black tracking-tight text-zinc-100">
              {dl.value}
            </span>
            <span className="text-xs font-bold text-zinc-300 uppercase tracking-wider">
              {dl.unit}
            </span>
          </div>
          {isConnected && (
            <span className="text-[11px] font-medium text-zinc-400 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-800/30">
              {dl.mbps}
            </span>
          )}
        </div>
      </div>

      {/* Upload Card */}
      <div className="relative overflow-hidden rounded-2xl bg-gradient-to-b from-slate-900/90 to-slate-950/90 border border-zinc-800/90 p-4 shadow-xl">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-2">
            <div className="p-2 rounded-xl bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
              <ArrowUpCircle className="w-5 h-5" />
            </div>
            <div>
              <span className="text-[11px] font-bold tracking-wider uppercase text-zinc-400">
                Upload
              </span>
              <div className="text-[10px] text-zinc-500 flex items-center gap-1 font-mono">
                <Database className="w-2.5 h-2.5" />
                {formatTotal(telemetry.totalUploadedBytes)}
              </div>
            </div>
          </div>
          {/* Animated activity indicator */}
          <div className="flex items-end gap-1 h-5">
            {[30, 60, 45, 80, 50].map((h, i) => (
              <span
                key={i}
                className={`w-1 rounded-full transition-all duration-300 ${
                  isConnected && telemetry.uploadBytesPerSec > 0
                    ? 'bg-indigo-400 animate-pulse'
                    : 'bg-zinc-900'
                }`}
                style={{
                  height: isConnected ? `${h}%` : '20%',
                  animationDelay: `${i * 150}ms`,
                }}
              />
            ))}
          </div>
        </div>

        <div className="mt-2 flex items-baseline justify-between font-mono">
          <div className="flex items-baseline gap-1.5">
            <span className="text-2xl font-black tracking-tight text-zinc-100">
              {ul.value}
            </span>
            <span className="text-xs font-bold text-indigo-400 uppercase tracking-wider">
              {ul.unit}
            </span>
          </div>
          {isConnected && (
            <span className="text-[11px] font-medium text-zinc-400 bg-indigo-950/40 px-2 py-0.5 rounded border border-indigo-800/30">
              {ul.mbps}
            </span>
          )}
        </div>
      </div>
    </div>
  );
};
