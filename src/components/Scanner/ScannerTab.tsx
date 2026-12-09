import React, { useState, useEffect } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { TauriBridge } from '../../services/tauriBridge';
import { ScanTargetResult } from '../../types';
import {
  Radar,
  Play,
  Square,
  RefreshCw,
  CheckCircle,
  XCircle,
  Copy,
  Check,
  Sparkles,
} from 'lucide-react';

const CF_ANYCAST_RANGES: Array<[number, number, number, number]> = [
  // [a, bMin, bMax, cMax] for a.b.c.d
  [104, 16, 31, 254],
  [172, 64, 67, 254],
  [162, 159, 159, 254],
  [188, 114, 114, 99],
];

function generateFreshCloudflareIps(count = 50): string[] {
  const ips = new Set<string>();
  while (ips.size < count) {
    const [a, bMin, bMax, cMax] =
      CF_ANYCAST_RANGES[Math.floor(Math.random() * CF_ANYCAST_RANGES.length)];
    const b = bMin + Math.floor(Math.random() * (bMax - bMin + 1));
    const cMin = a === 188 ? 96 : 1;
    const c = cMin + Math.floor(Math.random() * (cMax - cMin + 1));
    const d = 1 + Math.floor(Math.random() * 253);
    ips.add(`${a}.${b}.${c}.${d}`);
  }
  return Array.from(ips);
}

const PRESETS = [
  {
    name: 'Cloudflare Clean IPs (50+ Extended *6)',
    operator: 'Cloudflare',
    targets: [
      '104.18.37.127',
      '104.18.23.45',
      '104.18.32.10',
      '104.18.89.102',
      '104.18.10.20',
      '104.18.14.101',
      '104.18.25.88',
      '104.18.40.15',
      '104.18.52.77',
      '104.18.112.44',
      '104.16.89.201',
      '104.16.12.5',
      '104.16.51.111',
      '104.16.132.229',
      '104.16.133.229',
      '104.16.248.249',
      '104.16.249.249',
      '104.17.65.1',
      '104.17.105.45',
      '104.17.148.22',
      '104.17.210.12',
      '104.19.45.12',
      '104.19.142.33',
      '104.19.222.79',
      '104.20.15.88',
      '104.20.66.19',
      '104.21.32.19',
      '104.21.48.202',
      '104.21.75.14',
      '104.22.10.55',
      '104.24.10.10',
      '104.26.4.22',
      '104.26.10.228',
      '104.27.130.15',
      '162.159.128.233',
      '162.159.135.42',
      '162.159.136.234',
      '162.159.137.232',
      '162.159.138.6',
      '162.159.192.1',
      '172.64.150.12',
      '172.64.152.88',
      '172.64.155.140',
      '172.64.229.10',
      '172.65.32.248',
      '172.66.40.100',
      '172.67.70.194',
      '172.67.140.55',
      '172.67.182.20',
      '172.67.200.44',
      '188.114.96.3',
      '188.114.97.7',
      '188.114.98.12',
      '188.114.99.20',
    ],
  },
  {
    name: 'Google Clean IPs (216.239.x.x)',
    operator: 'Google',
    targets: [
      '216.239.32.10',
      '216.239.34.21',
      '216.239.36.1',
      '216.239.38.120',
      '172.217.168.206',
      '172.217.17.14',
      '142.250.200.46',
      '142.250.74.206',
    ],
  },
  {
    name: 'Orange Morocco Star 6 SNIs & Hosts',
    operator: 'Orange',
    targets: [
      'vpn.example.com',
      'live.vodafone.com',
      'orange.ma',
      'pass.orange.ma',
      'speedtest.net',
      'cname.orange.es',
      'api.orange.com',
    ],
  },
  {
    name: 'Maroc Telecom (IAM) Star 6 SNIs',
    operator: 'IAM',
    targets: [
      'instagram.com',
      'cdninstagram.com',
      'graph.instagram.com',
      'web.whatsapp.com',
      'fb.me',
      'm.facebook.com',
      'static.xx.fbcdn.net',
    ],
  },
  {
    name: 'Inwi / Win Star 6 TikTok SNIs',
    operator: 'Inwi',
    targets: [
      'v16-webapp-prime.tiktokcdn.com',
      'tiktokcdn.com',
      'inwi.ma',
      'win.ma',
      'teams.microsoft.com',
      'live.tiktok.com',
    ],
  },
];

export const ScannerTab: React.FC = () => {
  const { activeProfile, updateProfile, addLog } = useTunnel();
  const [selectedPreset, setSelectedPreset] = useState<number>(0);
  const [customTargets, setCustomTargets] = useState<string>(
    PRESETS[0].targets.join('\n')
  );
  const [targetPort, setTargetPort] = useState<number>(443);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [results, setResults] = useState<ScanTargetResult[]>([]);
  const [copiedHost, setCopiedHost] = useState<string | null>(null);

  // Listen to scan results from Tauri backend
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    TauriBridge.onScanResult((data) => {
      setResults((prev) => {
        const existingIdx = prev.findIndex((r) => r.host === data.host);
        const item: ScanTargetResult = {
          id: data.host,
          host: data.host,
          port: targetPort,
          latencyMs: data.latency_ms,
          status: data.status as any,
        };
        if (existingIdx >= 0) {
          const next = [...prev];
          next[existingIdx] = item;
          return next;
        } else {
          return [...prev, item];
        }
      });
    }).then((un) => (unlisten = un));

    return () => {
      if (unlisten) unlisten();
    };
  }, [targetPort]);

  const handleSelectPreset = (idx: number) => {
    setSelectedPreset(idx);
    setCustomTargets(PRESETS[idx].targets.join('\n'));
    setResults([]);
  };

  const handleStartScan = async () => {
    const lines = customTargets
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    if (lines.length === 0) return;

    setIsScanning(true);
    setResults(
      lines.map((h) => ({
        id: h,
        host: h,
        port: targetPort,
        latencyMs: null,
        status: 'pending',
      }))
    );

    addLog(`Started scanning ${lines.length} targets on port ${targetPort}...`, 'info');

    try {
      await TauriBridge.startScan(lines, targetPort);
      // Wait or auto-finish after reasonable delay if in mock
      setTimeout(() => {
        setIsScanning(false);
        addLog('Scanner completed target sweep.', 'info');
      }, lines.length * 160 + 600);
    } catch (err: any) {
      setIsScanning(false);
      addLog(`Scanner error: ${err?.message || err}`, 'error');
    }
  };

  const handleStopScan = () => {
    setIsScanning(false);
    addLog('Scanner stopped by user.', 'warn');
  };

  const applyAsServer = (host: string) => {
    if (!activeProfile) return;
    updateProfile({ ...activeProfile, server: host });
    addLog(`Applied [${host}] as Server IP for active profile [${activeProfile.name}]`, 'info');
  };

  const applyAsSni = (host: string) => {
    if (!activeProfile) return;
    updateProfile({ ...activeProfile, sni: host });
    addLog(`Applied [${host}] as SNI domain for active profile [${activeProfile.name}]`, 'info');
  };

  const copyHost = (host: string) => {
    navigator.clipboard.writeText(host);
    setCopiedHost(host);
    setTimeout(() => setCopiedHost(null), 1200);
  };

  const aliveCount = results.filter((r) => r.status === 'alive').length;
  const slowCount = results.filter((r) => r.status === 'slow').length;

  return (
    <div className="flex-1 overflow-y-auto px-6 py-6 max-w-4xl mx-auto w-full flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100 flex items-center gap-2">
            <Radar className="w-5 h-5 text-zinc-300" />
            <span>Clean IP & SNI Scanner</span>
          </h2>
          <p className="text-xs text-zinc-400">
            Find low-latency Cloudflare/Google clean IPs and operator SNI bypass hosts
          </p>
        </div>

        {/* Action Button */}
        <div className="flex items-center gap-2">
          {isScanning ? (
            <button
              onClick={handleStopScan}
              className="flex items-center justify-center gap-2 py-2 px-4 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs shadow-lg shadow-rose-950/40 transition cursor-pointer"
            >
              <Square className="w-4 h-4 fill-current" />
              <span>Stop Scan</span>
            </button>
          ) : (
            <button
              onClick={handleStartScan}
              className="flex items-center justify-center gap-2 py-2 px-4 rounded-xl bg-zinc-100 hover:bg-white text-zinc-950 font-medium text-xs shadow-sm transition cursor-pointer"
            >
              <Play className="w-4 h-4 fill-current" />
              <span>Start Scan</span>
            </button>
          )}
        </div>
      </div>

      {/* Preset selector pills */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl p-4 shadow-md">
        <label className="text-xs font-bold text-zinc-300 block mb-2 flex items-center gap-1.5">
          <Sparkles className="w-3.5 h-3.5 text-zinc-300" />
          <span>Morocco Network Presets:</span>
        </label>
        <div className="flex flex-wrap gap-2">
          {PRESETS.map((preset, idx) => (
            <button
              key={preset.name}
              onClick={() => handleSelectPreset(idx)}
              className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                selectedPreset === idx
                  ? 'bg-zinc-800 text-cyan-300 border border-zinc-600 shadow-sm'
                  : 'bg-zinc-900/50 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200 border border-transparent'
              }`}
            >
              {preset.name}
            </button>
          ))}
        </div>

        {/* Input & Port Grid */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mt-4">
          <div className="md:col-span-3">
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-semibold text-zinc-400">
                Targets (IPs or Domain Names, one per line):
              </label>
              <button
                type="button"
                onClick={() => {
                  const fresh = generateFreshCloudflareIps(50);
                  setCustomTargets(fresh.join('\n'));
                  addLog('Generated 50 fresh Cloudflare Anycast Clean IPs', 'info');
                }}
                disabled={isScanning}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-200 transition cursor-pointer disabled:opacity-50"
              >
                <Sparkles className="w-3 h-3 text-emerald-400" />
                Generate 50 Fresh CF IPs
              </button>
            </div>
            <textarea
              rows={4}
              value={customTargets}
              onChange={(e) => setCustomTargets(e.target.value)}
              className="w-full bg-[#09090B] border border-zinc-800/90/80 rounded-xl p-3 text-xs font-mono text-zinc-200 placeholder-slate-600 focus:outline-none focus:border-zinc-600"
              placeholder="e.g. 104.18.23.45&#10;vpn.example.com"
            />
          </div>

          <div className="flex flex-col justify-between">
            <div>
              <label className="text-xs font-semibold text-zinc-400 block mb-1">
                Target Port:
              </label>
              <select
                value={targetPort}
                onChange={(e) => setTargetPort(parseInt(e.target.value, 10))}
                className="w-full bg-[#09090B] border border-zinc-800/90/80 rounded-xl p-2.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
              >
                <option value={443}>443 (HTTPS / TLS)</option>
                <option value={80}>80 (HTTP Direct)</option>
                <option value={8080}>8080 (Proxy)</option>
                <option value={8443}>8443 (Alternate TLS)</option>
                <option value={2083}>2083 (Cloudflare SSL)</option>
              </select>
            </div>

            <div className="p-3 rounded-xl bg-[#09090B]/50 border border-zinc-800/90/60 text-xs">
              <span className="text-zinc-400 block mb-1 font-semibold">Stats:</span>
              <div className="flex justify-between text-zinc-300 font-mono">
                <span>Alive:</span>
                <span className="text-emerald-400 font-bold">{aliveCount}</span>
              </div>
              <div className="flex justify-between text-zinc-300 font-mono">
                <span>Slow:</span>
                <span className="text-amber-400 font-bold">{slowCount}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Results Table */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl overflow-hidden shadow-md">
        <div className="p-3 bg-[#09090B]/60 border-b border-zinc-800/90 flex items-center justify-between text-xs font-bold text-zinc-400 uppercase tracking-wider">
          <span>Scan Results ({results.length})</span>
          {isScanning && (
            <span className="flex items-center gap-1.5 text-zinc-300 font-mono text-[11px] lowercase">
              <RefreshCw className="w-3 h-3 animate-spin" /> scanning...
            </span>
          )}
        </div>

        <div className="divide-y divide-slate-800/60 max-h-96 overflow-y-auto">
          {results.length === 0 ? (
            <div className="p-8 text-center text-zinc-500 text-xs font-medium">
              Click &quot;Start Scan&quot; above to probe IP responsiveness and latency
            </div>
          ) : (
            results.map((res) => {
              const isAlive = res.status === 'alive';
              const isSlow = res.status === 'slow';
              return (
                <div
                  key={res.host}
                  className="p-3 flex items-center justify-between gap-3 hover:bg-slate-850/50 transition text-xs"
                >
                  <div className="flex items-center gap-3">
                    {isAlive ? (
                      <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : isSlow ? (
                      <CheckCircle className="w-4 h-4 text-amber-400 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-slate-600 shrink-0" />
                    )}
                    <div>
                      <span className="font-mono font-bold text-zinc-200">
                        {res.host}
                      </span>
                      <span className="text-zinc-500 text-[10px] ml-2 font-mono">
                        :{res.port}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    {/* Latency */}
                    <span
                      className={`font-mono font-bold text-xs ${
                        res.latencyMs !== null && res.latencyMs < 60
                          ? 'text-emerald-400'
                          : res.latencyMs !== null && res.latencyMs < 140
                          ? 'text-amber-400'
                          : 'text-zinc-500'
                      }`}
                    >
                      {res.latencyMs !== null ? `${res.latencyMs}ms` : '--'}
                    </span>

                    {/* Quick Apply Actions */}
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => applyAsServer(res.host)}
                        className="px-2 py-1 rounded bg-zinc-900 hover:bg-slate-750 text-zinc-300 hover:text-cyan-300 border border-zinc-800/90 text-[10px] font-semibold transition cursor-pointer"
                        title="Set as active profile server IP"
                      >
                        Use as IP
                      </button>
                      <button
                        onClick={() => applyAsSni(res.host)}
                        className="px-2 py-1 rounded bg-zinc-900 hover:bg-slate-750 text-zinc-300 hover:text-indigo-300 border border-zinc-800/90 text-[10px] font-semibold transition cursor-pointer"
                        title="Set as active profile SNI"
                      >
                        Use as SNI
                      </button>
                      <button
                        onClick={() => copyHost(res.host)}
                        className="p-1 rounded bg-zinc-900 hover:bg-slate-750 text-zinc-400 hover:text-white border border-zinc-800/90 transition cursor-pointer"
                        title="Copy host"
                      >
                        {copiedHost === res.host ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
