import React, { useState, useEffect, useMemo } from 'react';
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
  Gamepad2,
  Zap,
  Plus,
  RotateCcw,
  BookmarkPlus,
  BookmarkCheck,
  X,
} from 'lucide-react';

const SAVED_CLEAN_IPS_KEY = 'nejmax_iam_clean_ips';

// Proven Cloudflare subnets that work reliably on Maroc Telecom (IAM) *6
const IAM_STAR6_SUBNETS: Array<[number, number, number]> = [
  [104, 18, 37],
  [104, 18, 36],
  [104, 18, 32],
  [104, 18, 23],
  [104, 18, 10],
  [104, 18, 14],
  [104, 16, 12],
  [104, 16, 51],
  [104, 16, 132],
  [104, 16, 133],
  [104, 16, 248],
  [104, 16, 249],
  [188, 114, 96],
  [188, 114, 97],
  [188, 114, 98],
  [188, 114, 99],
];

const IAM_GOLDEN_SEEDS = [
  '104.18.23.1',
  '104.18.37.127',
  '104.18.23.45',
  '104.18.32.10',
  '104.18.10.20',
  '104.18.14.101',
  '104.16.12.5',
  '104.16.51.111',
  '104.16.132.229',
  '104.16.133.229',
  '104.16.248.249',
  '104.16.249.249',
  '188.114.96.3',
  '188.114.97.7',
  '188.114.98.12',
  '188.114.99.20',
];

function generateIamStar6Ips(count = 30): string[] {
  const ips = new Set<string>(IAM_GOLDEN_SEEDS.slice(0, Math.min(8, count)));
  while (ips.size < count) {
    const [a, b, c] =
      IAM_STAR6_SUBNETS[Math.floor(Math.random() * IAM_STAR6_SUBNETS.length)];
    const d = 1 + Math.floor(Math.random() * 253);
    ips.add(`${a}.${b}.${c}.${d}`);
  }
  return Array.from(ips);
}

const NEAR_EUROPE_MA_COLOS = new Set([
  'MRS', // Marseille (Oracle VPS region)
  'MAD', // Madrid
  'LIS', // Lisbon
  'BCN', // Barcelona
  'CMN', // Casablanca
  'RAK', // Marrakech
  'TNG', // Tangier
  'CDG', // Paris
  'LYS', // Lyon
  'BOD', // Bordeaux
]);

const CF_ANYCAST_RANGES: Array<[number, number, number, number]> = [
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
    name: 'IAM *6 Clean IPs (Verified)',
    operator: 'IAM',
    targets: IAM_GOLDEN_SEEDS,
  },
  {
    name: 'Cloudflare Extended (50+)',
    operator: 'Cloudflare',
    targets: [
      ...IAM_GOLDEN_SEEDS,
      '104.18.89.102',
      '104.18.25.88',
      '104.18.40.15',
      '104.18.52.77',
      '104.18.112.44',
      '104.16.89.201',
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
      '162.159.128.233',
      '162.159.135.42',
      '162.159.136.234',
      '162.159.137.232',
      '162.159.138.6',
      '172.64.150.12',
      '172.64.152.88',
      '172.67.70.194',
      '172.67.182.20',
      '172.67.200.44',
    ],
  },
  {
    name: 'Google Clean IPs',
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
    name: 'Orange *6 SNIs',
    operator: 'Orange',
    targets: [
      'vpn.example.com',
      'live.vodafone.com',
      'orange.ma',
      'pass.orange.ma',
      'speedtest.net',
      'api.orange.com',
    ],
  },
  {
    name: 'IAM *6 SNIs',
    operator: 'IAM',
    targets: [
      'instagram.com',
      'cdninstagram.com',
      'graph.instagram.com',
      'web.whatsapp.com',
      'fb.me',
      'm.facebook.com',
    ],
  },
  {
    name: 'Inwi *6 SNIs',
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
  const [scanMode, setScanMode] = useState<'quick' | 'gaming'>('gaming');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [results, setResults] = useState<ScanTargetResult[]>([]);
  const [copiedHost, setCopiedHost] = useState<string | null>(null);
  const [savedCleanIps, setSavedCleanIps] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem(SAVED_CLEAN_IPS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
          return parsed;
        }
      }
    } catch {
      // fallback to hardcoded defaults
    }
    return [...IAM_GOLDEN_SEEDS];
  });
  const [newCleanIp, setNewCleanIp] = useState<string>('');

  useEffect(() => {
    try {
      localStorage.setItem(SAVED_CLEAN_IPS_KEY, JSON.stringify(savedCleanIps));
    } catch {
      // ignore storage errors
    }
  }, [savedCleanIps]);

  const addToCleanIpList = (host: string) => {
    const cleaned = host.trim();
    if (!cleaned) return;
    setSavedCleanIps((prev) => {
      if (prev.includes(cleaned)) return prev;
      addLog(`Saved [${cleaned}] to Clean IP List`, 'info');
      return [cleaned, ...prev];
    });
  };

  const removeFromCleanIpList = (host: string) => {
    setSavedCleanIps((prev) => prev.filter((ip) => ip !== host));
  };

  const resetCleanIpList = () => {
    setSavedCleanIps([...IAM_GOLDEN_SEEDS]);
    addLog('Restored default hardcoded IAM *6 Clean IP List', 'info');
  };

  const handleAddCleanIpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newCleanIp.trim();
    if (!cleaned) return;
    if (savedCleanIps.includes(cleaned)) {
      addLog(`[${cleaned}] is already in your Clean IP List`, 'warn');
      return;
    }
    addToCleanIpList(cleaned);
    setNewCleanIp('');
  };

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
          jitterMs: data.jitter_ms ?? null,
          lossPct: data.loss_pct ?? null,
          samples: data.samples ?? null,
          colo: data.colo ?? null,
          status: data.status as ScanTargetResult['status'],
        };
        if (existingIdx >= 0) {
          const next = [...prev];
          next[existingIdx] = item;
          return next;
        }
        return [...prev, item];
      });
    }).then((un) => (unlisten = un));

    return () => {
      if (unlisten) unlisten();
    };
  }, [targetPort]);

  const sortedResults = useMemo(() => {
    return [...results].sort((a, b) => {
      const aPending = a.status === 'pending' ? 1 : 0;
      const bPending = b.status === 'pending' ? 1 : 0;
      if (aPending !== bPending) return aPending - bPending;

      const aLoss = a.lossPct ?? (a.status === 'alive' || a.status === 'slow' ? 0 : 100);
      const bLoss = b.lossPct ?? (b.status === 'alive' || b.status === 'slow' ? 0 : 100);
      if (aLoss !== bLoss) return aLoss - bLoss;

      const aJit = a.jitterMs ?? 0;
      const bJit = b.jitterMs ?? 0;
      if (aJit !== bJit) return aJit - bJit;

      return (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999);
    });
  }, [results]);

  const handleSelectPreset = (idx: number) => {
    setSelectedPreset(idx);
    setCustomTargets(PRESETS[idx].targets.join('\n'));
    setResults([]);
  };

  const handleStartScan = async () => {
    const lines = Array.from(
      new Set(
        customTargets
          .split('\n')
          .map((l) => l.trim())
          .filter((l) => l.length > 0)
      )
    );

    if (lines.length === 0) return;

    const probes = scanMode === 'gaming' ? 10 : 1;
    setIsScanning(true);
    setResults(
      lines.map((h) => ({
        id: h,
        host: h,
        port: targetPort,
        latencyMs: null,
        jitterMs: null,
        lossPct: null,
        samples: probes,
        status: 'pending',
      }))
    );

    addLog(
      scanMode === 'gaming'
        ? `Started Gaming Jitter Scan (${probes}x probes/IP) on ${lines.length} targets (port ${targetPort})...`
        : `Started Quick Scan on ${lines.length} targets (port ${targetPort})...`,
      'info'
    );

    try {
      await TauriBridge.startScan(lines, targetPort, probes, activeProfile?.sni);
      if (TauriBridge.checkIsTauri()) {
        setIsScanning(false);
        addLog('Scanner completed target sweep.', 'info');
      } else {
        setTimeout(() => {
          setIsScanning(false);
          addLog('Scanner completed target sweep.', 'info');
        }, lines.length * 160 + 400);
      }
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
    addLog(`Applied [${host}] as Server IP for [${activeProfile.name}]`, 'info');
  };

  const applyAsSni = (host: string) => {
    if (!activeProfile) return;
    updateProfile({ ...activeProfile, sni: host });
    addLog(`Applied [${host}] as SNI for [${activeProfile.name}]`, 'info');
  };

  const copyHost = (host: string) => {
    navigator.clipboard.writeText(host);
    setCopiedHost(host);
    setTimeout(() => setCopiedHost(null), 1200);
  };

  const aliveCount = results.filter((r) => r.status === 'alive').length;
  const slowCount = results.filter((r) => r.status === 'slow').length;

  return (
    <div className="flex-1 min-w-0 overflow-y-auto px-6 py-6 max-w-4xl mx-auto w-full flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100 flex items-center gap-2">
            <Radar className="w-5 h-5 text-zinc-300" />
            <span>Clean IP &amp; Gaming Scanner</span>
          </h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Find low-jitter, 0% packet-loss IAM *6 Clean IPs for eFootball &amp; browsing
          </p>
        </div>

        <div className="flex items-center gap-2">
          {/* Scan Mode Segmented Control */}
          <div className="inline-flex items-center p-0.5 rounded-lg bg-[#111113] border border-zinc-800/90">
            <button
              type="button"
              onClick={() => setScanMode('quick')}
              disabled={isScanning}
              className={`flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium transition cursor-pointer disabled:opacity-50 ${
                scanMode === 'quick'
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Zap className="w-3 h-3" />
              <span>Quick (1x)</span>
            </button>
            <button
              type="button"
              onClick={() => setScanMode('gaming')}
              disabled={isScanning}
              className={`flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium transition cursor-pointer disabled:opacity-50 ${
                scanMode === 'gaming'
                  ? 'bg-zinc-800 text-emerald-400'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Gamepad2 className="w-3 h-3" />
              <span>Gaming Jitter (10x)</span>
            </button>
          </div>

          {isScanning ? (
            <button
              onClick={handleStopScan}
              className="flex items-center justify-center gap-1.5 py-2 px-4 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-medium text-xs transition cursor-pointer"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>Stop</span>
            </button>
          ) : (
            <button
              onClick={handleStartScan}
              className="flex items-center justify-center gap-1.5 py-2 px-4 rounded-lg bg-zinc-100 hover:bg-white text-zinc-950 font-medium text-xs transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Start Scan</span>
            </button>
          )}
        </div>
      </div>

      {/* Persistent Saved Clean IP List (separated from Generated IPs) */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold text-zinc-200 flex items-center gap-1.5">
              <BookmarkCheck className="w-3.5 h-3.5 text-emerald-400" />
              My Clean IP List ({savedCleanIps.length})
            </h3>
            <p className="text-[11px] text-zinc-500 mt-0.5">
              Saved separately from generated IPs — persists across restarts
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setCustomTargets(savedCleanIps.join('\n'));
                setResults([]);
                addLog(`Loaded ${savedCleanIps.length} saved Clean IPs into scanner`, 'info');
              }}
              disabled={isScanning || savedCleanIps.length === 0}
              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-200 transition cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3 h-3 text-emerald-400" />
              Load into Scanner
            </button>
            <button
              type="button"
              onClick={resetCleanIpList}
              title="Restore default hardcoded IAM *6 Clean IPs"
              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-400 hover:text-zinc-200 transition cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              Reset Default
            </button>
          </div>
        </div>

        <form onSubmit={handleAddCleanIpSubmit} className="flex items-center gap-2">
          <input
            type="text"
            value={newCleanIp}
            onChange={(e) => setNewCleanIp(e.target.value)}
            placeholder="Add Clean IP manually (e.g. 104.18.23.1)"
            className="flex-1 bg-[#09090B] border border-zinc-800/90 rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
          />
          <button
            type="submit"
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-medium transition cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Add IP
          </button>
        </form>

        <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto pt-0.5">
          {savedCleanIps.length === 0 ? (
            <span className="text-[11px] text-zinc-500">
              List is empty. Add an IP above or click &quot;Reset Default&quot;.
            </span>
          ) : (
            savedCleanIps.map((ip) => (
              <span
                key={ip}
                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-[#09090B] border border-zinc-800 text-[11px] font-mono text-zinc-200"
              >
                <button
                  type="button"
                  onClick={() => applyAsServer(ip)}
                  title="Use as active profile server IP"
                  className="hover:text-emerald-400 transition cursor-pointer"
                >
                  {ip}
                </button>
                <button
                  type="button"
                  onClick={() => removeFromCleanIpList(ip)}
                  title={`Remove ${ip} from Clean IP List`}
                  className="text-zinc-600 hover:text-rose-400 transition cursor-pointer"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))
          )}
        </div>
      </div>

      {/* Presets & Generators (Temporary Workspace) */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
          <span className="text-xs font-semibold text-zinc-300 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-zinc-400" />
            Network Presets
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                const iamIps = generateIamStar6Ips(30);
                setSelectedPreset(0);
                setCustomTargets(iamIps.join('\n'));
                setResults([]);
                addLog('Generated 30 IAM *6 verified-subnet Clean IPs', 'info');
              }}
              disabled={isScanning}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/25 text-[11px] font-medium text-emerald-400 transition cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="w-3 h-3" />
              Generate 30 IAM *6 IPs
            </button>
            <button
              type="button"
              onClick={() => {
                const fresh = generateFreshCloudflareIps(50);
                setSelectedPreset(1);
                setCustomTargets(fresh.join('\n'));
                setResults([]);
                addLog('Generated 50 random Cloudflare Anycast IPs', 'info');
              }}
              disabled={isScanning}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-300 transition cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="w-3 h-3 text-zinc-400" />
              50 Random CF IPs
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map((preset, idx) => (
            <button
              key={preset.name}
              onClick={() => handleSelectPreset(idx)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer border ${
                selectedPreset === idx
                  ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                  : 'bg-zinc-900/60 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200 border-transparent'
              }`}
            >
              {preset.name}
            </button>
          ))}
        </div>

        {/* Input & Port Grid */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mt-4">
          <div className="md:col-span-3">
            <label className="text-xs font-medium text-zinc-400 block mb-1">
              Targets (one IP or domain per line):
            </label>
            <textarea
              rows={4}
              value={customTargets}
              onChange={(e) => setCustomTargets(e.target.value)}
              className="w-full bg-[#09090B] border border-zinc-800/90 rounded-lg p-3 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
              placeholder="e.g. 104.18.37.127&#10;188.114.99.20"
            />
          </div>

          <div className="flex flex-col justify-between gap-2">
            <div>
              <label className="text-xs font-medium text-zinc-400 block mb-1">
                Target Port:
              </label>
              <select
                value={targetPort}
                onChange={(e) => setTargetPort(parseInt(e.target.value, 10))}
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-lg p-2.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
              >
                <option value={443}>443 (HTTPS / TLS)</option>
                <option value={80}>80 (HTTP Direct)</option>
                <option value={8080}>8080 (Proxy)</option>
                <option value={8443}>8443 (Alternate TLS)</option>
                <option value={2083}>2083 (Cloudflare SSL)</option>
              </select>
            </div>

            <div className="p-3 rounded-lg bg-[#09090B] border border-zinc-800/80 text-xs">
              <div className="flex justify-between text-zinc-300 font-mono">
                <span className="text-zinc-500">Stable:</span>
                <span className="text-emerald-400 font-semibold">{aliveCount}</span>
              </div>
              <div className="flex justify-between text-zinc-300 font-mono mt-0.5">
                <span className="text-zinc-500">Unstable:</span>
                <span className="text-amber-400 font-semibold">{slowCount}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Results Table */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-xl overflow-hidden">
        <div className="p-3 bg-[#09090B]/70 border-b border-zinc-800/90 flex items-center justify-between text-[11px] font-semibold text-zinc-400 uppercase tracking-wider">
          <span>
            Scan Results ({results.length}){' '}
            {scanMode === 'gaming' && (
              <span className="text-emerald-400 normal-case font-normal ml-1">
                · sorted by best stability (Loss% → Jitter → Avg)
              </span>
            )}
          </span>
          {isScanning && (
            <span className="flex items-center gap-1.5 text-zinc-300 font-mono text-[11px] lowercase">
              <RefreshCw className="w-3 h-3 animate-spin" />
              {scanMode === 'gaming' ? 'probing 10x...' : 'scanning...'}
            </span>
          )}
        </div>

        <div className="divide-y divide-zinc-800/70 max-h-96 overflow-y-auto">
          {sortedResults.length === 0 ? (
            <div className="p-8 text-center text-zinc-500 text-xs">
              Click &quot;Generate 30 IAM *6 IPs&quot; then &quot;Start Scan&quot; to find the lowest-jitter IP for eFootball
            </div>
          ) : (
            sortedResults.map((res) => {
              const isAlive = res.status === 'alive';
              const isSlow = res.status === 'slow';
              const showGaming = scanMode === 'gaming' || res.jitterMs !== null;
              return (
                <div
                  key={res.host}
                  className="p-3 flex flex-wrap items-center justify-between gap-3 hover:bg-zinc-900/50 transition text-xs"
                >
                  <div className="flex items-center gap-2.5">
                    {res.status === 'pending' ? (
                      <RefreshCw className="w-3.5 h-3.5 text-zinc-500 animate-spin shrink-0" />
                    ) : isAlive ? (
                      <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : isSlow ? (
                      <CheckCircle className="w-4 h-4 text-amber-400 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-zinc-600 shrink-0" />
                    )}
                    <div>
                      <span className="font-mono font-semibold text-zinc-200">
                        {res.host}
                      </span>
                      <span className="text-zinc-600 text-[10px] ml-1.5 font-mono">
                        :{res.port}
                      </span>
                      {res.colo && (
                        <span
                          title={
                            NEAR_EUROPE_MA_COLOS.has(res.colo)
                              ? `Cloudflare PoP: ${res.colo} (Close to Morocco / Oracle EU)`
                              : `Cloudflare PoP: ${res.colo} (Distant route)`
                          }
                          className={`ml-2 inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold border ${
                            NEAR_EUROPE_MA_COLOS.has(res.colo)
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                              : 'bg-zinc-900 text-zinc-400 border-zinc-800'
                          }`}
                        >
                          {res.colo}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    {showGaming && res.status !== 'pending' && (
                      <>
                        <div className="text-right">
                          <div className="text-[9px] text-zinc-500 uppercase">Jitter</div>
                          <div
                            className={`font-mono font-semibold text-xs ${
                              res.jitterMs !== null && res.jitterMs !== undefined && res.jitterMs <= 15
                                ? 'text-emerald-400'
                                : res.jitterMs !== null && res.jitterMs !== undefined && res.jitterMs <= 35
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {res.jitterMs !== null && res.jitterMs !== undefined ? `${res.jitterMs}ms` : '--'}
                          </div>
                        </div>

                        <div className="text-right">
                          <div className="text-[9px] text-zinc-500 uppercase">Loss</div>
                          <div
                            className={`font-mono font-semibold text-xs ${
                              res.lossPct === 0
                                ? 'text-emerald-400'
                                : res.lossPct !== null && res.lossPct !== undefined && res.lossPct <= 20
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {res.lossPct !== null && res.lossPct !== undefined ? `${res.lossPct}%` : '--'}
                          </div>
                        </div>
                      </>
                    )}

                    <div className="text-right min-w-[44px]">
                      <div className="text-[9px] text-zinc-500 uppercase">
                        {showGaming ? 'Avg' : 'Ping'}
                      </div>
                      <div
                        className={`font-mono font-semibold text-xs ${
                          res.latencyMs !== null && res.latencyMs < 90
                            ? 'text-emerald-400'
                            : res.latencyMs !== null && res.latencyMs < 180
                            ? 'text-amber-400'
                            : 'text-zinc-500'
                        }`}
                      >
                        {res.latencyMs !== null && res.latencyMs < 999 ? `${res.latencyMs}ms` : '--'}
                      </div>
                    </div>

                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => addToCleanIpList(res.host)}
                        disabled={savedCleanIps.includes(res.host)}
                        className={`flex items-center gap-1 px-2 py-1 rounded-md border text-[10px] font-medium transition ${
                          savedCleanIps.includes(res.host)
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25 cursor-default'
                            : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-emerald-400 border-zinc-800 cursor-pointer'
                        }`}
                        title={
                          savedCleanIps.includes(res.host)
                            ? 'Already in your Clean IP List'
                            : 'Send to My Clean IP List'
                        }
                      >
                        {savedCleanIps.includes(res.host) ? (
                          <>
                            <BookmarkCheck className="w-3 h-3" />
                            <span>Saved</span>
                          </>
                        ) : (
                          <>
                            <BookmarkPlus className="w-3 h-3" />
                            <span>Save</span>
                          </>
                        )}
                      </button>
                      <button
                        onClick={() => applyAsServer(res.host)}
                        className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-zinc-100 border border-zinc-800 text-[10px] font-medium transition cursor-pointer"
                        title="Set as active profile server IP"
                      >
                        Use IP
                      </button>
                      <button
                        onClick={() => applyAsSni(res.host)}
                        className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-zinc-100 border border-zinc-800 text-[10px] font-medium transition cursor-pointer"
                        title="Set as active profile SNI"
                      >
                        Use SNI
                      </button>
                      <button
                        onClick={() => copyHost(res.host)}
                        className="p-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-100 border border-zinc-800 transition cursor-pointer"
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
