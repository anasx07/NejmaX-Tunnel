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

const COLO_CITY_NAMES: Record<string, string> = {
  // Morocco
  CMN: 'Casablanca',
  RAK: 'Marrakech',
  TNG: 'Tangier',
  RBA: 'Rabat',
  // Europe (closest to Morocco & Oracle EU)
  MRS: 'Marseille',
  MAD: 'Madrid',
  LIS: 'Lisbon',
  BCN: 'Barcelona',
  CDG: 'Paris',
  LYS: 'Lyon',
  BOD: 'Bordeaux',
  TLS: 'Toulouse',
  LHR: 'London',
  MAN: 'Manchester',
  AMS: 'Amsterdam',
  FRA: 'Frankfurt',
  MUC: 'Munich',
  DUS: 'Düsseldorf',
  BRU: 'Brussels',
  ZRH: 'Zurich',
  GVA: 'Geneva',
  MXP: 'Milan',
  FCO: 'Rome',
  VIE: 'Vienna',
  WAW: 'Warsaw',
  PRG: 'Prague',
  CPH: 'Copenhagen',
  ARN: 'Stockholm',
  OSL: 'Oslo',
  DUB: 'Dublin',
  // North America / Other common
  IAD: 'Ashburn',
  EWR: 'Newark',
  JFK: 'New York',
  MIA: 'Miami',
  ATL: 'Atlanta',
  ORD: 'Chicago',
  DFW: 'Dallas',
  LAX: 'Los Angeles',
  SJC: 'San Jose',
  YYZ: 'Toronto',
  GRU: 'São Paulo',
  DXB: 'Dubai',
  IST: 'Istanbul',
  CAI: 'Cairo',
  SIN: 'Singapore',
  HKG: 'Hong Kong',
  NRT: 'Tokyo',
};

function formatColoLabel(colo: string): string {
  return COLO_CITY_NAMES[colo] || colo;
}

const NEAR_EUROPE_MA_COLOS = new Set([
  'MRS',
  'MAD',
  'LIS',
  'BCN',
  'CMN',
  'RAK',
  'TNG',
  'CDG',
  'LYS',
  'BOD',
]);

const CF_ANYCAST_RANGES: Array<[number, number, number, number]> = [
  [104, 16, 31, 254],
  [172, 64, 67, 254],
  [162, 159, 159, 254],
  [188, 114, 114, 99],
];

function generateIamStar6Ips(count = 30): string[] {
  const ips = new Set<string>();
  while (ips.size < count) {
    const [a, b, c] =
      IAM_STAR6_SUBNETS[Math.floor(Math.random() * IAM_STAR6_SUBNETS.length)];
    const d = 1 + Math.floor(Math.random() * 253);
    ips.add(`${a}.${b}.${c}.${d}`);
  }
  return Array.from(ips);
}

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
    name: 'Cloudflare (50+)',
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
    name: 'Google',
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
    name: 'IAM *6 SNIs',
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
    name: 'Orange *6 SNIs',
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
    name: 'Inwi *6 SNIs',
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

type ScannerSubTab = 'saved' | 'discover';

export const ScannerTab: React.FC = () => {
  const { activeProfile, updateProfile, addLog, tunnelState } = useTunnel();
  const [subTab, setSubTab] = useState<ScannerSubTab>('saved');
  const [selectedPreset, setSelectedPreset] = useState<number>(0);
  const [customTargets, setCustomTargets] = useState<string>(() =>
    generateIamStar6Ips(30).join('\n')
  );
  const [targetPort, setTargetPort] = useState<number>(443);
  const [scanMode, setScanMode] = useState<'quick' | 'gaming'>('gaming');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [results, setResults] = useState<ScanTargetResult[]>([]);
  const [lastScanSource, setLastScanSource] = useState<ScannerSubTab | null>(null);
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
      // fallback
    }
    return [...IAM_GOLDEN_SEEDS];
  });
  const [newCleanIp, setNewCleanIp] = useState<string>('');

  useEffect(() => {
    try {
      localStorage.setItem(SAVED_CLEAN_IPS_KEY, JSON.stringify(savedCleanIps));
    } catch {
      // ignore
    }
  }, [savedCleanIps]);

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

  const runScan = async (targets: string[], source: ScannerSubTab) => {
    const unique = Array.from(new Set(targets.map((t) => t.trim()).filter(Boolean)));
    if (unique.length === 0) return;

    const probes = scanMode === 'gaming' ? 10 : 1;
    setLastScanSource(source);
    setIsScanning(true);
    setResults(
      unique.map((h) => ({
        id: h,
        host: h,
        port: targetPort,
        latencyMs: null,
        jitterMs: null,
        lossPct: null,
        samples: probes,
        colo: null,
        status: 'pending',
      }))
    );

    addLog(
      scanMode === 'gaming'
        ? `Gaming Jitter Scan (${probes}x) on ${unique.length} ${source === 'saved' ? 'saved' : 'generated'} targets...`
        : `Quick Scan on ${unique.length} ${source === 'saved' ? 'saved' : 'generated'} targets...`,
      'info'
    );

    try {
      await TauriBridge.startScan(unique, targetPort, probes, activeProfile?.sni);
      if (TauriBridge.checkIsTauri()) {
        setIsScanning(false);
        addLog('Scanner completed.', 'info');
      } else {
        setTimeout(() => {
          setIsScanning(false);
          addLog('Scanner completed.', 'info');
        }, unique.length * 160 + 400);
      }
    } catch (err: any) {
      setIsScanning(false);
      addLog(`Scanner error: ${err?.message || err}`, 'error');
    }
  };

  const handlePrimaryScan = () => {
    if (subTab === 'saved') {
      runScan(savedCleanIps, 'saved');
    } else {
      runScan(customTargets.split('\n'), 'discover');
    }
  };

  const handleAddCleanIpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newCleanIp.trim();
    if (!cleaned) return;
    if (savedCleanIps.includes(cleaned)) {
      addLog(`[${cleaned}] is already in My Clean IPs`, 'warn');
      return;
    }
    setSavedCleanIps((prev) => [cleaned, ...prev]);
    addLog(`Added [${cleaned}] to My Clean IPs`, 'info');
    setNewCleanIp('');
  };

  const addToCleanIpList = (host: string) => {
    const cleaned = host.trim();
    if (!cleaned || savedCleanIps.includes(cleaned)) return;
    setSavedCleanIps((prev) => [cleaned, ...prev]);
    addLog(`Saved [${cleaned}] to My Clean IPs`, 'info');
  };

  const removeFromCleanIpList = (host: string) => {
    setSavedCleanIps((prev) => prev.filter((ip) => ip !== host));
  };

  const resetCleanIpList = () => {
    setSavedCleanIps([...IAM_GOLDEN_SEEDS]);
    addLog('Restored default IAM *6 Clean IPs', 'info');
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
            <span>Clean IP Scanner</span>
          </h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Find low-jitter, 0% loss Cloudflare IPs and closest PoP routes
          </p>
        </div>

        <div className="flex items-center gap-2">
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
              Quick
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
              Gaming (10x)
            </button>
          </div>

          {isScanning ? (
            <button
              onClick={() => {
                setIsScanning(false);
                addLog('Scanner stopped.', 'warn');
              }}
              className="flex items-center gap-1.5 py-2 px-4 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-medium text-xs transition cursor-pointer"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              Stop
            </button>
          ) : (
            <button
              onClick={handlePrimaryScan}
              className="flex items-center gap-1.5 py-2 px-4 rounded-lg bg-zinc-100 hover:bg-white text-zinc-950 font-medium text-xs transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              {subTab === 'saved' ? 'Scan Saved IPs' : 'Start Scan'}
            </button>
          )}
        </div>
      </div>

      {/* Warn if VPN is connected (TUN intercepts probes -> fake 0-1ms pings) */}
      {tunnelState === 'connected' && (
        <div className="rounded-lg bg-amber-500/10 border border-amber-500/25 px-3.5 py-2 text-xs text-amber-300">
          VPN is currently connected — disconnect before scanning so pings, jitter, and PoP cities reflect your real network instead of local 0–1ms TUN responses.
        </div>
      )}

      {/* Sub-Tab Bar (Strictly separates Saved Clean IPs from Generated / Temporary Targets) */}
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800/80">
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setSubTab('saved')}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 transition cursor-pointer -mb-px flex items-center gap-1.5 ${
              subTab === 'saved'
                ? 'border-emerald-400 text-zinc-100'
                : 'border-transparent text-zinc-500 hover:text-zinc-300'
            }`}
          >
            <BookmarkCheck className="w-3.5 h-3.5" />
            <span>My Clean IPs</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-400">
              {savedCleanIps.length}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab('discover')}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 transition cursor-pointer -mb-px flex items-center gap-1.5 ${
              subTab === 'discover'
                ? 'border-emerald-400 text-zinc-100'
                : 'border-transparent text-zinc-500 hover:text-zinc-300'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Discover &amp; Generate</span>
          </button>
        </div>

        <div className="flex items-center gap-2 pb-1.5">
          <span className="text-[10px] text-zinc-500 uppercase font-medium">Port</span>
          <select
            value={targetPort}
            onChange={(e) => setTargetPort(parseInt(e.target.value, 10))}
            className="bg-[#111113] border border-zinc-800 rounded-md px-2 py-1 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
          >
            <option value={443}>443</option>
            <option value={80}>80</option>
            <option value={8080}>8080</option>
            <option value={8443}>8443</option>
            <option value={2083}>2083</option>
          </select>
        </div>
      </div>

      {/* Focused Active Workspace Card */}
      {subTab === 'saved' ? (
        <div className="bg-[#111113] border border-zinc-800/90 rounded-xl p-4 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-zinc-400">
              Your persistent IAM *6 Clean IPs. Click any IP to apply it to your active profile.
            </p>
            <button
              type="button"
              onClick={resetCleanIpList}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-400 hover:text-zinc-200 transition cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              Reset Default
            </button>
          </div>

          <form onSubmit={handleAddCleanIpSubmit} className="flex items-center gap-2">
            <input
              type="text"
              value={newCleanIp}
              onChange={(e) => setNewCleanIp(e.target.value)}
              placeholder="Add IP (e.g. 104.18.23.1)"
              className="flex-1 bg-[#09090B] border border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
            />
            <button
              type="submit"
              className="flex items-center gap-1 px-3 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-100 text-xs font-medium transition cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Add
            </button>
          </form>

          <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
            {savedCleanIps.length === 0 ? (
              <span className="text-xs text-zinc-500 py-2">
                No saved IPs. Add one above or click &quot;Reset Default&quot;.
              </span>
            ) : (
              savedCleanIps.map((ip) => (
                <span
                  key={ip}
                  className="inline-flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-md bg-[#09090B] border border-zinc-800 text-[11px] font-mono text-zinc-200 hover:border-zinc-700 transition"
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
                    title="Remove"
                    className="text-zinc-600 hover:text-rose-400 transition cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))
            )}
          </div>
        </div>
      ) : (
        <div className="bg-[#111113] border border-zinc-800/90 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => {
                  const ips = generateIamStar6Ips(30);
                  setCustomTargets(ips.join('\n'));
                  setResults([]);
                  addLog('Generated 30 IAM *6 subnet IPs', 'info');
                }}
                disabled={isScanning}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/25 text-[11px] font-medium text-emerald-400 transition cursor-pointer disabled:opacity-50"
              >
                <Sparkles className="w-3 h-3" />
                Generate 30 IAM *6
              </button>
              <button
                type="button"
                onClick={() => {
                  const ips = generateFreshCloudflareIps(50);
                  setCustomTargets(ips.join('\n'));
                  setResults([]);
                  addLog('Generated 50 random Cloudflare IPs', 'info');
                }}
                disabled={isScanning}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-300 transition cursor-pointer disabled:opacity-50"
              >
                50 Random CF
              </button>
            </div>

            <div className="flex flex-wrap gap-1">
              {PRESETS.map((preset, idx) => (
                <button
                  key={preset.name}
                  type="button"
                  onClick={() => {
                    setSelectedPreset(idx);
                    setCustomTargets(preset.targets.join('\n'));
                    setResults([]);
                  }}
                  className={`px-2 py-1 rounded-md text-[11px] font-medium transition cursor-pointer ${
                    selectedPreset === idx
                      ? 'bg-zinc-800 text-zinc-100'
                      : 'text-zinc-500 hover:text-zinc-200 hover:bg-zinc-900'
                  }`}
                >
                  {preset.name}
                </button>
              ))}
            </div>
          </div>

          <textarea
            rows={4}
            value={customTargets}
            onChange={(e) => setCustomTargets(e.target.value)}
            className="w-full bg-[#09090B] border border-zinc-800 rounded-lg p-3 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
            placeholder="One IP or domain per line..."
          />
          <p className="text-[11px] text-zinc-500">
            Temporary scan workspace — does not modify <span className="text-zinc-300">My Clean IPs</span>. Click <span className="text-emerald-400">Save</span> on any result to keep it.
          </p>
        </div>
      )}

      {/* Results Panel */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-xl overflow-hidden">
        <div className="px-4 py-2.5 bg-[#09090B]/70 border-b border-zinc-800/90 flex items-center justify-between text-[11px]">
          <div className="flex items-center gap-3">
            <span className="font-semibold text-zinc-300 uppercase tracking-wider">
              Results ({results.length})
            </span>
            {results.length > 0 && (
              <span className="font-mono text-zinc-500">
                <span className="text-emerald-400">{aliveCount}</span> stable ·{' '}
                <span className="text-amber-400">{slowCount}</span> unstable
              </span>
            )}
          </div>
          {isScanning ? (
            <span className="flex items-center gap-1.5 text-zinc-300 font-mono">
              <RefreshCw className="w-3 h-3 animate-spin" />
              {scanMode === 'gaming' ? 'probing 10x...' : 'scanning...'}
            </span>
          ) : (
            lastScanSource && (
              <span className="text-zinc-500">
                {scanMode === 'gaming' ? 'Sorted: Loss% → Jitter → Avg' : 'Sorted: Ping'}
              </span>
            )
          )}
        </div>

        <div className="divide-y divide-zinc-800/60 max-h-[380px] overflow-y-auto">
          {sortedResults.length === 0 ? (
            <div className="p-10 text-center text-zinc-500 text-xs">
              {subTab === 'saved'
                ? 'Click "Scan Saved IPs" to benchmark your Clean IP list'
                : 'Generate or paste IPs above, then click "Start Scan"'}
            </div>
          ) : (
            sortedResults.map((res) => {
              const isAlive = res.status === 'alive';
              const isSlow = res.status === 'slow';
              const showGaming = scanMode === 'gaming' || res.jitterMs !== null;
              const isSaved = savedCleanIps.includes(res.host);
              return (
                <div
                  key={res.host}
                  className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 hover:bg-zinc-900/50 transition text-xs"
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
                    <span className="font-mono font-medium text-zinc-200">{res.host}</span>
                    {res.colo && (
                      <span
                        title={
                          NEAR_EUROPE_MA_COLOS.has(res.colo)
                            ? `Cloudflare PoP: ${formatColoLabel(res.colo)} (${res.colo}) — Close to Morocco / Oracle EU`
                            : `Cloudflare PoP: ${formatColoLabel(res.colo)} (${res.colo}) — Distant route`
                        }
                        className={`px-1.5 py-0.5 rounded text-[10px] font-medium border ${
                          NEAR_EUROPE_MA_COLOS.has(res.colo)
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                            : 'bg-zinc-900 text-zinc-400 border-zinc-800'
                        }`}
                      >
                        {formatColoLabel(res.colo)}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-3">
                    {showGaming && res.status !== 'pending' && (
                      <>
                        <div className="text-right w-11">
                          <div className="text-[9px] text-zinc-500 uppercase">Jitter</div>
                          <div
                            className={`font-mono font-semibold ${
                              res.jitterMs != null && res.jitterMs <= 15
                                ? 'text-emerald-400'
                                : res.jitterMs != null && res.jitterMs <= 35
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {res.jitterMs != null ? `${res.jitterMs}ms` : '--'}
                          </div>
                        </div>
                        <div className="text-right w-9">
                          <div className="text-[9px] text-zinc-500 uppercase">Loss</div>
                          <div
                            className={`font-mono font-semibold ${
                              res.lossPct === 0
                                ? 'text-emerald-400'
                                : res.lossPct != null && res.lossPct <= 20
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {res.lossPct != null ? `${res.lossPct}%` : '--'}
                          </div>
                        </div>
                      </>
                    )}

                    <div className="text-right w-12">
                      <div className="text-[9px] text-zinc-500 uppercase">
                        {showGaming ? 'Avg' : 'Ping'}
                      </div>
                      <div
                        className={`font-mono font-semibold ${
                          res.latencyMs != null && res.latencyMs < 90
                            ? 'text-emerald-400'
                            : res.latencyMs != null && res.latencyMs < 180
                            ? 'text-amber-400'
                            : 'text-zinc-500'
                        }`}
                      >
                        {res.latencyMs != null && res.latencyMs < 999 ? `${res.latencyMs}ms` : '--'}
                      </div>
                    </div>

                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => addToCleanIpList(res.host)}
                        disabled={isSaved}
                        className={`flex items-center gap-1 px-2 py-1 rounded-md border text-[10px] font-medium transition ${
                          isSaved
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25 cursor-default'
                            : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-emerald-400 border-zinc-800 cursor-pointer'
                        }`}
                        title={isSaved ? 'Saved in My Clean IPs' : 'Save to My Clean IPs'}
                      >
                        {isSaved ? (
                          <BookmarkCheck className="w-3 h-3" />
                        ) : (
                          <BookmarkPlus className="w-3 h-3" />
                        )}
                        <span>{isSaved ? 'Saved' : 'Save'}</span>
                      </button>
                      <button
                        onClick={() => applyAsServer(res.host)}
                        className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 text-[10px] font-medium transition cursor-pointer"
                        title="Use as active profile server IP"
                      >
                        Use IP
                      </button>
                      <button
                        onClick={() => applyAsSni(res.host)}
                        className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 border border-zinc-800 text-[10px] font-medium transition cursor-pointer"
                        title="Use as SNI"
                      >
                        SNI
                      </button>
                      <button
                        onClick={() => copyHost(res.host)}
                        className="p-1 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-100 border border-zinc-800 transition cursor-pointer"
                        title="Copy"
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
