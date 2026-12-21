import React, { useEffect, useMemo, useState } from 'react';
import { TauriBridge } from '../services/tauriBridge';
import { useTunnel } from '../context/TunnelContext';
import {
  Split,
  X,
  Search,
  RefreshCw,
  FolderOpen,
  Plus,
  Check,
  AppWindow,
  Globe,
  ShieldOff,
  ShieldCheck,
} from 'lucide-react';

interface RunningApp {
  exe: string;
  title: string;
}

interface SplitTunnelModalProps {
  open: boolean;
  onClose: () => void;
  onSaved: (domainsCount: number, appsCount: number) => void;
}

type Mode = 'exclude' | 'include';
type Section = 'apps' | 'sites';

const APP_PRESETS: { label: string; exes: string[] }[] = [
  { label: 'Steam', exes: ['steam.exe', 'steamwebhelper.exe'] },
  { label: 'Epic Games', exes: ['EpicGamesLauncher.exe'] },
  { label: 'Chrome', exes: ['chrome.exe'] },
  { label: 'Discord', exes: ['Discord.exe'] },
  { label: 'eFootball', exes: ['eFootball.exe'] },
];

const SITE_PRESETS: { label: string; rules: string[] }[] = [
  { label: 'Morocco (*.ma)', rules: ['*.ma'] },
  {
    label: 'Windows Update',
    rules: ['*.windowsupdate.com', '*.update.microsoft.com', '*.delivery.mp.microsoft.com'],
  },
  { label: 'Steam / Epic', rules: ['*.steamcontent.com', '*.steampowered.com', '*.epicgames.com'] },
];

const norm = (s: string) => s.trim().toLowerCase();

export const SplitTunnelModal: React.FC<SplitTunnelModalProps> = ({ open, onClose, onSaved }) => {
  const { addLog } = useTunnel();
  const [mode, setMode] = useState<Mode>('exclude');
  const [section, setSection] = useState<Section>('apps');
  const [apps, setApps] = useState<string[]>([]);
  const [domains, setDomains] = useState<string[]>([]);
  const [running, setRunning] = useState<RunningApp[]>([]);
  const [loadingRunning, setLoadingRunning] = useState(false);
  const [search, setSearch] = useState('');
  const [manualApp, setManualApp] = useState('');
  const [manualSite, setManualSite] = useState('');
  const [saving, setSaving] = useState(false);

  const refreshRunning = async () => {
    setLoadingRunning(true);
    try {
      setRunning(await TauriBridge.listRunningApps());
    } catch (err: any) {
      addLog(`Could not list running apps: ${err?.message || err}`, 'warn');
    } finally {
      setLoadingRunning(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    setSearch('');
    setSection('apps');
    Promise.all([
      TauriBridge.getBypassApps(),
      TauriBridge.getBypassDomains(),
      TauriBridge.getSplitMode(),
    ]).then(([a, d, m]) => {
      setApps(a);
      setDomains(d);
      setMode(m);
    });
    refreshRunning();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const selectedAppSet = useMemo(() => new Set(apps.map(norm)), [apps]);

  const filteredRunning = useMemo(() => {
    const q = norm(search);
    return running.filter(
      (r) => !q || norm(r.exe).includes(q) || norm(r.title).includes(q)
    );
  }, [running, search]);

  const toggleApp = (exe: string) => {
    setApps((prev) =>
      prev.some((p) => norm(p) === norm(exe))
        ? prev.filter((p) => norm(p) !== norm(exe))
        : [...prev, exe]
    );
  };

  const addApps = (exes: string[]) => {
    setApps((prev) => {
      const next = [...prev];
      for (const e of exes) {
        if (!next.some((p) => norm(p) === norm(e))) next.push(e);
      }
      return next;
    });
  };

  const addManualApp = (e: React.FormEvent) => {
    e.preventDefault();
    let v = manualApp.trim();
    if (!v) return;
    if (!/\.exe$/i.test(v)) v += '.exe';
    addApps([v]);
    setManualApp('');
  };

  const handleBrowse = async () => {
    try {
      const picked = await TauriBridge.browseExecutable();
      if (picked) addApps([picked]);
    } catch (err: any) {
      addLog(`File picker error: ${err?.message || err}`, 'warn');
    }
  };

  const addSites = (rules: string[]) => {
    setDomains((prev) => {
      const next = [...prev];
      for (const r of rules) {
        if (!next.some((p) => norm(p) === norm(r))) next.push(r);
      }
      return next;
    });
  };

  const addManualSite = (e: React.FormEvent) => {
    e.preventDefault();
    const v = manualSite.trim();
    if (!v) return;
    addSites([v]);
    setManualSite('');
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      await Promise.all([
        TauriBridge.setBypassApps(apps),
        TauriBridge.setBypassDomains(domains),
        TauriBridge.setSplitMode(mode),
      ]);
      onSaved(domains.length, apps.length);
      addLog(
        `Split-Tunneling [${mode.toUpperCase()}] saved (${apps.length} apps, ${domains.length} sites). Reconnect to apply.`,
        'info'
      );
      onClose();
    } finally {
      setSaving(false);
    }
  };

  if (!open) return null;

  const total = apps.length + domains.length;
  const isExclude = mode === 'exclude';

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-2xl max-h-[88vh] flex flex-col rounded-xl bg-[#111113] border border-zinc-800/90 shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-zinc-800/80">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20">
              <Split className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">Split Tunneling</h3>
              <p className="text-[11px] text-zinc-500">Choose which apps and sites use the VPN</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800/60 transition cursor-pointer"
            aria-label="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          {/* Mode cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => setMode('exclude')}
              className={`text-left p-3 rounded-lg border transition cursor-pointer ${
                isExclude
                  ? 'bg-zinc-900 border-emerald-500/40 ring-1 ring-emerald-500/20'
                  : 'bg-[#09090B] border-zinc-800 hover:border-zinc-700'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
                <ShieldOff className={`w-3.5 h-3.5 ${isExclude ? 'text-emerald-400' : 'text-zinc-500'}`} />
                Bypass selected
              </div>
              <p className="text-[11px] text-zinc-500 mt-1 leading-snug">
                Everything uses the VPN <span className="text-zinc-300">except</span> your selection.
              </p>
            </button>
            <button
              type="button"
              onClick={() => setMode('include')}
              className={`text-left p-3 rounded-lg border transition cursor-pointer ${
                !isExclude
                  ? 'bg-zinc-900 border-emerald-500/40 ring-1 ring-emerald-500/20'
                  : 'bg-[#09090B] border-zinc-800 hover:border-zinc-700'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
                <ShieldCheck className={`w-3.5 h-3.5 ${!isExclude ? 'text-emerald-400' : 'text-zinc-500'}`} />
                Only selected use VPN
              </div>
              <p className="text-[11px] text-zinc-500 mt-1 leading-snug">
                Everything connects directly <span className="text-zinc-300">except</span> your selection.
              </p>
            </button>
          </div>

          {/* Section tabs */}
          <div className="flex items-center gap-1 border-b border-zinc-800/80">
            {(
              [
                { id: 'apps', label: 'Applications', icon: AppWindow, count: apps.length },
                { id: 'sites', label: 'Websites', icon: Globe, count: domains.length },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSection(t.id)}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-medium border-b-2 -mb-px transition cursor-pointer ${
                  section === t.id
                    ? 'border-emerald-400 text-zinc-100'
                    : 'border-transparent text-zinc-500 hover:text-zinc-300'
                }`}
              >
                <t.icon className="w-3.5 h-3.5" />
                {t.label}
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-400">
                  {t.count}
                </span>
              </button>
            ))}
          </div>

          {section === 'apps' ? (
            <div className="space-y-3">
              {/* Search + actions */}
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search open applications..."
                    className="w-full bg-[#09090B] border border-zinc-800 rounded-lg pl-9 pr-3 py-2 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
                  />
                </div>
                <button
                  type="button"
                  onClick={refreshRunning}
                  title="Refresh open applications"
                  className="p-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-400 hover:text-zinc-100 transition cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loadingRunning ? 'animate-spin' : ''}`} />
                </button>
                <button
                  type="button"
                  onClick={handleBrowse}
                  className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs font-medium text-zinc-200 transition cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-zinc-400" />
                  Browse .exe
                </button>
              </div>

              {/* Open applications list */}
              <div className="rounded-lg border border-zinc-800 bg-[#09090B] divide-y divide-zinc-800/70 max-h-56 overflow-y-auto">
                {filteredRunning.length === 0 ? (
                  <div className="p-6 text-center text-xs text-zinc-500">
                    {loadingRunning ? 'Scanning open applications...' : 'No open applications found'}
                  </div>
                ) : (
                  filteredRunning.map((r) => {
                    const checked = selectedAppSet.has(norm(r.exe));
                    return (
                      <button
                        key={r.exe}
                        type="button"
                        onClick={() => toggleApp(r.exe)}
                        className={`w-full flex items-center gap-3 px-3 py-2 text-left transition cursor-pointer ${
                          checked ? 'bg-emerald-500/5' : 'hover:bg-zinc-900/60'
                        }`}
                      >
                        <span
                          className={`w-4 h-4 rounded border flex items-center justify-center shrink-0 ${
                            checked
                              ? 'bg-emerald-500 border-emerald-500'
                              : 'border-zinc-700 bg-transparent'
                          }`}
                        >
                          {checked && <Check className="w-3 h-3 text-zinc-950" strokeWidth={3} />}
                        </span>
                        <span className="w-7 h-7 rounded-md bg-zinc-800 flex items-center justify-center text-[11px] font-semibold text-zinc-300 uppercase shrink-0">
                          {r.exe.charAt(0)}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block text-xs font-medium text-zinc-200 truncate">{r.exe}</span>
                          <span className="block text-[11px] text-zinc-500 truncate">{r.title}</span>
                        </span>
                      </button>
                    );
                  })
                )}
              </div>

              {/* Manual add */}
              <form onSubmit={addManualApp} className="flex items-center gap-2">
                <input
                  type="text"
                  value={manualApp}
                  onChange={(e) => setManualApp(e.target.value)}
                  placeholder="Add by name, e.g. efootball.exe"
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

              {/* Presets */}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600 mr-1">Quick add</span>
                {APP_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => addApps(p.exes)}
                    className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] text-zinc-300 transition cursor-pointer"
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              {/* Selected chips */}
              {apps.length > 0 && (
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-zinc-600 mb-1.5">
                    Selected ({apps.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {apps.map((a) => (
                      <span
                        key={a}
                        className="inline-flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-md bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-zinc-200"
                      >
                        {a}
                        <button
                          type="button"
                          onClick={() => toggleApp(a)}
                          className="text-zinc-600 hover:text-rose-400 transition cursor-pointer"
                          aria-label={`Remove ${a}`}
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-3">
              <form onSubmit={addManualSite} className="flex items-center gap-2">
                <input
                  type="text"
                  value={manualSite}
                  onChange={(e) => setManualSite(e.target.value)}
                  placeholder="Add domain, e.g. *.example.com"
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

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600 mr-1">Quick add</span>
                {SITE_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => addSites(p.rules)}
                    className="px-2 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] text-zinc-300 transition cursor-pointer"
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              <div className="rounded-lg border border-zinc-800 bg-[#09090B] divide-y divide-zinc-800/70 max-h-60 overflow-y-auto">
                {domains.length === 0 ? (
                  <div className="p-6 text-center text-xs text-zinc-500">No websites added yet</div>
                ) : (
                  domains.map((d) => (
                    <div key={d} className="flex items-center justify-between px-3 py-2">
                      <span className="text-xs font-mono text-zinc-200">{d}</span>
                      <button
                        type="button"
                        onClick={() => setDomains((prev) => prev.filter((x) => x !== d))}
                        className="text-zinc-600 hover:text-rose-400 transition cursor-pointer"
                        aria-label={`Remove ${d}`}
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between px-5 py-3.5 border-t border-zinc-800/80 bg-[#0D0D0F] rounded-b-xl">
          <div className="flex items-center gap-3">
            <span className="text-[11px] text-zinc-500">
              {total === 0 ? 'No rules — all traffic uses the VPN' : `${total} rule${total === 1 ? '' : 's'} selected`}
            </span>
            {total > 0 && (
              <button
                type="button"
                onClick={() => {
                  setApps([]);
                  setDomains([]);
                }}
                className="text-[11px] text-zinc-500 hover:text-zinc-300 transition cursor-pointer"
              >
                Clear all
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-300 transition cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="px-3.5 py-1.5 rounded-lg bg-zinc-100 hover:bg-white text-xs font-medium text-zinc-950 transition cursor-pointer disabled:opacity-60"
            >
              Save changes
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
