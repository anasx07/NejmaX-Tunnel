import React, { useState, useEffect, useRef } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import {
  Terminal,
  Trash2,
  Copy,
  Check,
  Download,
  Search,
  ArrowDown,
} from 'lucide-react';

export const LogsTab: React.FC = () => {
  const { logs, clearLogs } = useTunnel();
  const [searchFilter, setSearchFilter] = useState('');
  const [levelFilter, setLevelFilter] = useState<string>('all');
  const [autoScroll, setAutoScroll] = useState(true);
  const [copied, setCopied] = useState(false);
  const consoleBottomRef = useRef<HTMLDivElement>(null);

  // Auto scroll to bottom on new log if enabled
  useEffect(() => {
    if (autoScroll && consoleBottomRef.current) {
      consoleBottomRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs, autoScroll]);

  const filteredLogs = logs.filter((l) => {
    const matchesSearch = l.message
      .toLowerCase()
      .includes(searchFilter.toLowerCase());
    const matchesLevel =
      levelFilter === 'all' || l.level === levelFilter;
    return matchesSearch && matchesLevel;
  });

  const handleCopy = () => {
    const text = filteredLogs
      .map((l) => `[${l.timestamp}] [${l.level.toUpperCase()}] ${l.message}`)
      .join('\n');
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleDownload = () => {
    const text = filteredLogs
      .map((l) => `[${l.timestamp}] [${l.level.toUpperCase()}] ${l.message}`)
      .join('\n');
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `npv_tunnel_${Date.now()}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getLevelColor = (level: string) => {
    switch (level) {
      case 'error':
        return 'text-rose-400 bg-rose-500/10 border-rose-500/30';
      case 'warn':
        return 'text-amber-400 bg-amber-500/10 border-amber-500/30';
      case 'debug':
        return 'text-zinc-400 bg-slate-500/10 border-slate-500/30';
      default:
        return 'text-zinc-300 bg-zinc-800/80 border-zinc-600';
    }
  };

  return (
    <div className="flex-1 overflow-hidden px-6 py-6 max-w-5xl mx-auto w-full flex flex-col gap-4">
      {/* Top Header & Actions */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 shrink-0">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100 flex items-center gap-2">
            <Terminal className="w-5 h-5 text-zinc-300" />
            <span>Real-Time Logs Console</span>
          </h2>
          <p className="text-xs text-zinc-400">
            Live telemetry stream from Xray/Sing-box engine and Windows network routing
          </p>
        </div>

        {/* Toolbar Buttons */}
        <div className="flex items-center gap-2">
          {/* Auto-scroll toggle */}
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border transition cursor-pointer ${
              autoScroll
                ? 'bg-zinc-800 text-cyan-300 border-zinc-600'
                : 'bg-[#111113] text-zinc-400 border-zinc-800/90'
            }`}
            title="Auto scroll to bottom on new message"
          >
            <ArrowDown className={`w-3.5 h-3.5 ${autoScroll ? 'animate-bounce' : ''}`} />
            <span>Auto-Scroll</span>
          </button>

          {/* Copy logs */}
          <button
            onClick={handleCopy}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#111113] hover:bg-slate-850 text-zinc-300 border border-zinc-800/90 text-xs font-semibold transition cursor-pointer"
            title="Copy logs to clipboard"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>

          {/* Download log file */}
          <button
            onClick={handleDownload}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#111113] hover:bg-slate-850 text-zinc-300 border border-zinc-800/90 text-xs font-semibold transition cursor-pointer"
            title="Download log file"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export</span>
          </button>

          {/* Clear logs */}
          <button
            onClick={clearLogs}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#111113] hover:bg-rose-950/40 text-zinc-400 hover:text-rose-300 border border-zinc-800/90 hover:border-rose-900 text-xs font-semibold transition cursor-pointer"
            title="Clear all logs"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-[#111113] border border-zinc-800/90 rounded-2xl p-3 shrink-0">
        <div className="relative flex-1 w-full">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            placeholder="Search console logs..."
            className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl pl-9 pr-4 py-1.5 text-xs text-zinc-200 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
          />
        </div>

        {/* Level pills */}
        <div className="flex items-center gap-1.5 self-end sm:self-auto">
          {['all', 'info', 'warn', 'error'].map((lvl) => (
            <button
              key={lvl}
              onClick={() => setLevelFilter(lvl)}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-bold uppercase transition cursor-pointer ${
                levelFilter === lvl
                  ? 'bg-zinc-900 text-cyan-300 border border-zinc-600'
                  : 'bg-[#09090B]/40 text-zinc-500 hover:text-zinc-300 border border-transparent'
              }`}
            >
              {lvl}
            </button>
          ))}
        </div>
      </div>

      {/* Terminal Display */}
      <div className="flex-1 bg-[#09090B] border border-slate-850 rounded-2xl p-4 font-mono text-xs overflow-y-auto shadow-2xl relative">
        {filteredLogs.length === 0 ? (
          <div className="text-center py-16 text-slate-600">
            No log entries found.
          </div>
        ) : (
          <div className="flex flex-col gap-1.5">
            {filteredLogs.map((log) => (
              <div
                key={log.id}
                className="flex items-start gap-2.5 hover:bg-[#111113] px-2 py-1 rounded-lg transition"
              >
                <span className="text-slate-600 select-none text-[10px] pt-0.5">
                  ❯
                </span>
                <span className="text-zinc-500 select-none text-[11px] shrink-0">
                  {log.timestamp}
                </span>
                <span
                  className={`text-[9px] font-bold uppercase px-1.5 py-0.2 rounded border shrink-0 ${getLevelColor(
                    log.level
                  )}`}
                >
                  {log.level}
                </span>
                <span className="text-zinc-300 break-all leading-relaxed">
                  {log.message}
                </span>
              </div>
            ))}
            <div ref={consoleBottomRef} />
          </div>
        )}
      </div>
    </div>
  );
};
