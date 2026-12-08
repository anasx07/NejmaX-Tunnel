import React, { useEffect, useState } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { TauriBridge } from '../../services/tauriBridge';
import {
  Server,
  ChevronRight,
  Activity,
  Check,
  Copy,
  Globe,
} from 'lucide-react';

export const ActiveServerCard: React.FC = () => {
  const { activeProfile, setActiveTab, testPing, telemetry, tunnelState } = useTunnel();
  const [isPinging, setIsPinging] = useState(false);
  const [copied, setCopied] = useState(false);
  const [exitIp, setExitIp] = useState<string | null>(null);

  useEffect(() => {
    if (tunnelState === 'connected') {
      TauriBridge.getExitIp().then(setExitIp);
    } else {
      setExitIp(null);
    }
  }, [tunnelState]);

  if (!activeProfile) {
    return (
      <div className="w-full max-w-xl mx-auto p-4 rounded-2xl bg-[#111113] border border-zinc-800/90 text-center">
        <p className="text-sm text-zinc-400">No profile selected. Choose one in Profiles tab.</p>
      </div>
    );
  }

  const handlePing = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setIsPinging(true);
    await testPing(activeProfile.id);
    setIsPinging(false);
  };

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (activeProfile.rawUri) {
      navigator.clipboard.writeText(activeProfile.rawUri);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  };

  const getOperatorBadge = (tag?: string) => {
    switch (tag) {
      case 'Orange':
        return 'bg-orange-500/10 text-orange-400 border-orange-500/30';
      case 'IAM':
        return 'bg-blue-500/10 text-blue-400 border-blue-500/30';
      case 'Inwi':
        return 'bg-purple-500/10 text-purple-400 border-purple-500/30';
      default:
        return 'bg-slate-700/30 text-zinc-300 border-slate-600/30';
    }
  };

  return (
    <div className="w-full max-w-xl mx-auto rounded-2xl bg-gradient-to-b from-slate-900/90 to-slate-950/90 border border-zinc-800/90 p-4 shadow-xl">
      <div className="flex items-center justify-between pb-3 border-b border-zinc-800/90">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-zinc-800/80 border border-cyan-500/20 text-zinc-300">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold text-zinc-100 truncate max-w-[240px]">
                {activeProfile.name}
              </h3>
              {activeProfile.operatorTag && (
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${getOperatorBadge(
                    activeProfile.operatorTag
                  )}`}
                >
                  {activeProfile.operatorTag}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2 text-xs text-zinc-400 font-mono mt-0.5">
              <span className="uppercase text-zinc-300 font-bold">
                {activeProfile.protocol}
              </span>
              <span>•</span>
              <span>{activeProfile.server}:{activeProfile.port}</span>
            </div>
          </div>
        </div>

        {/* Action: Switch Profile */}
        <button
          onClick={() => setActiveTab('configs')}
          className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-slate-750 text-zinc-300 hover:text-white border border-zinc-800/90/60 text-xs font-medium transition cursor-pointer"
        >
          <span>Change</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Details Row */}
      <div className="grid grid-cols-3 gap-2 py-3 text-xs border-b border-zinc-800/90">
        <div>
          <span className="text-[10px] font-semibold text-zinc-500 uppercase tracking-wider block">
            SNI / Host
          </span>
          <span className="text-zinc-300 font-mono truncate block" title={activeProfile.sni || 'direct'}>
            {activeProfile.sni || 'Direct'}
          </span>
        </div>
        <div>
          <span className="text-[10px] font-semibold text-zinc-500 uppercase tracking-wider block">
            Security
          </span>
          <span className="text-zinc-300 font-mono truncate block uppercase">
            {activeProfile.security || 'None'}
          </span>
        </div>
        <div>
          <span className="text-[10px] font-semibold text-zinc-500 uppercase tracking-wider block">
            Transport
          </span>
          <span className="text-zinc-300 font-mono truncate block uppercase">
            {activeProfile.transport || 'TCP'}
          </span>
        </div>
      </div>

      {/* Footer / Ping, Exit IP & Actions */}
      <div className="flex items-center justify-between pt-3 gap-2">
        <div className="flex items-center gap-2">
          <button
            onClick={handlePing}
            disabled={isPinging}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-900 text-xs text-zinc-300 border border-zinc-800/90 font-mono transition cursor-pointer"
          >
            <Activity className={`w-3.5 h-3.5 ${isPinging ? 'animate-spin text-amber-400' : 'text-emerald-400'}`} />
            <span>Ping:</span>
            <span className="font-bold text-emerald-400">
              {activeProfile.ping ? `${activeProfile.ping}ms` : `${telemetry.pingMs}ms`}
            </span>
          </button>

          {exitIp && (
            <div
              title="Verified public Exit IP through the tunnel"
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-950/50 border border-emerald-700/50 text-xs text-emerald-300 font-mono"
            >
              <Globe className="w-3.5 h-3.5 text-emerald-400" />
              <span>{exitIp}</span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {activeProfile.rawUri && (
            <button
              onClick={handleCopy}
              className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-850 hover:bg-zinc-900 text-xs text-zinc-300 border border-zinc-800/90 transition cursor-pointer"
              title="Copy Profile URI"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-zinc-400" />}
              <span>{copied ? 'Copied!' : 'Copy URI'}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
