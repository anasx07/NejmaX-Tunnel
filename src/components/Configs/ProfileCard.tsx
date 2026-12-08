import React, { useState } from 'react';
import { Profile } from '../../types';
import { useTunnel } from '../../context/TunnelContext';
import {
  QrCode,
  Trash2,
  Copy,
  Check,
  Activity,
  Pencil,
} from 'lucide-react';

interface ProfileCardProps {
  profile: Profile;
  isSelected: boolean;
  onSelect: () => void;
  onOpenQr: () => void;
  onEdit: () => void;
}

export const ProfileCard: React.FC<ProfileCardProps> = ({
  profile,
  isSelected,
  onSelect,
  onOpenQr,
  onEdit,
}) => {
  const { deleteProfile, testPing } = useTunnel();
  const [isPinging, setIsPinging] = useState(false);
  const [copied, setCopied] = useState(false);

  const handlePing = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setIsPinging(true);
    await testPing(profile.id);
    setIsPinging(false);
  };

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    const val = profile.rawUri || `${profile.protocol}://${profile.server}:${profile.port}`;
    navigator.clipboard.writeText(val);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleDelete = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (confirm(`Delete profile "${profile.name}"?`)) {
      deleteProfile(profile.id);
    }
  };

  const getProtocolColor = (proto: string) => {
    switch (proto) {
      case 'vless':
        return 'bg-zinc-800/80 text-zinc-300 border-zinc-600';
      case 'vmess':
        return 'bg-indigo-500/10 text-indigo-400 border-indigo-500/30';
      case 'trojan':
        return 'bg-purple-500/10 text-purple-400 border-purple-500/30';
      case 'wireguard':
        return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
      case 'http_custom':
        return 'bg-amber-500/10 text-amber-400 border-amber-500/30';
      case 'darktunnel':
        return 'bg-pink-500/10 text-pink-400 border-pink-500/30';
      default:
        return 'bg-slate-700/20 text-zinc-300 border-slate-600/30';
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
        return null;
    }
  };

  return (
    <div
      onClick={onSelect}
      className={`relative rounded-2xl p-4 transition-all duration-200 cursor-pointer border ${
        isSelected
          ? 'bg-gradient-to-b from-slate-900 to-slate-950 border-zinc-600 shadow-lg shadow-none ring-1 ring-cyan-500/20'
          : 'bg-[#111113] hover:bg-slate-850/80 border-zinc-800/90 hover:border-zinc-800/90'
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        {/* Left Radio & Info */}
        <div className="flex items-start gap-3">
          {/* Custom Radio Button */}
          <div className="pt-0.5">
            <div
              className={`w-4 h-4 rounded-full border flex items-center justify-center transition-all ${
                isSelected
                  ? 'border-cyan-400 bg-zinc-800 shadow-[0_0_8px_rgba(6,182,212,0.4)]'
                  : 'border-zinc-800/90 bg-[#111113]'
              }`}
            >
              {isSelected && <div className="w-2 h-2 rounded-full bg-cyan-400" />}
            </div>
          </div>

          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h4 className="text-sm font-bold text-zinc-100">{profile.name}</h4>
              <span
                className={`text-[10px] font-bold px-2 py-0.2 rounded-full uppercase border ${getProtocolColor(
                  profile.protocol
                )}`}
              >
                {profile.protocol}
              </span>
              {profile.operatorTag && (
                <span
                  className={`text-[10px] font-bold px-2 py-0.2 rounded-full border ${getOperatorBadge(
                    profile.operatorTag
                  )}`}
                >
                  {profile.operatorTag}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2 text-xs text-zinc-400 font-mono mt-1">
              <span>{profile.server}:{profile.port}</span>
              {profile.sni && (
                <>
                  <span>•</span>
                  <span className="text-zinc-400 truncate max-w-[150px]">
                    SNI: {profile.sni}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>

        {/* Right Actions & Ping */}
        <div className="flex items-center gap-1.5 shrink-0">
          {/* Ping badge */}
          <button
            onClick={handlePing}
            disabled={isPinging}
            className="flex items-center gap-1 px-2 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-900 text-xs font-mono text-zinc-300 border border-zinc-800/90 transition"
            title="Test ping"
          >
            <Activity className={`w-3 h-3 ${isPinging ? 'animate-spin text-amber-400' : 'text-emerald-400'}`} />
            <span
              className={`font-semibold ${
                (profile.ping || 0) < 60
                  ? 'text-emerald-400'
                  : (profile.ping || 0) < 140
                  ? 'text-amber-400'
                  : 'text-rose-400'
              }`}
            >
              {profile.ping ? `${profile.ping}ms` : '--'}
            </span>
          </button>

          {/* Edit Profile */}
          <button
            onClick={(e) => {
              e.stopPropagation();
              onEdit();
            }}
            className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-900 text-zinc-400 hover:text-cyan-300 border border-zinc-800/90 transition"
            title="Edit Config (SNI, Clean IP, Port, etc.)"
          >
            <Pencil className="w-4 h-4" />
          </button>

          {/* QR Code export */}
          <button
            onClick={(e) => {
              e.stopPropagation();
              onOpenQr();
            }}
            className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-900 text-zinc-400 hover:text-cyan-300 border border-zinc-800/90 transition"
            title="Export QR Code"
          >
            <QrCode className="w-4 h-4" />
          </button>

          {/* Copy URI */}
          <button
            onClick={handleCopy}
            className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-900 text-zinc-400 hover:text-cyan-300 border border-zinc-800/90 transition"
            title="Copy URI"
          >
            {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
          </button>

          {/* Delete */}
          <button
            onClick={handleDelete}
            className="p-1.5 rounded-lg bg-zinc-900 hover:bg-rose-950/40 text-zinc-500 hover:text-rose-400 border border-zinc-800/90 hover:border-rose-900 transition"
            title="Delete profile"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
};
