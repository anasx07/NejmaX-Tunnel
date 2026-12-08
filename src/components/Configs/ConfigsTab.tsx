import React, { useState } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { ProfileCard } from './ProfileCard';
import { ImportModal } from './ImportModal';
import { QrCodeModal } from './QrCodeModal';
import { EditProfileModal } from './EditProfileModal';
import { Profile } from '../../types';
import {
  Plus,
  Search,
  Filter,
  Server,
} from 'lucide-react';

export const ConfigsTab: React.FC = () => {
  const { profiles, activeProfileId, setActiveProfileId, updateProfile } = useTunnel();
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedProtocol, setSelectedProtocol] = useState<string>('all');
  const [selectedOperator, setSelectedOperator] = useState<string>('all');
  const [isImportModalOpen, setIsImportModalOpen] = useState(false);
  const [qrProfile, setQrProfile] = useState<Profile | null>(null);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);

  const filteredProfiles = profiles.filter((p) => {
    const matchesSearch =
      p.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      p.server.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (p.sni && p.sni.toLowerCase().includes(searchQuery.toLowerCase()));

    const matchesProtocol =
      selectedProtocol === 'all' || p.protocol === selectedProtocol;

    const matchesOperator =
      selectedOperator === 'all' || p.operatorTag === selectedOperator;

    return matchesSearch && matchesProtocol && matchesOperator;
  });

  const protocols = ['all', 'vless', 'vmess', 'trojan', 'wireguard', 'http_custom', 'darktunnel'];
  const operators = ['all', 'Orange', 'IAM', 'Inwi'];

  return (
    <div className="flex-1 overflow-y-auto px-6 py-6 max-w-4xl mx-auto w-full flex flex-col gap-5">
      {/* Top Action Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100 flex items-center gap-2">
            <Server className="w-5 h-5 text-zinc-300" />
            <span>Tunnel Profiles</span>
          </h2>
          <p className="text-xs text-zinc-400">
            Select, test, or import configurations for Morocco mobile operators
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() =>
              setEditingProfile({
                id: `prof-${Date.now()}`,
                name: 'New Config',
                protocol: 'vless',
                server: '104.18.23.45',
                port: 443,
                uuid: '',
                security: 'tls',
                transport: 'ws',
                path: '/vless',
                sni: 'vpn.anynejma.cfd',
                operatorTag: 'IAM',
              })
            }
            className="flex items-center justify-center gap-2 py-2 px-4 rounded-xl bg-zinc-900 hover:bg-zinc-800 border border-zinc-800/90 text-zinc-100 font-bold text-xs shadow-md transition cursor-pointer"
          >
            <Plus className="w-4 h-4 text-zinc-300" />
            <span>New Config</span>
          </button>

          <button
            onClick={() => setIsImportModalOpen(true)}
            className="flex items-center justify-center gap-2 py-2 px-4 rounded-xl bg-zinc-100 hover:bg-white text-zinc-950 font-medium text-xs shadow-sm transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Import Config</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col gap-3 bg-[#111113] border border-zinc-800/90 rounded-2xl p-3 shadow-md">
        <div className="relative">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search profiles by name, IP, or SNI domain..."
            className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl pl-9 pr-4 py-2 text-xs text-zinc-200 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
          />
        </div>

        {/* Filter Pills */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[11px] font-semibold text-zinc-400 mr-1 flex items-center gap-1">
            <Filter className="w-3 h-3 text-zinc-300" />
            Protocol:
          </span>
          {protocols.map((proto) => (
            <button
              key={proto}
              onClick={() => setSelectedProtocol(proto)}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition uppercase cursor-pointer ${
                selectedProtocol === proto
                  ? 'bg-zinc-800 text-cyan-300 border border-zinc-600 font-bold'
                  : 'bg-zinc-900/40 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'
              }`}
            >
              {proto}
            </button>
          ))}

          <span className="text-slate-600 mx-1">|</span>

          <span className="text-[11px] font-semibold text-zinc-400 mr-1">Operator:</span>
          {operators.map((op) => (
            <button
              key={op}
              onClick={() => setSelectedOperator(op)}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition cursor-pointer ${
                selectedOperator === op
                  ? 'bg-zinc-800 text-indigo-300 border border-indigo-500/40 font-bold'
                  : 'bg-zinc-900/40 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'
              }`}
            >
              {op}
            </button>
          ))}
        </div>
      </div>

      {/* Profile List */}
      <div className="flex flex-col gap-2.5">
        {filteredProfiles.length === 0 ? (
          <div className="text-center py-12 rounded-2xl bg-[#111113]/30 border border-zinc-800/90/60">
            <Server className="w-10 h-10 text-slate-600 mx-auto mb-2" />
            <p className="text-sm font-semibold text-zinc-400">No profiles matched your filter</p>
            <p className="text-xs text-zinc-500 mt-1">Try clearing search or import a new file</p>
          </div>
        ) : (
          filteredProfiles.map((p) => (
            <ProfileCard
              key={p.id}
              profile={p}
              isSelected={p.id === activeProfileId}
              onSelect={() => setActiveProfileId(p.id)}
              onOpenQr={() => setQrProfile(p)}
              onEdit={() => setEditingProfile(p)}
            />
          ))
        )}
      </div>

      {/* Modals */}
      <ImportModal isOpen={isImportModalOpen} onClose={() => setIsImportModalOpen(false)} />
      <QrCodeModal profile={qrProfile} onClose={() => setQrProfile(null)} />
      <EditProfileModal
        isOpen={!!editingProfile}
        profile={editingProfile}
        onClose={() => setEditingProfile(null)}
        onSave={updateProfile}
      />
    </div>
  );
};
