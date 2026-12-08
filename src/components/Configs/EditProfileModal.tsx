import React, { useState, useEffect } from 'react';
import { Profile } from '../../types';
import {
  X,
  Save,
  Server,
  Shield,
  Radio,
  FileCode,
  Tag,
  KeyRound,
  Network,
  Sparkles,
} from 'lucide-react';

interface EditProfileModalProps {
  profile: Profile | null;
  isOpen: boolean;
  onClose: () => void;
  onSave: (updated: Profile) => void;
}

export const EditProfileModal: React.FC<EditProfileModalProps> = ({
  profile,
  isOpen,
  onClose,
  onSave,
}) => {
  const [formData, setFormData] = useState<Partial<Profile>>({});

  useEffect(() => {
    if (profile) {
      setFormData({ ...profile });
    }
  }, [profile]);

  if (!isOpen || !profile) return null;

  const handleChange = (field: keyof Profile, value: any) => {
    setFormData((prev) => ({ ...prev, [field]: value }));
  };

  const handleApplyPreset = (type: 'orange_sni' | 'iam_sni' | 'google_clean_ip' | 'cf_clean_ip') => {
    switch (type) {
      case 'orange_sni':
        handleChange('sni', 'www.instagram.com');
        break;
      case 'iam_sni':
        handleChange('sni', 'vpn.anynejma.cfd');
        break;
      case 'google_clean_ip':
        handleChange('server', '216.239.38.126');
        break;
      case 'cf_clean_ip':
        handleChange('server', '104.18.37.127');
        break;
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!formData.name || !formData.server || !formData.port) {
      alert('Please fill in required fields (Name, Server IP, Port).');
      return;
    }

    const updated: Profile = {
      ...profile,
      ...formData,
      port: Number(formData.port),
      name: formData.name || profile.name,
      server: formData.server || profile.server,
    };

    onSave(updated);
    onClose();
  };

  const isReality = formData.security === 'reality';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#09090B] backdrop-blur-md animate-in fade-in duration-150">
      <div
        className="w-full max-w-xl max-h-[90vh] overflow-y-auto bg-[#111113] border border-zinc-800/90 rounded-2xl shadow-2xl shadow-black/80 flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-zinc-800/90 bg-[#111113] sticky top-0 z-10 backdrop-blur-sm">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-zinc-800/80 border border-cyan-500/20 text-zinc-300">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-zinc-100 flex items-center gap-2">
                <span>Edit Configuration</span>
                <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-zinc-800 text-cyan-300 border border-zinc-600 uppercase">
                  {formData.protocol || 'VLESS'}
                </span>
              </h3>
              <p className="text-xs text-zinc-400">
                Modify SNI domain, Clean IP, Port, or Transport settings
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Quick Presets Bar */}
        <div className="px-6 py-2.5 bg-[#09090B]/40 border-b border-zinc-800/90/60 flex items-center gap-2 flex-wrap text-xs">
          <span className="text-zinc-500 text-[11px] font-semibold flex items-center gap-1">
            <Sparkles className="w-3 h-3 text-amber-400" />
            Quick Presets:
          </span>
          <button
            type="button"
            onClick={() => handleApplyPreset('orange_sni')}
            className="px-2 py-0.5 rounded-md bg-orange-500/10 hover:bg-orange-500/20 text-orange-400 border border-orange-500/30 text-[11px] transition"
          >
            + Orange SNI (Instagram)
          </button>
          <button
            type="button"
            onClick={() => handleApplyPreset('iam_sni')}
            className="px-2 py-0.5 rounded-md bg-blue-500/10 hover:bg-blue-500/20 text-blue-400 border border-blue-500/30 text-[11px] transition"
          >
            + IAM SNI (Cloudflare)
          </button>
          <button
            type="button"
            onClick={() => handleApplyPreset('google_clean_ip')}
            className="px-2 py-0.5 rounded-md bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-[11px] transition"
          >
            + Google Clean IP
          </button>
          <button
            type="button"
            onClick={() => handleApplyPreset('cf_clean_ip')}
            className="px-2 py-0.5 rounded-md bg-zinc-800/80 hover:bg-zinc-800 text-zinc-300 border border-zinc-600 text-[11px] transition"
          >
            + Cloudflare Clean IP
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-4 text-xs">
          {/* Profile Name & Operator */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-zinc-300 font-semibold mb-1">Config Name</label>
              <input
                type="text"
                value={formData.name || ''}
                onChange={(e) => handleChange('name', e.target.value)}
                placeholder="e.g. Orange *6 Reality"
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
                required
              />
            </div>
            <div>
              <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
                <Tag className="w-3 h-3 text-zinc-300" /> Operator
              </label>
              <select
                value={formData.operatorTag || 'Global'}
                onChange={(e) => handleChange('operatorTag', e.target.value)}
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="Orange">Orange (*6)</option>
                <option value="IAM">IAM (*6)</option>
                <option value="Inwi">Inwi (*6)</option>
                <option value="Global">Global / Other</option>
              </select>
            </div>
          </div>

          {/* Server IP & Port */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
                <Network className="w-3 h-3 text-zinc-300" /> Server Address / Clean IP
              </label>
              <input
                type="text"
                value={formData.server || ''}
                onChange={(e) => handleChange('server', e.target.value)}
                placeholder="e.g. 104.18.37.127 or 216.239.38.126"
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500"
                required
              />
            </div>
            <div>
              <label className="block text-zinc-300 font-semibold mb-1">Port</label>
              <input
                type="number"
                value={formData.port || 443}
                onChange={(e) => handleChange('port', e.target.value)}
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 font-mono focus:outline-none focus:border-cyan-500"
                required
              />
            </div>
          </div>

          {/* SNI & Security */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
                <Radio className="w-3 h-3 text-zinc-300" /> SNI (Server Name Indication)
              </label>
              <input
                type="text"
                value={formData.sni || ''}
                onChange={(e) => handleChange('sni', e.target.value)}
                placeholder="e.g. www.instagram.com, vpn.anynejma.cfd"
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
                <Shield className="w-3 h-3 text-zinc-300" /> Security / TLS
              </label>
              <select
                value={formData.security || 'tls'}
                onChange={(e) => handleChange('security', e.target.value)}
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="tls">Standard TLS (Cloudflare / GCP)</option>
                <option value="reality">VLESS Reality (Meta / Direct)</option>
                <option value="none">None (Plain HTTP / SOCKS)</option>
              </select>
            </div>
          </div>

          {/* UUID or Password */}
          <div>
            <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
              <KeyRound className="w-3 h-3 text-zinc-300" /> User UUID / Secret Key
            </label>
            <input
              type="text"
              value={formData.uuid || formData.password || ''}
              onChange={(e) => {
                handleChange('uuid', e.target.value);
                handleChange('password', e.target.value);
              }}
              placeholder="e.g. e7c65306-03c6-43e9-a78b-30ebc25d8481"
              className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* WebSocket Path & Transport */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-300 font-semibold mb-1 flex items-center gap-1">
                <FileCode className="w-3 h-3 text-zinc-300" /> WebSocket Path
              </label>
              <input
                type="text"
                value={formData.path || ''}
                onChange={(e) => handleChange('path', e.target.value)}
                placeholder="e.g. /orange-vless or /vless"
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-zinc-300 font-semibold mb-1">Transport Network</label>
              <select
                value={formData.transport || 'ws'}
                onChange={(e) => handleChange('transport', e.target.value)}
                className="w-full bg-[#09090B] border border-zinc-800/90 rounded-xl px-3 py-2 text-zinc-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="ws">WebSocket (WS)</option>
                <option value="tcp">TCP (Direct / Reality)</option>
                <option value="grpc">gRPC</option>
                <option value="udp">UDP (WireGuard / STUN)</option>
              </select>
            </div>
          </div>

          {/* Reality Specific Parameters */}
          {isReality && (
            <div className="p-3 rounded-xl bg-purple-950/20 border border-purple-800/40 flex flex-col gap-2.5">
              <h4 className="text-[11px] font-bold text-purple-300 uppercase tracking-wide">
                Reality Specific Keys
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <label className="block text-zinc-400 text-[11px] mb-1">Reality Public Key (pbk)</label>
                  <input
                    type="text"
                    value={formData.pbk || ''}
                    onChange={(e) => handleChange('pbk', e.target.value)}
                    placeholder="e.g. -BqXIbeaxIxqtSSjZEMixQRvQvGuRiymSGbRpksWPyc"
                    className="w-full bg-[#09090B] border border-zinc-800/90 rounded-lg px-2.5 py-1.5 text-zinc-200 font-mono text-xs focus:outline-none focus:border-purple-500"
                  />
                </div>
                <div>
                  <label className="block text-zinc-400 text-[11px] mb-1">Short ID (sid)</label>
                  <input
                    type="text"
                    value={formData.sid || ''}
                    onChange={(e) => handleChange('sid', e.target.value)}
                    placeholder="e.g. 5f8a9b2c"
                    className="w-full bg-[#09090B] border border-zinc-800/90 rounded-lg px-2.5 py-1.5 text-zinc-200 font-mono text-xs focus:outline-none focus:border-purple-500"
                  />
                </div>
              </div>
            </div>
          )}

          {/* Footer Actions */}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-zinc-800/90 mt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-xl text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900 font-semibold transition"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="flex items-center gap-2 px-5 py-2 rounded-xl bg-zinc-100 hover:bg-white text-zinc-950 font-bold shadow-lg shadow-none transition cursor-pointer"
            >
              <Save className="w-4 h-4" />
              <span>Save Changes</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
