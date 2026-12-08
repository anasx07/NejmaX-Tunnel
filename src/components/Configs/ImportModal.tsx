import React, { useState, useRef } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import { TauriBridge } from '../../services/tauriBridge';
import { X, Upload, Link, Check, AlertCircle, FileUp } from 'lucide-react';

interface ImportModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const ImportModal: React.FC<ImportModalProps> = ({ isOpen, onClose }) => {
  const { importConfig, updateProfile } = useTunnel();
  const [inputText, setInputText] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  if (!isOpen) return null;

  const handleImport = async (contentToImport?: string) => {
    const target = contentToImport || inputText;
    if (!target.trim()) {
      setErrorMsg('Please paste a configuration URI or drop a config file.');
      return;
    }

    try {
      setIsLoading(true);
      setErrorMsg(null);
      const trimmed = target.trim();
      if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
        const imported = await TauriBridge.syncSubscription(trimmed);
        for (const p of imported) {
          updateProfile(p);
        }
      } else {
        await importConfig(trimmed);
      }
      setInputText('');
      onClose();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to parse configuration');
    } finally {
      setIsLoading(false);
    }
  };

  const handleFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = (e) => {
      const content = e.target?.result as string;
      if (content) {
        handleImport(content);
      }
    };
    reader.onerror = () => {
      setErrorMsg('Failed to read file from disk');
    };
    reader.readAsText(file);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFile(e.dataTransfer.files[0]);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl w-full max-w-lg p-6 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white transition cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>

        <div className="flex items-center gap-2.5 mb-2">
          <div className="p-2 rounded-xl bg-zinc-800/80 text-zinc-300 border border-cyan-500/20">
            <Upload className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-zinc-100">Import Tunnel Configuration</h3>
            <p className="text-xs text-zinc-400">
              Supports .hc, .dark, .npv, .conf, or standard vless/vmess links
            </p>
          </div>
        </div>

        {errorMsg && (
          <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* Drag & Drop Area */}
        <div
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onClick={() => fileInputRef.current?.click()}
          className={`border-2 border-dashed rounded-xl p-6 text-center cursor-pointer transition-all duration-200 mb-4 ${
            isDragging
              ? 'border-cyan-400 bg-cyan-950/20 scale-[0.99]'
              : 'border-zinc-800/90/80 hover:border-slate-600 bg-[#09090B]/40 hover:bg-slate-850/40'
          }`}
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={(e) => e.target.files && handleFile(e.target.files[0])}
            accept=".hc,.dark,.npv,.npvt,.conf,.txt"
            className="hidden"
          />
          <FileUp className="w-8 h-8 mx-auto text-zinc-400 mb-2" />
          <p className="text-xs font-semibold text-zinc-200">
            Drag & drop config file here, or <span className="text-zinc-300 underline">browse</span>
          </p>
          <p className="text-[11px] text-zinc-500 mt-1">
            HTTP Custom (.hc), DarkTunnel (.dark), NapsternetV (.npv/.npvt), WireGuard (.conf)
          </p>
        </div>

        {/* Manual Paste Textarea */}
        <div className="mb-4">
          <label className="text-xs font-semibold text-zinc-300 block mb-1.5 flex items-center gap-1.5">
            <Link className="w-3.5 h-3.5 text-zinc-300" />
            <span>Or paste config link / raw payload:</span>
          </label>
          <textarea
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder="Paste vless://, vmess://, trojan://, ss://, darktunnel:// or falcontunnel:// link here..."
            rows={3}
            className="w-full bg-[#09090B] border border-zinc-800/90/80 rounded-xl p-3 text-xs font-mono text-zinc-200 placeholder-slate-600 focus:outline-none focus:border-zinc-600"
          />
        </div>

        {/* Quick sample link inserters */}
        <div className="mb-4 flex flex-wrap gap-1.5">
          <span className="text-[10px] text-zinc-500 self-center mr-1">Quick Samples:</span>
          <button
            type="button"
            onClick={() =>
              setInputText(
                'vless://b8f419c8-04ea-4c57-897b-89da595fbbe4@104.18.23.45:443?encryption=none&security=tls&sni=vpn.anynejma.cfd&type=ws&path=%2F#Orange%20Cloudflare%20Star6'
              )
            }
            className="text-[10px] px-2 py-0.5 rounded bg-zinc-900 hover:bg-slate-750 text-cyan-300 border border-zinc-800/90"
          >
            Orange *6 VLESS
          </button>
          <button
            type="button"
            onClick={() =>
              setInputText(
                'trojan://pass123@172.67.182.20:443?security=tls&sni=instagram.com#IAM%20Trojan%20Social'
              )
            }
            className="text-[10px] px-2 py-0.5 rounded bg-zinc-900 hover:bg-slate-750 text-indigo-300 border border-zinc-800/90"
          >
            IAM *6 Trojan
          </button>
        </div>

        <div className="flex gap-2">
          <button
            onClick={() => handleImport()}
            disabled={isLoading}
            className="flex-1 py-2.5 px-4 rounded-xl bg-zinc-100 hover:bg-white text-zinc-950 font-bold text-xs shadow-lg shadow-cyan-950/50 flex items-center justify-center gap-2 cursor-pointer transition disabled:opacity-50"
          >
            {isLoading ? <Upload className="w-4 h-4 animate-spin" /> : <Check className="w-4 h-4" />}
            <span>{isLoading ? 'Parsing Config...' : 'Import Configuration'}</span>
          </button>
          <button
            onClick={onClose}
            className="py-2.5 px-4 rounded-xl bg-zinc-900 hover:bg-slate-750 text-zinc-300 font-semibold text-xs cursor-pointer transition"
          >
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
};
