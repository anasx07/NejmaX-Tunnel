import React, { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { Profile } from '../../types';
import { X, Copy, Check, QrCode } from 'lucide-react';

interface QrCodeModalProps {
  profile: Profile | null;
  onClose: () => void;
}

export const QrCodeModal: React.FC<QrCodeModalProps> = ({ profile, onClose }) => {
  const [copied, setCopied] = useState(false);

  if (!profile) return null;

  const qrValue = profile.rawUri || `${profile.protocol}://${profile.server}:${profile.port}`;

  const handleCopy = () => {
    navigator.clipboard.writeText(qrValue);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl w-full max-w-sm p-6 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white transition cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>

        <div className="flex items-center gap-2 mb-4">
          <QrCode className="w-5 h-5 text-zinc-300" />
          <h3 className="text-base font-bold text-zinc-100">Export Profile QR Code</h3>
        </div>

        <p className="text-xs text-zinc-400 mb-4 truncate font-medium">
          {profile.name} ({profile.protocol.toUpperCase()})
        </p>

        {/* QR Code Container */}
        <div className="bg-white p-4 rounded-xl flex items-center justify-center mx-auto shadow-inner w-56 h-56 mb-4">
          <QRCodeSVG value={qrValue} size={192} level="M" />
        </div>

        <p className="text-[11px] text-zinc-500 text-center mb-4">
          Scan with NapsternetV, DarkTunnel, v2rayNG or any mobile client.
        </p>

        <div className="flex gap-2">
          <button
            onClick={handleCopy}
            className="flex-1 py-2 px-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-2 transition cursor-pointer"
          >
            {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
            <span>{copied ? 'Copied to Clipboard!' : 'Copy Config URI'}</span>
          </button>
          <button
            onClick={onClose}
            className="py-2 px-4 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-300 font-semibold text-xs transition cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
