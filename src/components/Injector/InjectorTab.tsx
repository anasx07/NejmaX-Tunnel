import React, { useState, useRef, useEffect } from 'react';
import { useTunnel } from '../../context/TunnelContext';
import {
  Cpu,
  Save,
  Sparkles,
  Check,
  Code2,
} from 'lucide-react';

const PAYLOAD_PRESETS = [
  {
    name: 'Orange *6 FreeNet Fronting',
    operator: 'Orange',
    method: 'CONNECT',
    proxyHost: '',
    proxyPort: 8080,
    payload:
      'CONNECT [host_port] [protocol][crlf]Host: vpn.anynejma.cfd[crlf]X-Online-Host: vpn.anynejma.cfd[crlf]X-Forward-Host: vpn.anynejma.cfd[crlf]Connection: Keep-Alive[crlf]User-Agent: [ua][crlf][crlf]',
  },
  {
    name: 'Inwi *6 TikTok Split WS',
    operator: 'Inwi',
    method: 'GET',
    proxyHost: '',
    proxyPort: 8080,
    payload:
      'GET / HTTP/1.1[crlf]Host: v16-webapp-prime.tiktokcdn.com[crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][split]CONNECT [host_port] [protocol][crlf][crlf]',
  },
  {
    name: 'IAM *6 Instagram Decoy',
    operator: 'IAM',
    method: 'GET',
    proxyHost: '',
    proxyPort: 8080,
    payload:
      'GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]Sec-WebSocket-Key: [raw][crlf]Origin: https://www.instagram.com[crlf][crlf]',
  },
  {
    name: 'HTTP Custom Direct CONNECT',
    operator: 'General',
    method: 'CONNECT',
    proxyHost: '',
    proxyPort: 8080,
    payload:
      'CONNECT [host_port] [protocol][crlf]Host: [host][crlf]User-Agent: [ua][crlf][crlf]',
  },
];

const PLACEHOLDERS = [
  '[host]',
  '[port]',
  '[host_port]',
  '[protocol]',
  '[method]',
  '[crlf]',
  '[lf]',
  '[cr]',
  '[ua]',
  '[raw]',
  '[split]',
  '[instant_split]',
  '[delay_split]',
];

const HTTP_METHODS = ['CONNECT', 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'TRACE', 'PATCH'];

export const InjectorTab: React.FC = () => {
  const { activeProfile, updateProfilePayload, addLog } = useTunnel();
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const [payloadText, setPayloadText] = useState<string>(
    activeProfile?.payload || PAYLOAD_PRESETS[0].payload
  );
  const [selectedMethod, setSelectedMethod] = useState<string>('CONNECT');
  const [useProxy, setUseProxy] = useState<boolean>(
    Boolean(activeProfile?.customProxy?.enabled)
  );
  const [proxyHost, setProxyHost] = useState<string>(
    activeProfile?.customProxy?.host || ''
  );
  const [proxyPort, setProxyPort] = useState<number>(
    activeProfile?.customProxy?.port || 8080
  );
  const [savedSuccess, setSavedSuccess] = useState<boolean>(false);

  // Sync if activeProfile changes
  useEffect(() => {
    if (activeProfile?.payload) {
      setPayloadText(activeProfile.payload);
    }
    if (activeProfile?.customProxy) {
      setUseProxy(activeProfile.customProxy.enabled);
      setProxyHost(activeProfile.customProxy.host);
      setProxyPort(activeProfile.customProxy.port);
    }
  }, [activeProfile]);

  const insertPlaceholder = (tag: string) => {
    const textarea = textareaRef.current;
    if (!textarea) {
      setPayloadText((prev) => prev + tag);
      return;
    }

    const start = textarea.selectionStart;
    const end = textarea.selectionEnd;
    const nextText =
      payloadText.substring(0, start) + tag + payloadText.substring(end);

    setPayloadText(nextText);

    setTimeout(() => {
      textarea.focus();
      textarea.setSelectionRange(start + tag.length, start + tag.length);
    }, 0);
  };

  const handleApplyPreset = (preset: (typeof PAYLOAD_PRESETS)[0]) => {
    setPayloadText(preset.payload);
    setSelectedMethod(preset.method);
    if (preset.proxyHost) {
      setProxyHost(preset.proxyHost);
      setProxyPort(preset.proxyPort);
      setUseProxy(true);
    }
  };

  const handleSave = () => {
    if (!activeProfile) return;
    updateProfilePayload(
      activeProfile.id,
      payloadText,
      useProxy ? proxyHost : undefined,
      useProxy ? proxyPort : undefined
    );
    setSavedSuccess(true);
    setTimeout(() => setSavedSuccess(false), 2000);
    addLog(`Saved custom injector payload for profile [${activeProfile.name}]`, 'info');
  };

  // Preview how placeholders would expand
  const generatePreview = () => {
    const host = activeProfile?.sni || activeProfile?.server || 'vpn.anynejma.cfd';
    const port = activeProfile?.port || 443;
    return payloadText
      .replace(/\[host_port\]/g, `${host}:${port}`)
      .replace(/\[host\]/g, host)
      .replace(/\[port\]/g, port.toString())
      .replace(/\[protocol\]/g, 'HTTP/1.1')
      .replace(/\[method\]/g, selectedMethod)
      .replace(/\[ua\]/g, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0')
      .replace(/\[raw\]/g, 'dGhlIHNhbXBsZSBub25jZQ==')
      .replace(/\[crlf\]/g, '\r\n')
      .replace(/\[split\]/g, '\n--- [SPLIT PACKET DELIMITER] ---\n');
  };

  return (
    <div className="flex-1 overflow-y-auto px-6 py-6 max-w-4xl mx-auto w-full flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100 flex items-center gap-2">
            <Cpu className="w-5 h-5 text-zinc-300" />
            <span>Payload Injector (HTTP Custom Style)</span>
          </h2>
          <p className="text-xs text-zinc-400">
            Customize header injection, packet splitting, and proxy payloads for active profile
          </p>
        </div>

        <button
          onClick={handleSave}
          className="flex items-center justify-center gap-2 py-2 px-5 rounded-xl bg-zinc-100 hover:bg-white text-zinc-950 font-medium text-xs shadow-sm transition cursor-pointer"
        >
          {savedSuccess ? <Check className="w-4 h-4 text-emerald-300" /> : <Save className="w-4 h-4" />}
          <span>{savedSuccess ? 'Payload Saved!' : 'Save & Bind Payload'}</span>
        </button>
      </div>

      {/* Preset bar */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl p-4 shadow-md">
        <label className="text-xs font-bold text-zinc-300 block mb-2 flex items-center gap-1.5">
          <Sparkles className="w-3.5 h-3.5 text-zinc-300" />
          <span>Quick Payload Presets:</span>
        </label>
        <div className="flex flex-wrap gap-2">
          {PAYLOAD_PRESETS.map((p) => (
            <button
              key={p.name}
              onClick={() => handleApplyPreset(p)}
              className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-900/70 hover:bg-slate-750 text-zinc-300 hover:text-white border border-zinc-800/90/60 transition cursor-pointer"
            >
              <span className="text-zinc-300 mr-1.5 font-bold">[{p.operator}]</span>
              {p.name}
            </button>
          ))}
        </div>
      </div>

      {/* Editor & Placeholder Controls */}
      <div className="bg-[#111113] border border-zinc-800/90 rounded-2xl p-4 shadow-md">
        {/* Placeholder tag buttons */}
        <div className="mb-3">
          <span className="text-xs font-semibold text-zinc-400 block mb-2">
            Click to insert placeholders at cursor:
          </span>
          <div className="flex flex-wrap gap-1.5">
            {PLACEHOLDERS.map((tag) => (
              <button
                key={tag}
                type="button"
                onClick={() => insertPlaceholder(tag)}
                className="px-2 py-1 rounded-lg bg-zinc-900 hover:bg-cyan-950/40 text-cyan-300 hover:text-cyan-200 border border-zinc-800/90 hover:border-zinc-600 text-[11px] font-mono font-semibold transition cursor-pointer"
              >
                {tag}
              </button>
            ))}
          </div>
        </div>

        {/* Textarea */}
        <div className="relative">
          <textarea
            ref={textareaRef}
            rows={6}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            className="w-full bg-[#09090B] border border-zinc-800/90/90 rounded-xl p-3.5 text-xs font-mono text-cyan-200 placeholder-slate-600 focus:outline-none focus:border-zinc-600 leading-relaxed shadow-inner"
            placeholder="CONNECT [host_port] [protocol][crlf]Host: [host][crlf][crlf]"
          />
        </div>

        {/* Method & Remote Proxy Settings */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4 pt-3 border-t border-zinc-800/90">
          <div>
            <label className="text-xs font-semibold text-zinc-400 block mb-1.5">
              Request Method:
            </label>
            <div className="flex flex-wrap gap-1">
              {HTTP_METHODS.map((m) => (
                <button
                  key={m}
                  onClick={() => setSelectedMethod(m)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-bold transition cursor-pointer ${
                    selectedMethod === m
                      ? 'bg-zinc-800 text-white'
                      : 'bg-zinc-900 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="text-xs font-semibold text-zinc-400">
                Custom Remote / Squid Proxy:
              </label>
              <button
                onClick={() => setUseProxy(!useProxy)}
                className={`text-[11px] font-bold px-2 py-0.5 rounded cursor-pointer ${
                  useProxy ? 'bg-zinc-800 text-cyan-300' : 'bg-zinc-900 text-zinc-500'
                }`}
              >
                {useProxy ? 'ENABLED' : 'DISABLED'}
              </button>
            </div>
            {useProxy && (
              <div className="flex gap-2">
                <input
                  type="text"
                  placeholder="Proxy Host / IP (e.g. 10.150.1.1)"
                  value={proxyHost}
                  onChange={(e) => setProxyHost(e.target.value)}
                  className="flex-1 bg-[#09090B] border border-zinc-800/90/80 rounded-xl px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder-slate-600 focus:outline-none focus:border-zinc-600"
                />
                <input
                  type="number"
                  placeholder="8080"
                  value={proxyPort}
                  onChange={(e) => setProxyPort(parseInt(e.target.value, 10) || 8080)}
                  className="w-20 bg-[#09090B] border border-zinc-800/90/80 rounded-xl px-2 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
                />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Live Preview Box */}
      <div className="bg-[#111113] border border-zinc-800/90/60 rounded-2xl p-4 shadow-sm">
        <span className="text-xs font-bold text-zinc-400 flex items-center gap-1.5 mb-2 uppercase tracking-wider">
          <Code2 className="w-3.5 h-3.5 text-indigo-400" />
          <span>Live Compiled Request Preview</span>
        </span>
        <pre className="bg-[#09090B] border border-slate-850 p-3.5 rounded-xl text-[11px] font-mono text-zinc-300 overflow-x-auto whitespace-pre-wrap leading-relaxed">
          {generatePreview()}
        </pre>
      </div>
    </div>
  );
};
