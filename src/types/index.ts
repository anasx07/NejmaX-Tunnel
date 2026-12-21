export type ProtocolType =
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'wireguard'
  | 'http_custom'
  | 'darktunnel'
  | 'napsternetv';

export type TunnelMode = 'tun' | 'proxy';

export type TunnelState = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Profile {
  id: string;
  name: string;
  protocol: ProtocolType;
  server: string;
  port: number;
  uuid?: string;
  password?: string;
  security?: string; // tls, reality, none
  sni?: string;
  path?: string;
  transport?: 'tcp' | 'ws' | 'grpc' | 'h2' | 'udp';
  operatorTag?: 'IAM' | 'Orange' | 'Inwi' | 'Global';
  ping?: number | null;
  rawUri?: string;
  isDefault?: boolean;
  payload?: string;
  pbk?: string;
  sid?: string;
  customProxy?: {
    host: string;
    port: number;
    enabled: boolean;
  };
}

export interface TelemetryData {
  uploadBytesPerSec: number;
  downloadBytesPerSec: number;
  totalUploadedBytes: number;
  totalDownloadedBytes: number;
  pingMs: number;
  connectedSince?: number | null;
}

export interface LogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'debug';
  message: string;
}

export interface ScanTargetResult {
  id: string;
  host: string;
  port: number;
  latencyMs: number | null;
  jitterMs?: number | null;
  lossPct?: number | null;
  samples?: number | null;
  colo?: string | null;
  status: 'pending' | 'alive' | 'slow' | 'timeout' | 'blocked';
  operator?: 'IAM' | 'Orange' | 'Inwi' | 'Cloudflare' | 'Google';
}

export interface PayloadPreset {
  id: string;
  name: string;
  operator: 'Orange' | 'Inwi' | 'IAM' | 'General';
  description: string;
  method: string;
  payload: string;
  customProxyHost?: string;
  customProxyPort?: number;
}
