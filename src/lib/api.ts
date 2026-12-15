export interface Stats {
  activeUsers: number;
  uptime: string;
  totalLogsProcessed: number;
  logRatePerMinute?: number;
  threatsDetected: number;
  systemHealth: string;
  activeBlocks: number;
  cpuUsage: { time: string; value: number }[];
  threatDistribution: { name: string; value: number }[];
}

export type Severity = 'CRITICAL' | 'WARNING' | 'INFO';

export interface Alert {
  id: number | string;
  type: Severity;
  source: string;
  message: string;
  timestamp: string;
  host?: string;
}

export interface Block {
  ip: string;
  reason: string;
  blockedAt?: string;
  expiry: string;
  host?: string;
  dryRun?: boolean;
}

export interface Host {
  name: string;
  lastSeen: string;
  firstSeen: string;
  online: boolean;
  uptimeSeconds?: number;
  linesPerMinute?: number;
  totalLines?: number;
  cpuPercent?: number;
  dryRun?: boolean;
  agentVersion?: string;
}

export interface StorageStatus {
  configured: boolean;
  kind: 'memory' | 'redis' | null;
  ingestEnabled: boolean;
  error?: string;
}

export interface Dashboard {
  mode: 'live' | 'demo';
  hosts: Host[];
  storage: StorageStatus;
  stats: Stats;
  alerts: Alert[];
  blocks: Block[];
}

export interface AnalysisResult {
  text: string;
  source?: 'gemini' | 'rules';
  note?: string;
  isError?: boolean;
}

export async function getJSON<T>(url: string): Promise<T> {
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

export async function analyzeLog(logEntry: string): Promise<AnalysisResult> {
  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ logEntry }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || typeof data.analysis !== 'string') {
    throw new Error(data.error || `Analysis service returned HTTP ${res.status}`);
  }
  return { text: data.analysis, source: data.source, note: data.note };
}

export const REPO_URL = 'https://github.com/saiharsha0546-dot/Linux-Log-Monitoring-System';
