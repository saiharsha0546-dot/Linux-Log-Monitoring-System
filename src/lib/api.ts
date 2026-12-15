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
  id: number;
  type: Severity;
  source: string;
  message: string;
  timestamp: string;
}

export interface Block {
  ip: string;
  reason: string;
  blockedAt?: string;
  expiry: string;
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
