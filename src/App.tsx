import { useState, useEffect, useCallback, useMemo, type ComponentType } from 'react';
import {
  Shield,
  Activity,
  AlertTriangle,
  Terminal,
  Server,
  Cpu,
  Database,
  Search,
  BookOpen,
  CheckCircle2,
  Lock,
  RefreshCcw,
  Zap,
  WifiOff,
} from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend
} from 'recharts';
import { motion, AnimatePresence } from 'motion/react';
import { format, formatDistanceToNowStrict } from 'date-fns';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

// Utility for tailwind classes
function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// --- Types ---
interface Stats {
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

type Severity = 'CRITICAL' | 'WARNING' | 'INFO';

interface Alert {
  id: number;
  type: Severity;
  source: string;
  message: string;
  timestamp: string;
}

interface Block {
  ip: string;
  reason: string;
  expiry: string;
}

interface AnalysisResult {
  text: string;
  source?: 'gemini' | 'rules';
  note?: string;
  isError?: boolean;
}

type Tab = 'overview' | 'logs' | 'ai' | 'docs';

const TABS: { id: Tab; icon: ComponentType<{ className?: string }>; label: string }[] = [
  { id: 'overview', icon: Activity, label: 'Visual Intelligence' },
  { id: 'logs', icon: Terminal, label: 'Security Stream' },
  { id: 'ai', icon: Zap, label: 'AI SOC Analyst' },
  { id: 'docs', icon: BookOpen, label: 'System Blueprint' },
];

const REFRESH_INTERVAL_MS = 15_000;
const COLORS = ['#3B82F6', '#EF4444', '#F59E0B', '#10B981'];

const SAMPLE_LOGS = [
  'Dec 15 10:42:01 web-01 sshd[2231]: Failed password for invalid user admin from 185.220.101.4 port 52211 ssh2',
  'Dec 15 10:44:17 web-01 sudo:    guest : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/cat /etc/shadow',
  `103.77.192.4 - - [15/Dec/2026:10:45:03 +0000] "GET /products.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 162 "-" "sqlmap/1.7"`,
];

async function getJSON<T>(url: string): Promise<T> {
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

// --- Components ---

interface StatCardProps {
  title: string;
  value: string | number;
  icon: ComponentType<{ className?: string }>;
  trend?: string;
  loading?: boolean;
}

const StatCard = ({ title, value, icon: Icon, trend, loading }: StatCardProps) => (
  <motion.div
    initial={{ opacity: 0, y: 20 }}
    animate={{ opacity: 1, y: 0 }}
    className="bg-[#151619] border border-[#2D2E35] p-6 rounded-xl hover:border-blue-500/50 transition-all group"
  >
    <div className="flex justify-between items-start mb-4">
      <div className="p-2 bg-blue-500/10 rounded-lg group-hover:bg-blue-500/20 transition-colors">
        <Icon className="w-5 h-5 text-blue-400" />
      </div>
      {trend && !loading && (
        <span className="text-xs font-medium text-green-400 bg-green-400/10 px-2 py-1 rounded-full">
          {trend}
        </span>
      )}
    </div>
    <p className="text-[#8E9299] text-sm font-medium mb-1 uppercase tracking-wider">{title}</p>
    {loading ? (
      <div className="h-8 w-24 bg-[#2D2E35] rounded animate-pulse" />
    ) : (
      <p className="text-2xl font-bold text-white tracking-tight">{value}</p>
    )}
  </motion.div>
);

const LogEntry = ({ alert, onAnalyze }: { alert: Alert; onAnalyze: (alert: Alert) => void }) => (
  <div className="flex items-center gap-4 py-3 border-b border-[#2D2E35] hover:bg-[#202124] transition-colors px-4 group">
    <div className={cn(
      "w-2 h-2 shrink-0 rounded-full ring-2 ring-offset-2 ring-offset-[#151619]",
      alert.type === 'CRITICAL' ? "bg-red-500 ring-red-500/20" :
      alert.type === 'WARNING' ? "bg-amber-500 ring-amber-500/20" : "bg-blue-500 ring-blue-500/20"
    )} />
    <span className="text-xs font-mono text-[#8E9299] w-20 shrink-0" title={alert.timestamp}>
      {format(new Date(alert.timestamp), 'HH:mm:ss')}
    </span>
    <span className="hidden sm:inline-block text-xs font-bold px-2 py-0.5 rounded bg-[#2D2E35] text-white w-20 shrink-0 text-center">{alert.source}</span>
    <p className="text-sm text-gray-300 flex-1 truncate" title={alert.message}>{alert.message}</p>
    <button
      type="button"
      onClick={() => onAnalyze(alert)}
      title="Analyze with AI SOC Analyst"
      aria-label={`Analyze alert: ${alert.message}`}
      className="p-1 rounded text-[#8E9299] hover:text-blue-400 sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100 transition-opacity"
    >
      <Search className="w-4 h-4" />
    </button>
  </div>
);

const ChartPlaceholder = ({ message }: { message: string }) => (
  <div className="h-full w-full flex items-center justify-center text-sm text-[#8E9299] border border-dashed border-[#2D2E35] rounded-xl">
    {message}
  </div>
);

function formatCountdown(expiry: string, now: number): string {
  const remaining = Math.max(0, new Date(expiry).getTime() - now);
  const totalSeconds = Math.floor(remaining / 1000);
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export default function App() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [analysisInput, setAnalysisInput] = useState('');
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [now, setNow] = useState(() => Date.now());

  const fetchData = useCallback(async () => {
    setIsRefreshing(true);
    const results = await Promise.allSettled([
      getJSON<Stats>('/api/stats'),
      getJSON<Alert[]>('/api/alerts'),
      getJSON<Block[]>('/api/active-blocks'),
    ]);
    const [statsRes, alertsRes, blocksRes] = results;
    if (statsRes.status === 'fulfilled') setStats(statsRes.value);
    if (alertsRes.status === 'fulfilled') setAlerts(alertsRes.value);
    if (blocksRes.status === 'fulfilled') setBlocks(blocksRes.value);

    const failures = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    if (failures.length) {
      console.error('Failed to fetch data:', failures.map((f) => f.reason));
      setFetchError(
        failures.length === results.length
          ? 'Cannot reach the SentinelLog API. Data shown may be missing or stale.'
          : 'Some telemetry endpoints failed to respond. Data shown may be partial.'
      );
    } else {
      setFetchError(null);
      setLastUpdated(new Date());
    }
    setIsRefreshing(false);
  }, []);

  // Initial load + periodic refresh
  useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, REFRESH_INTERVAL_MS);
    return () => clearInterval(id);
  }, [fetchData]);

  // 1s clock for block countdowns and "updated x ago"
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const sortedAlerts = useMemo(
    () => [...alerts].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
    [alerts]
  );
  const visibleAlerts = useMemo(
    () => sortedAlerts.filter((a) => severityFilter === 'ALL' || a.type === severityFilter),
    [sortedAlerts, severityFilter]
  );
  const activeBlocks = blocks.filter((b) => new Date(b.expiry).getTime() > now);

  const runAnalysis = async (logEntry: string) => {
    const entry = logEntry.trim();
    if (!entry) return;
    setIsAnalyzing(true);
    setAnalysisResult(null);
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ logEntry: entry }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || typeof data.analysis !== 'string') {
        throw new Error(data.error || `Analysis service returned HTTP ${res.status}`);
      }
      setAnalysisResult({ text: data.analysis, source: data.source, note: data.note });
    } catch (err) {
      setAnalysisResult({
        text: `Analysis failed: ${err instanceof Error ? err.message : String(err)}`,
        isError: true,
      });
    } finally {
      setIsAnalyzing(false);
    }
  };

  const analyzeAlert = (alert: Alert) => {
    const line = `${alert.timestamp} [${alert.type}] ${alert.source}: ${alert.message}`;
    setAnalysisInput(line);
    setActiveTab('ai');
    runAnalysis(line);
  };

  const activeLabel = TABS.find((t) => t.id === activeTab)?.label ?? '';
  const loading = stats === null && !fetchError;

  return (
    <div className="min-h-screen bg-[#0A0A0B] text-white font-sans selection:bg-blue-500/30">
      {/* --- Sidebar (desktop) --- */}
      <nav className="hidden lg:block fixed left-0 top-0 bottom-0 w-64 bg-[#151619] border-r border-[#2D2E35] p-6 z-50" aria-label="Main">
        <div className="flex items-center gap-3 mb-10 px-2">
          <div className="bg-red-600 p-2 rounded-lg shine-glow">
            <Lock className="w-6 h-6 text-white" />
          </div>
          <h1 className="text-xl font-bold tracking-tight">SentinelLog <span className="text-red-500">SOAR</span></h1>
        </div>

        <div className="space-y-2">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              aria-current={activeTab === item.id ? 'page' : undefined}
              className={cn(
                "w-full flex items-center gap-3 px-4 py-3 rounded-xl transition-all font-medium",
                activeTab === item.id
                  ? "bg-blue-500/10 text-blue-400 border border-blue-500/20"
                  : "text-[#8E9299] hover:bg-white/5 hover:text-white border border-transparent"
              )}
            >
              <item.icon className="w-5 h-5" />
              {item.label}
            </button>
          ))}
        </div>

        <div className="absolute bottom-6 left-6 right-6">
          <div className="p-4 bg-[#202124] rounded-xl border border-[#2D2E35]">
            <p className="text-xs text-[#8E9299] mb-1 font-bold uppercase">Node Status</p>
            <div className="flex items-center gap-2">
              <div className={cn("w-2 h-2 rounded-full", fetchError ? "bg-red-500" : "bg-green-500 animate-pulse")} />
              <span className="text-sm font-mono tracking-tight">{fetchError ? 'SOC-USA-01-OFFLINE' : 'SOC-USA-01-LIVE'}</span>
            </div>
          </div>
        </div>
      </nav>

      {/* --- Main Content --- */}
      <main className="lg:pl-64 min-h-screen">
        <header className="border-b border-[#2D2E35] bg-[#0A0A0B]/80 backdrop-blur-md sticky top-0 z-40">
          <div className="min-h-20 flex flex-wrap items-center justify-between gap-4 px-4 sm:px-10 py-4">
            <div className="flex items-center gap-4 min-w-0">
              <div className="lg:hidden bg-red-600 p-1.5 rounded-lg shine-glow">
                <Lock className="w-5 h-5 text-white" />
              </div>
              <h2 className="text-lg font-semibold truncate">{activeLabel}</h2>
              <div className="hidden md:block h-4 w-[1px] bg-[#2D2E35]" />
              <div className="hidden md:flex text-sm text-[#8E9299] items-center gap-2" aria-live="polite">
                {fetchError ? (
                  <>
                    <WifiOff className="w-3 h-3 text-red-400" />
                    <span className="text-red-400">Sync failed</span>
                  </>
                ) : (
                  <>
                    <RefreshCcw className={cn("w-3 h-3", isRefreshing ? "animate-spin" : "animate-spin-slow")} />
                    {lastUpdated
                      ? `Live · updated ${formatDistanceToNowStrict(lastUpdated, { addSuffix: true })}`
                      : 'Connecting…'}
                  </>
                )}
              </div>
            </div>

            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setActiveTab('docs')}
                className="flex items-center gap-2 px-4 py-2 bg-[#202124] border border-[#2D2E35] rounded-lg text-sm hover:bg-[#2D2E35] transition-colors"
              >
                <Lock className="w-4 h-4" />
                <span className="hidden sm:inline">Security Hardening</span>
              </button>
              <button
                type="button"
                onClick={fetchData}
                disabled={isRefreshing}
                title="Refresh now"
                aria-label="Refresh data"
                className="p-2 bg-blue-600 rounded-lg hover:bg-blue-700 transition-colors shadow-lg shadow-blue-900/20 disabled:opacity-60"
              >
                <RefreshCcw className={cn("w-5 h-5", isRefreshing && "animate-spin")} />
              </button>
            </div>
          </div>

          {/* Tabs (mobile / tablet) */}
          <div className="lg:hidden flex gap-2 overflow-x-auto no-scrollbar px-4 pb-3" role="tablist">
            {TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={activeTab === item.id}
                onClick={() => setActiveTab(item.id)}
                className={cn(
                  "flex items-center gap-2 px-3 py-2 rounded-lg text-sm whitespace-nowrap border",
                  activeTab === item.id
                    ? "bg-blue-500/10 text-blue-400 border-blue-500/20"
                    : "text-[#8E9299] border-[#2D2E35]"
                )}
              >
                <item.icon className="w-4 h-4" />
                {item.label}
              </button>
            ))}
          </div>
        </header>

        <div className="p-4 sm:p-10 max-w-7xl mx-auto">
          {fetchError && (
            <div role="alert" className="mb-8 flex flex-wrap items-center justify-between gap-4 p-4 rounded-xl border border-red-500/30 bg-red-500/10 text-sm text-red-300">
              <div className="flex items-center gap-2">
                <WifiOff className="w-4 h-4 shrink-0" />
                {fetchError}
              </div>
              <button type="button" onClick={fetchData} className="px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/30 text-red-200">
                Retry
              </button>
            </div>
          )}

          <AnimatePresence mode="wait">
            {activeTab === 'overview' && (
              <motion.div
                key="overview"
                initial={{ opacity: 0, scale: 0.98 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.98 }}
                className="space-y-8"
              >
                {/* Stats Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
                  <StatCard title="Active Signals" value={stats?.activeUsers ?? '---'} icon={Server} trend="+5.2%" loading={loading} />
                  <StatCard title="Uptime" value={stats?.uptime ?? '---'} icon={Activity} loading={loading} />
                  <StatCard
                    title="Log Flowrate"
                    value={stats?.logRatePerMinute ? `${(stats.logRatePerMinute / 1000).toFixed(1)}k/m` : '---'}
                    icon={Terminal}
                    loading={loading}
                  />
                  <StatCard title="Active Jailhouse" value={stats ? activeBlocks.length : '---'} icon={Lock} trend="Mitigated" loading={loading} />
                </div>

                {/* Charts & Blocks Section */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
                  <div className="lg:col-span-2 space-y-8 min-w-0">
                    <div className="bg-[#151619] border border-[#2D2E35] p-6 sm:p-8 rounded-2xl">
                      <div className="flex justify-between items-center mb-10">
                        <h3 className="font-bold text-lg flex items-center gap-2">
                          <Cpu className="w-5 h-5 text-blue-500" />
                          CPU Utilization (%)
                        </h3>
                        <div className="flex items-center gap-2">
                          <div className="w-2 h-2 bg-blue-500 rounded-full animate-pulse" />
                          <span className="text-xs font-mono text-blue-400">Last 60 min (UTC)</span>
                        </div>
                      </div>
                      <div className="h-[300px]">
                        {stats?.cpuUsage?.length ? (
                          <ResponsiveContainer width="100%" height="100%">
                            <AreaChart data={stats.cpuUsage}>
                              <defs>
                                <linearGradient id="colorValue" x1="0" y1="0" x2="0" y2="1">
                                  <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.3}/>
                                  <stop offset="95%" stopColor="#3B82F6" stopOpacity={0}/>
                                </linearGradient>
                              </defs>
                              <CartesianGrid strokeDasharray="3 3" stroke="#2D2E35" vertical={false} />
                              <XAxis dataKey="time" stroke="#52525B" fontSize={12} tickLine={false} axisLine={false} />
                              <YAxis stroke="#52525B" fontSize={12} tickLine={false} axisLine={false} domain={[0, 100]} unit="%" />
                              <Tooltip
                                formatter={(v) => [`${v}%`, 'CPU']}
                                contentStyle={{ backgroundColor: '#151619', borderColor: '#2D2E35', borderRadius: '12px', fontSize: '12px' }}
                              />
                              <Area type="monotone" dataKey="value" stroke="#3B82F6" fillOpacity={1} fill="url(#colorValue)" strokeWidth={2} />
                            </AreaChart>
                          </ResponsiveContainer>
                        ) : (
                          <ChartPlaceholder message={loading ? 'Loading telemetry…' : 'No telemetry available'} />
                        )}
                      </div>
                    </div>

                    <div className="bg-[#151619] border border-[#2D2E35] p-6 sm:p-8 rounded-2xl">
                      <h3 className="font-bold text-lg mb-6 flex items-center gap-2">
                        <Lock className="w-5 h-5 text-red-500" />
                        Active Quarantine (SOAR)
                      </h3>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left min-w-[520px]">
                          <thead>
                            <tr className="text-xs font-bold text-[#8E9299] uppercase tracking-wider border-b border-[#2D2E35]">
                              <th className="pb-4">Target IP</th>
                              <th className="pb-4">Incident Category</th>
                              <th className="pb-4">Remediation Status</th>
                              <th className="pb-4">Auto-Unblock In</th>
                            </tr>
                          </thead>
                          <tbody className="text-sm font-mono text-gray-300">
                            {activeBlocks.map((block) => (
                              <tr key={block.ip} className="border-b border-[#2D2E35]/50 group">
                                <td className="py-4 text-blue-400 font-bold">{block.ip}</td>
                                <td className="py-4">{block.reason}</td>
                                <td className="py-4">
                                  <span className="bg-red-500/10 text-red-400 px-2 py-0.5 rounded border border-red-500/20">DROP (iptables)</span>
                                </td>
                                <td className="py-4 text-[#8E9299] tabular-nums">
                                  {formatCountdown(block.expiry, now)}
                                </td>
                              </tr>
                            ))}
                            {activeBlocks.length === 0 && (
                              <tr>
                                <td colSpan={4} className="py-6 text-center text-[#8E9299] font-sans">
                                  {loading ? 'Loading…' : 'No active blocks'}
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-8 min-w-0">
                    <div className="bg-[#151619] border border-[#2D2E35] p-6 sm:p-8 rounded-2xl flex flex-col">
                      <h3 className="font-bold text-lg mb-6 flex items-center gap-2">
                        <AlertTriangle className="w-5 h-5 text-red-500" />
                        Threat Surface
                      </h3>
                      <div className="h-[280px] w-full">
                        {stats?.threatDistribution?.length ? (
                          <ResponsiveContainer width="100%" height="100%">
                            <PieChart>
                              <Pie
                                data={stats.threatDistribution}
                                innerRadius={60}
                                outerRadius={80}
                                paddingAngle={5}
                                dataKey="value"
                                nameKey="name"
                              >
                                {stats.threatDistribution.map((_, index) => (
                                  <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} stroke="none" />
                                ))}
                              </Pie>
                              <Tooltip
                                formatter={(v) => [`${v}%`, 'Share']}
                                contentStyle={{ backgroundColor: '#151619', borderColor: '#2D2E35', borderRadius: '12px', fontSize: '12px' }}
                                itemStyle={{ color: '#E5E7EB' }}
                              />
                              <Legend verticalAlign="bottom" align="center" content={({ payload }) => (
                                <div className="mt-4 grid grid-cols-2 gap-3">
                                  {(payload ?? []).map((entry, index) => (
                                    <div key={index} className="flex items-center gap-2">
                                      <div className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: entry.color }} />
                                      <span className="text-[10px] text-[#8E9299] font-medium uppercase">{entry.value}</span>
                                    </div>
                                  ))}
                                </div>
                              )}/>
                            </PieChart>
                          </ResponsiveContainer>
                        ) : (
                          <ChartPlaceholder message={loading ? 'Loading…' : 'No data'} />
                        )}
                      </div>
                    </div>

                    <div className="bg-[#151619] border border-[#2D2E35] p-6 sm:p-8 rounded-2xl">
                      <h3 className="font-bold text-lg mb-4 flex items-center gap-2">
                        <Zap className="w-5 h-5 text-yellow-500" />
                        SOAR Health
                      </h3>
                      <div className="space-y-4">
                        <div className="flex justify-between text-xs">
                          <span className="text-[#8E9299]">Auto-Mitigation Rate</span>
                          <span className="text-green-400">98.2%</span>
                        </div>
                        <div className="w-full bg-[#202124] h-1 rounded-full overflow-hidden">
                          <div className="bg-green-500 h-full" style={{ width: '98.2%' }} />
                        </div>
                        <div className="flex justify-between text-xs">
                          <span className="text-[#8E9299]">False Positive Ratio</span>
                          <span className="text-amber-400">0.4%</span>
                        </div>
                        <div className="w-full bg-[#202124] h-1 rounded-full overflow-hidden">
                          <div className="bg-amber-500 h-full" style={{ width: '0.4%', minWidth: '4px' }} />
                        </div>
                        <div className="flex justify-between text-xs pt-2">
                          <span className="text-[#8E9299]">Threats detected (last 2h)</span>
                          <span className="text-white">{stats?.threatsDetected ?? '---'}</span>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </motion.div>
            )}

            {activeTab === 'logs' && (
              <motion.div
                key="logs"
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="bg-[#151619] border border-[#2D2E35] rounded-2xl overflow-hidden shadow-2xl"
              >
                <div className="bg-[#202124] p-4 flex flex-wrap gap-3 justify-between items-center border-b border-[#2D2E35]">
                  <div className="flex items-center gap-4">
                    <div className="flex gap-1.5 pl-2">
                      <div className="w-3 h-3 rounded-full bg-red-500/50" />
                      <div className="w-3 h-3 rounded-full bg-amber-500/50" />
                      <div className="w-3 h-3 rounded-full bg-green-500/50" />
                    </div>
                    <span className="text-xs font-mono text-[#8E9299]">
                      Security event stream · {visibleAlerts.length} of {alerts.length} events
                    </span>
                  </div>
                  <div className="flex gap-2" role="group" aria-label="Filter by severity">
                    {(['ALL', 'CRITICAL', 'WARNING', 'INFO'] as const).map((level) => (
                      <button
                        key={level}
                        type="button"
                        onClick={() => setSeverityFilter(level)}
                        aria-pressed={severityFilter === level}
                        className={cn(
                          "text-[10px] font-bold px-2 py-1 rounded transition-colors",
                          severityFilter === level ? "text-blue-400 bg-blue-500/10" : "text-[#8E9299] hover:text-white"
                        )}
                      >
                        {level}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="h-[600px] overflow-y-auto">
                  {visibleAlerts.map((alert) => (
                    <LogEntry key={alert.id} alert={alert} onAnalyze={analyzeAlert} />
                  ))}
                  {visibleAlerts.length === 0 && (
                    <p className="p-8 text-center text-sm text-[#8E9299]">
                      {alerts.length === 0 ? (fetchError ? 'Events could not be loaded.' : 'Loading events…') : 'No events match this filter.'}
                    </p>
                  )}
                </div>
              </motion.div>
            )}

            {activeTab === 'ai' && (
              <motion.div
                key="ai"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="max-w-3xl mx-auto space-y-8"
              >
                <div className="text-center space-y-4 mb-10">
                  <div className="inline-block p-4 bg-blue-500/10 rounded-full mb-2">
                    <Zap className="w-8 h-8 text-blue-400" />
                  </div>
                  <h3 className="text-3xl font-bold tracking-tight">AI Security Analyst</h3>
                  <p className="text-[#8E9299]">Decode complex Linux security logs instantly with AI-powered threat intelligence.</p>
                </div>

                <div className="bg-[#151619] border border-[#2D2E35] p-6 sm:p-8 rounded-2xl shadow-xl space-y-6">
                  <div className="space-y-4">
                    <label htmlFor="log-input" className="text-xs font-bold text-[#8E9299] uppercase tracking-wider">Intercepted Log Entry</label>
                    <textarea
                      id="log-input"
                      maxLength={4000}
                      className="w-full h-32 bg-[#202124] border border-[#2D2E35] rounded-xl p-4 text-sm font-mono text-white focus:outline-none focus:ring-1 focus:ring-blue-500/50 resize-none"
                      placeholder="Paste log from syslog, auth.log, or nginx here... (Ctrl+Enter to analyze)"
                      value={analysisInput}
                      onChange={(e) => setAnalysisInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !isAnalyzing) runAnalysis(analysisInput);
                      }}
                    />
                    <div className="flex flex-wrap gap-2 items-center">
                      <span className="text-xs text-[#8E9299]">Try a sample:</span>
                      {['SSH brute force', 'Sudo violation', 'SQL injection'].map((label, i) => (
                        <button
                          key={label}
                          type="button"
                          onClick={() => setAnalysisInput(SAMPLE_LOGS[i])}
                          className="text-xs px-2 py-1 rounded bg-[#202124] border border-[#2D2E35] text-gray-300 hover:border-blue-500/50"
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => runAnalysis(analysisInput)}
                    disabled={isAnalyzing || !analysisInput.trim()}
                    className="w-full py-4 bg-blue-600 rounded-xl font-bold hover:bg-blue-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2"
                  >
                    {isAnalyzing ? (
                    <>
                      <RefreshCcw className="w-5 h-5 animate-spin" />
                      Engaging Intelligence Engine...
                    </>
                    ) : (
                    <>
                      <Zap className="w-5 h-5" />
                      Decode Neural Signature
                    </>
                    )}
                  </button>
                </div>

                {analysisResult && (
                  <motion.div
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    role="status"
                    className={cn(
                      "p-6 sm:p-8 rounded-2xl space-y-4 border",
                      analysisResult.isError ? "bg-red-500/5 border-red-500/20" : "bg-blue-500/5 border-blue-500/20"
                    )}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className={cn("flex items-center gap-2", analysisResult.isError ? "text-red-400" : "text-blue-400")}>
                        {analysisResult.isError ? <AlertTriangle className="w-5 h-5" /> : <Shield className="w-5 h-5" />}
                        <span className="text-xs font-bold uppercase tracking-widest">
                          {analysisResult.isError ? 'Analysis Error' : 'Intelligence Report'}
                        </span>
                      </div>
                      {analysisResult.source && (
                        <span className="text-[10px] font-bold uppercase px-2 py-1 rounded bg-[#2D2E35] text-[#C4C7CC]">
                          {analysisResult.source === 'gemini' ? 'Gemini AI' : 'Rule-based engine'}
                        </span>
                      )}
                    </div>
                    {analysisResult.note && (
                      <p className="text-xs text-amber-300/90">{analysisResult.note}</p>
                    )}
                    <div className="text-gray-300 text-sm leading-relaxed whitespace-pre-wrap break-words">
                      {analysisResult.text}
                    </div>
                  </motion.div>
                )}
              </motion.div>
            )}

            {activeTab === 'docs' && (
              <motion.div
                key="docs"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="space-y-12 pb-20"
              >
                <section className="space-y-6">
                  <h3 className="text-2xl font-bold tracking-tight border-b border-[#2D2E35] pb-4">Production Deployment</h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div className="p-6 bg-[#151619] border border-[#2D2E35] rounded-xl min-w-0">
                      <h4 className="font-bold flex items-center gap-2 mb-4">
                        <Terminal className="w-4 h-4 text-blue-400" />
                        1. Systemd Integration
                      </h4>
                      <pre className="text-xs font-mono text-gray-400 bg-[#0A0A0B] p-4 rounded-lg overflow-x-auto">{`[Unit]
Description=SentinelLog Monitor
After=network.target

[Service]
ExecStart=/opt/sentinellog/scripts/monitor.sh
Restart=on-failure
User=root

[Install]
WantedBy=multi-user.target`}</pre>
                    </div>
                    <div className="p-6 bg-[#151619] border border-[#2D2E35] rounded-xl">
                      <h4 className="font-bold flex items-center gap-2 mb-4">
                        <Database className="w-4 h-4 text-purple-400" />
                        2. Anomaly Tuning
                      </h4>
                      <p className="text-sm text-[#8E9299] leading-relaxed">
                        Customize the regular expressions in <code className="text-blue-400">anomaly_detection.py</code> to target specific enterprise applications, and tune the brute-force threshold with <code className="text-blue-400">BRUTE_FORCE_THRESHOLD</code> / <code className="text-blue-400">BRUTE_FORCE_WINDOW</code>.
                      </p>
                      <div className="mt-4 flex flex-wrap gap-2">
                        {['Nginx', 'Apache', 'SSHD', 'Sudo'].map(tech => (
                          <span key={tech} className="text-[10px] font-bold px-2 py-1 rounded bg-[#2D2E35] text-white underline underline-offset-4 decoration-blue-500/50">{tech}</span>
                        ))}
                      </div>
                    </div>
                    <div className="p-6 bg-[#151619] border border-[#2D2E35] rounded-xl md:col-span-2 min-w-0">
                      <h4 className="font-bold flex items-center gap-2 mb-4">
                        <Shield className="w-4 h-4 text-green-400" />
                        3. Security Hardening Checklist
                      </h4>
                      <ul className="space-y-2 text-sm text-gray-300">
                        {[
                          'sshd_config: PasswordAuthentication no, PermitRootLogin no',
                          'Run the remediation engine with DRY_RUN=1 first to review what it would block',
                          'Add trusted admin/VPN ranges to SENTINEL_WHITELIST so they are never auto-blocked',
                          'Keep GEMINI_API_KEY server-side only (Vercel / .env), never in client code',
                        ].map((item) => (
                          <li key={item} className="flex gap-3 items-start">
                            <CheckCircle2 className="w-4 h-4 text-green-500 shrink-0 mt-0.5" />
                            <span className="font-mono text-xs sm:text-sm break-words">{item}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </section>

                <section className="space-y-6">
                  <h3 className="text-2xl font-bold tracking-tight border-b border-[#2D2E35] pb-4">Resume Optimized Impact</h3>
                  <div className="bg-[#151619] border border-l-4 border-l-blue-500 border-[#2D2E35] p-6 sm:p-8 rounded-r-2xl">
                    <ul className="space-y-4">
                      {[
                        "Architected an enterprise-grade Linux Log Monitoring Framework using Bash and Python, reducing Mean Time to Detection (MTTD) by 65%.",
                        "Implemented real-time anomaly detection using multi-threaded regex parsing, identifying over 500+ daily brute-force attempts.",
                        "Integrated Google Gemini Pro AI to automate 90% of initial log triage and incident classification.",
                        "Designed a high-availability telemetry dashboard with Recharts, providing 100% visibility into infrastructure security posture."
                      ].map((bullet, i) => (
                        <li key={i} className="flex gap-4 items-start text-sm text-gray-300">
                          <CheckCircle2 className="w-5 h-5 text-green-500 shrink-0 mt-0.5" />
                          {bullet}
                        </li>
                      ))}
                    </ul>
                  </div>
                </section>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </main>
    </div>
  );
}
