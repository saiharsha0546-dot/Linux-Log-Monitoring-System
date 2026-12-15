import { useState } from 'react';
import { Activity, Ban, Clock, ShieldAlert, ArrowRight, X, Server, PlugZap } from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Card, CardHeader, StatTile, SeverityBadge, EmptyState, Button, Badge } from '../components/ui';
import { formatCountdown, numberFormat } from '../lib/utils';
import type { Alert, Block, Dashboard, Host, Stats } from '../lib/api';
import { format, formatDistanceToNowStrict } from 'date-fns';

interface Props {
  stats: Stats | null;
  alerts: Alert[];
  blocks: Block[];
  now: number;
  loading: boolean;
  mode: Dashboard['mode'] | null;
  hosts: Host[];
  onOpenSetup: () => void;
  onOpenAbout: () => void;
  onOpenEvents: () => void;
  onAnalyze: (alert: Alert) => void;
}

const INTRO_KEY = 'sentinel.introDismissed';

export default function Overview({ stats, alerts, blocks, now, loading, mode, hosts, onOpenSetup, onOpenAbout, onOpenEvents, onAnalyze }: Props) {
  const demo = mode !== 'live';
  const sample = demo ? ' · sample data' : '';
  const [showIntro, setShowIntro] = useState(() => {
    try { return localStorage.getItem(INTRO_KEY) !== '1'; } catch { return true; }
  });
  const [cpuView, setCpuView] = useState<'chart' | 'table'>('chart');

  const dismissIntro = () => {
    setShowIntro(false);
    try { localStorage.setItem(INTRO_KEY, '1'); } catch { /* ignore */ }
  };

  const recent = [...alerts]
    .filter((a) => a.type !== 'INFO')
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
    .slice(0, 5);
  const maxShare = Math.max(1, ...(stats?.threatDistribution ?? []).map((t) => t.value));

  return (
    <div className="space-y-6">
      {demo && mode && (
        <Card className="flex flex-wrap items-center justify-between gap-3 border-warning/25 bg-warning/[0.05] px-5 py-3">
          <p className="flex items-center gap-2 text-sm text-ink-muted">
            <PlugZap className="h-4 w-4 shrink-0 text-warning" />
            No server is connected yet, so this dashboard is showing <span className="font-medium text-ink">sample data</span>.
          </p>
          <Button onClick={onOpenSetup}>Connect a server <ArrowRight className="h-4 w-4" /></Button>
        </Card>
      )}

      {!demo && hosts.length > 0 && (
        <Card className="min-w-0">
          <CardHeader title="Monitored servers" description="Each server sends a heartbeat every minute" />
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full min-w-[640px] text-sm">
              <thead className="text-left text-xs text-ink-muted">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Server</th>
                  <th className="px-5 py-2.5 font-medium">Status</th>
                  <th className="px-5 py-2.5 font-medium">Last heartbeat</th>
                  <th className="px-5 py-2.5 text-right font-medium">CPU</th>
                  <th className="px-5 py-2.5 text-right font-medium">Log lines / min</th>
                  <th className="px-5 py-2.5 font-medium">Mode</th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((h) => (
                  <tr key={h.name} className="border-t border-line">
                    <td className="px-5 py-3"><span className="flex items-center gap-2 font-medium text-ink"><Server className="h-4 w-4 text-ink-faint" />{h.name}</span></td>
                    <td className="px-5 py-3">
                      <span className={`inline-flex items-center gap-1.5 text-xs ${h.online ? 'text-good' : 'text-warning'}`}>
                        <span className={`h-1.5 w-1.5 rounded-full ${h.online ? 'bg-good' : 'bg-warning'}`} />
                        {h.online ? 'Online' : 'Offline'}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-ink-muted">{formatDistanceToNowStrict(new Date(h.lastSeen), { addSuffix: true })}</td>
                    <td className="px-5 py-3 text-right tabular-nums text-ink">{h.cpuPercent !== undefined ? `${Math.round(h.cpuPercent)}%` : '—'}</td>
                    <td className="px-5 py-3 text-right tabular-nums text-ink">{h.linesPerMinute !== undefined ? numberFormat.format(Math.round(h.linesPerMinute)) : '—'}</td>
                    <td className="px-5 py-3">{h.dryRun ? <Badge>Dry run</Badge> : <Badge className="text-ink">Enforcing</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {showIntro && (
        <Card className="relative border-accent/30 bg-accent/[0.06] p-5 pr-12">
          <h2 className="text-sm font-semibold text-ink">Welcome to SentinelLog Pro</h2>
          <p className="mt-1 max-w-3xl text-sm text-ink-muted">
            An open-source toolkit that watches Linux server logs, detects attacks such as SSH brute force, privilege
            escalation and web exploits, and automatically blocks the offending IP addresses.{' '}
            {demo
              ? 'Until a server is connected this dashboard shows sample data; the log analyzer works on any log line you paste.'
              : 'The figures below are reported live by your connected servers.'}
          </p>
          <Button variant="ghost" className="mt-3 -ml-3 text-accent-soft hover:text-accent-soft" onClick={onOpenAbout}>
            How the project works <ArrowRight className="h-4 w-4" />
          </Button>
          <button
            type="button"
            onClick={dismissIntro}
            aria-label="Dismiss introduction"
            className="absolute right-3 top-3 rounded p-1 text-ink-faint hover:bg-white/5 hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </Card>
      )}

      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <StatTile
          label="Log events / min"
          value={stats?.logRatePerMinute ? numberFormat.format(stats.logRatePerMinute) : '—'}
          hint={demo ? 'Across all monitored log files' : 'Across online servers'}
          icon={Activity}
          loading={loading}
        />
        <StatTile
          label="Threats detected"
          value={stats?.threatsDetected ?? '—'}
          hint="Critical and warning, last 2 hours"
          icon={ShieldAlert}
          loading={loading}
        />
        <StatTile
          label="Blocked IP addresses"
          value={stats ? blocks.filter((b) => Date.parse(b.expiry) > now).length : '—'}
          hint="Temporary iptables DROP rules"
          icon={Ban}
          loading={loading}
        />
        <StatTile label="Monitor uptime" value={stats?.uptime ?? '—'} hint={demo ? 'Since last service restart' : 'Longest-running online monitor'} icon={Clock} loading={loading} />
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2 min-w-0">
          <CardHeader
            title="CPU utilization"
            description={`${demo ? 'Host CPU' : 'Average across servers, per minute'}, last 60 minutes (UTC)${sample}`}
            action={
              <div className="flex rounded-md border border-line p-0.5 text-xs" role="group" aria-label="View">
                {(['chart', 'table'] as const).map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => setCpuView(v)}
                    aria-pressed={cpuView === v}
                    className={`rounded px-2 py-1 capitalize ${cpuView === v ? 'bg-white/10 text-ink' : 'text-ink-muted hover:text-ink'}`}
                  >
                    {v}
                  </button>
                ))}
              </div>
            }
          />
          <div className="h-[280px] px-3 pb-4">
            {!stats?.cpuUsage?.length ? (
              <EmptyState>{loading ? 'Loading telemetry…' : demo ? 'No telemetry available' : 'Waiting for the first heartbeat (sent every minute)'}</EmptyState>
            ) : cpuView === 'chart' ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.cpuUsage} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="cpuFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#338ced" stopOpacity={0.22} />
                      <stop offset="100%" stopColor="#338ced" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#262a30" vertical={false} />
                  <XAxis dataKey="time" stroke="#6b727c" fontSize={11} tickLine={false} axisLine={{ stroke: '#3a3f47' }} minTickGap={24} />
                  <YAxis stroke="#6b727c" fontSize={11} tickLine={false} axisLine={false} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} unit="%" width={44} />
                  <Tooltip
                    cursor={{ stroke: '#6b727c', strokeDasharray: '3 3' }}
                    formatter={(v) => [`${v}%`, 'CPU']}
                    labelFormatter={(l) => `${l} UTC`}
                    contentStyle={{ backgroundColor: '#1b1e22', border: '1px solid #262a30', borderRadius: 6, fontSize: 12 }}
                    labelStyle={{ color: '#a1a7b0' }}
                    itemStyle={{ color: '#eceef1' }}
                  />
                  <Area type="monotone" dataKey="value" stroke="#338ced" strokeWidth={2} fill="url(#cpuFill)" activeDot={{ r: 4, strokeWidth: 2, stroke: '#15171a' }} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full overflow-y-auto px-2">
                <table className="w-full text-sm">
                  <thead className="sticky top-0 bg-surface text-left text-xs text-ink-muted">
                    <tr><th className="py-2 font-medium">Time (UTC)</th><th className="py-2 text-right font-medium">CPU</th></tr>
                  </thead>
                  <tbody className="tabular-nums">
                    {stats.cpuUsage.map((p) => (
                      <tr key={p.time} className="border-t border-line">
                        <td className="py-1.5 text-ink-muted">{p.time}</td>
                        <td className="py-1.5 text-right text-ink">{p.value}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </Card>

        <Card className="min-w-0">
          <CardHeader title="Detections by category" description={`Share of detections, last 24 hours${sample}`} />
          <div className="space-y-4 px-5 pb-5">
            {stats?.threatDistribution?.length ? (
              stats.threatDistribution.map((t) => (
                <div key={t.name}>
                  <div className="mb-1.5 flex justify-between text-sm">
                    <span className="text-ink-muted">{t.name}</span>
                    <span className="font-medium tabular-nums text-ink">{t.value}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-white/[0.05]" title={`${t.name}: ${t.value}%`}>
                    <div className="h-2 rounded-full bg-accent-soft" style={{ width: `${(t.value / maxShare) * 100}%` }} />
                  </div>
                </div>
              ))
            ) : (
              <EmptyState>{loading ? 'Loading…' : demo ? 'No data' : 'No threats detected in the last 24 hours'}</EmptyState>
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card className="min-w-0">
          <CardHeader
            title="Recent threats"
            description="Latest critical and warning events"
            action={<Button variant="ghost" className="text-xs" onClick={onOpenEvents}>View all <ArrowRight className="h-3.5 w-3.5" /></Button>}
          />
          <ul className="divide-y divide-line border-t border-line">
            {recent.map((a) => (
              <li key={a.id} className="flex items-start gap-3 px-5 py-3">
                <SeverityBadge severity={a.type} />
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-ink" title={a.message}>{a.message}</p>
                  <p className="mt-0.5 text-xs text-ink-faint">{a.host ? `${a.host} · ` : ''}{a.source} · {format(new Date(a.timestamp), 'HH:mm:ss')}</p>
                </div>
                <Button variant="ghost" className="px-2 py-1 text-xs" onClick={() => onAnalyze(a)}>Analyze</Button>
              </li>
            ))}
            {recent.length === 0 && <li><EmptyState>{loading ? 'Loading…' : 'No recent threats'}</EmptyState></li>}
          </ul>
        </Card>

        <Card className="min-w-0">
          <CardHeader title="Blocked IP addresses" description="Automatically removed when the block expires" />
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full min-w-[460px] text-sm">
              <thead className="text-left text-xs text-ink-muted">
                <tr>
                  <th className="px-5 py-2.5 font-medium">IP address</th>
                  <th className="px-5 py-2.5 font-medium">Reason</th>
                  <th className="px-5 py-2.5 font-medium">Action</th>
                  <th className="whitespace-nowrap px-5 py-2.5 text-right font-medium">Expires in</th>
                </tr>
              </thead>
              <tbody>
                {blocks.filter((b) => Date.parse(b.expiry) > now).map((b) => (
                  <tr key={b.ip} className="border-t border-line">
                    <td className="px-5 py-3 font-mono text-[13px] text-ink">{b.ip}</td>
                    <td className="px-5 py-3 text-ink-muted">{b.reason}</td>
                    <td className="px-5 py-3">{b.dryRun ? <Badge>Dry run</Badge> : <span className="font-mono text-xs text-ink-muted">iptables DROP</span>}</td>
                    <td className="px-5 py-3 text-right font-mono text-[13px] tabular-nums text-ink">{formatCountdown(b.expiry, now)}</td>
                  </tr>
                ))}
                {blocks.length === 0 && (
                  <tr><td colSpan={4}><EmptyState>{loading ? 'Loading…' : 'No active blocks'}</EmptyState></td></tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  );
}
