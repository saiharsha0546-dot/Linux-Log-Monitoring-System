import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { format } from 'date-fns';
import { Card, SeverityBadge, EmptyState, Button } from '../components/ui';
import { cn } from '../lib/utils';
import type { Alert, Severity } from '../lib/api';

const FILTERS: ('ALL' | Severity)[] = ['ALL', 'CRITICAL', 'WARNING', 'INFO'];
const FILTER_LABEL: Record<'ALL' | Severity, string> = { ALL: 'All', CRITICAL: 'Critical', WARNING: 'Warning', INFO: 'Info' };

export default function Events({ alerts, loading, failed, onAnalyze }: {
  alerts: Alert[]; loading: boolean; failed: boolean; onAnalyze: (a: Alert) => void;
}) {
  const [filter, setFilter] = useState<'ALL' | Severity>('ALL');
  const [query, setQuery] = useState('');

  const counts = useMemo(() => {
    const c: Record<string, number> = { ALL: alerts.length, CRITICAL: 0, WARNING: 0, INFO: 0 };
    for (const a of alerts) c[a.type]++;
    return c;
  }, [alerts]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...alerts]
      .filter((a) => filter === 'ALL' || a.type === filter)
      .filter((a) => !q || a.message.toLowerCase().includes(q) || a.source.toLowerCase().includes(q))
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  }, [alerts, filter, query]);

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-4">
        <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by severity">
          {FILTERS.map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              aria-pressed={filter === f}
              className={cn(
                'rounded-md px-2.5 py-1 text-sm transition-colors',
                filter === f ? 'bg-white/10 text-ink' : 'text-ink-muted hover:bg-white/5 hover:text-ink'
              )}
            >
              {FILTER_LABEL[f]} <span className="ml-1 text-xs tabular-nums text-ink-faint">{counts[f]}</span>
            </button>
          ))}
        </div>
        <label className="relative block w-full sm:w-64">
          <span className="sr-only">Search events</span>
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search events…"
            className="w-full rounded-md border border-line bg-page py-1.5 pl-8 pr-3 text-sm text-ink placeholder:text-ink-faint focus:border-accent/60 focus:outline-none"
          />
        </label>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-sm">
          <thead className="text-left text-xs text-ink-muted">
            <tr>
              <th className="w-28 px-4 py-2.5 font-medium">Time</th>
              <th className="w-28 px-4 py-2.5 font-medium">Severity</th>
              <th className="w-24 px-4 py-2.5 font-medium">Source</th>
              <th className="px-4 py-2.5 font-medium">Message</th>
              <th className="w-24 px-4 py-2.5"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className="border-t border-line hover:bg-white/[0.02]">
                <td className="px-4 py-3 font-mono text-xs tabular-nums text-ink-muted" title={a.timestamp}>
                  {format(new Date(a.timestamp), 'HH:mm:ss')}
                </td>
                <td className="px-4 py-3"><SeverityBadge severity={a.type} /></td>
                <td className="px-4 py-3 text-ink-muted">
                  {a.source}
                  {a.host && <span className="block text-xs text-ink-faint">{a.host}</span>}
                </td>
                <td className="px-4 py-3 text-ink">{a.message}</td>
                <td className="px-4 py-3 text-right">
                  <Button variant="ghost" className="px-2 py-1 text-xs" onClick={() => onAnalyze(a)} aria-label={`Analyze: ${a.message}`}>
                    Analyze
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && (
          <EmptyState>
            {alerts.length === 0 ? (failed ? 'Events could not be loaded.' : loading ? 'Loading events…' : 'No events yet.') : 'No events match the current filter.'}
          </EmptyState>
        )}
      </div>
    </Card>
  );
}
