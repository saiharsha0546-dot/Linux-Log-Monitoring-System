import { useState, useEffect, useCallback, type ComponentType } from 'react';
import { LayoutDashboard, ListTree, FileSearch, Info, BookOpen, Shield, RefreshCw, Github, WifiOff } from 'lucide-react';
import { formatDistanceToNowStrict } from 'date-fns';
import { cn } from './lib/utils';
import { analyzeLog, getJSON, REPO_URL, type Alert, type AnalysisResult, type Block, type Stats } from './lib/api';
import { Badge, Button, PageHeader } from './components/ui';
import Overview from './pages/Overview';
import Events from './pages/Events';
import Analyzer from './pages/Analyzer';
import About from './pages/About';
import Setup from './pages/Setup';

type Page = 'overview' | 'events' | 'analyzer' | 'about' | 'setup';

const NAV: { group: string; items: { id: Page; label: string; icon: ComponentType<{ className?: string }>; description: string }[] }[] = [
  {
    group: 'Monitoring',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard, description: 'Security posture and system health at a glance.' },
      { id: 'events', label: 'Events', icon: ListTree, description: 'Security events detected in the monitored log files.' },
      { id: 'analyzer', label: 'Log analyzer', icon: FileSearch, description: 'Paste any Linux log entry to get a threat assessment and recommended actions.' },
    ],
  },
  {
    group: 'Project',
    items: [
      { id: 'about', label: 'About', icon: Info, description: 'What SentinelLog Pro is and how it works.' },
      { id: 'setup', label: 'Setup & docs', icon: BookOpen, description: 'Install the monitor on a Linux server and deploy the dashboard.' },
    ],
  },
];
const ALL_PAGES = NAV.flatMap((g) => g.items);
const REFRESH_INTERVAL_MS = 15_000;

function pageFromHash(): Page {
  const h = window.location.hash.replace('#', '');
  return (ALL_PAGES.some((p) => p.id === h) ? h : 'overview') as Page;
}

export default function App() {
  const [page, setPageState] = useState<Page>(pageFromHash);
  const [stats, setStats] = useState<Stats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [analysisInput, setAnalysisInput] = useState('');
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  const setPage = useCallback((p: Page) => {
    setPageState(p);
    if (window.location.hash !== `#${p}`) window.history.pushState(null, '', `#${p}`);
    window.scrollTo({ top: 0 });
  }, []);

  useEffect(() => {
    const onPop = () => setPageState(pageFromHash());
    window.addEventListener('popstate', onPop);
    window.addEventListener('hashchange', onPop);
    return () => {
      window.removeEventListener('popstate', onPop);
      window.removeEventListener('hashchange', onPop);
    };
  }, []);

  const fetchData = useCallback(async () => {
    setIsRefreshing(true);
    const results = await Promise.allSettled([
      getJSON<Stats>('/api/stats'),
      getJSON<Alert[]>('/api/alerts'),
      getJSON<Block[]>('/api/active-blocks'),
    ]);
    const [s, a, b] = results;
    if (s.status === 'fulfilled') setStats(s.value);
    if (a.status === 'fulfilled') setAlerts(a.value);
    if (b.status === 'fulfilled') setBlocks(b.value);
    const failed = results.filter((r) => r.status === 'rejected').length;
    if (failed) {
      console.error('Failed to fetch data:', results.filter((r): r is PromiseRejectedResult => r.status === 'rejected').map((r) => r.reason));
      setFetchError(failed === results.length
        ? 'The monitoring API is unreachable. Data may be missing or out of date.'
        : 'Some data could not be loaded. Figures may be incomplete.');
    } else {
      setFetchError(null);
      setLastUpdated(new Date());
    }
    setIsRefreshing(false);
  }, []);

  useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, REFRESH_INTERVAL_MS);
    return () => clearInterval(id);
  }, [fetchData]);

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const runAnalysis = async (log: string) => {
    const entry = log.trim();
    if (!entry) return;
    setIsAnalyzing(true);
    setAnalysisResult(null);
    try {
      setAnalysisResult(await analyzeLog(entry));
    } catch (err) {
      setAnalysisResult({ text: err instanceof Error ? err.message : String(err), isError: true });
    } finally {
      setIsAnalyzing(false);
    }
  };

  const analyzeAlert = (alert: Alert) => {
    const line = `${alert.timestamp} [${alert.type}] ${alert.source}: ${alert.message}`;
    setAnalysisInput(line);
    setPage('analyzer');
    runAnalysis(line);
  };

  const current = ALL_PAGES.find((p) => p.id === page)!;
  const loading = stats === null && !fetchError;
  const isMonitoringPage = NAV[0].items.some((i) => i.id === page);

  return (
    <div className="min-h-screen bg-page font-sans text-ink">
      {/* Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-60 flex-col border-r border-line bg-surface lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-line px-5">
          <span className="flex h-7 w-7 items-center justify-center rounded-md bg-accent">
            <Shield className="h-4 w-4 text-white" />
          </span>
          <span className="text-sm font-semibold tracking-tight">SentinelLog <span className="text-ink-muted">Pro</span></span>
        </div>
        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5" aria-label="Main">
          {NAV.map((g) => (
            <div key={g.group}>
              <p className="mb-1.5 px-2 text-[11px] font-medium uppercase tracking-wider text-ink-faint">{g.group}</p>
              <ul className="space-y-0.5">
                {g.items.map((item) => (
                  <li key={item.id}>
                    <a
                      href={`#${item.id}`}
                      onClick={(e) => { e.preventDefault(); setPage(item.id); }}
                      aria-current={page === item.id ? 'page' : undefined}
                      className={cn(
                        'flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm transition-colors',
                        page === item.id ? 'bg-white/[0.07] font-medium text-ink' : 'text-ink-muted hover:bg-white/[0.04] hover:text-ink'
                      )}
                    >
                      <item.icon className="h-4 w-4" />
                      {item.label}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <div className="space-y-3 border-t border-line p-4">
          <div className="flex items-center gap-2 text-xs">
            <span className={cn('h-2 w-2 rounded-full', fetchError ? 'bg-critical' : lastUpdated ? 'bg-good' : 'bg-ink-faint')} />
            <span className="text-ink-muted">{fetchError ? 'API unreachable' : lastUpdated ? 'API connected' : 'Connecting…'}</span>
          </div>
          <a href={REPO_URL} target="_blank" rel="noreferrer" className="flex items-center gap-2 text-xs text-ink-muted hover:text-ink">
            <Github className="h-3.5 w-3.5" /> View source on GitHub
          </a>
        </div>
      </aside>

      <div className="lg:pl-60">
        {/* Top bar */}
        <header className="sticky top-0 z-30 border-b border-line bg-page/85 backdrop-blur">
          <div className="flex h-14 items-center justify-between gap-3 px-4 sm:px-8">
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-accent lg:hidden">
                <Shield className="h-4 w-4 text-white" />
              </span>
              <span className="truncate text-sm font-medium text-ink">
                <span className="lg:hidden">SentinelLog <span className="text-ink-muted">Pro</span></span>
                <span className="hidden lg:inline">{current.label}</span>
              </span>
            </div>
            <div className="flex items-center gap-3">
              <Badge className="hidden sm:inline-flex" >Demo data</Badge>
              <span className="hidden text-xs text-ink-faint md:inline" aria-live="polite">
                {fetchError ? (
                  <span className="inline-flex items-center gap-1 text-critical"><WifiOff className="h-3.5 w-3.5" /> Sync failed</span>
                ) : lastUpdated ? `Updated ${formatDistanceToNowStrict(lastUpdated, { addSuffix: true })}` : 'Connecting…'}
              </span>
              <Button onClick={fetchData} disabled={isRefreshing} aria-label="Refresh data" title="Refresh data" className="px-2">
                <RefreshCw className={cn('h-4 w-4', isRefreshing && 'animate-spin')} />
              </Button>
            </div>
          </div>
          {/* Mobile navigation */}
          <nav className="no-scrollbar flex gap-1 overflow-x-auto px-4 pb-2 lg:hidden" aria-label="Main (mobile)">
            {ALL_PAGES.map((item) => (
              <a
                key={item.id}
                href={`#${item.id}`}
                onClick={(e) => { e.preventDefault(); setPage(item.id); }}
                aria-current={page === item.id ? 'page' : undefined}
                className={cn(
                  'flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1.5 text-sm',
                  page === item.id ? 'bg-white/[0.08] text-ink' : 'text-ink-muted'
                )}
              >
                <item.icon className="h-4 w-4" />
                {item.label}
              </a>
            ))}
          </nav>
        </header>

        <main className="mx-auto max-w-7xl px-4 py-8 sm:px-8">
          {fetchError && isMonitoringPage && (
            <div role="alert" className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-critical/30 bg-critical/10 px-4 py-3 text-sm text-ink">
              <span className="flex items-center gap-2"><WifiOff className="h-4 w-4 text-critical" /> {fetchError}</span>
              <Button onClick={fetchData}>Retry</Button>
            </div>
          )}

          {page !== 'about' && <PageHeader title={current.label} description={current.description} />}

          {page === 'overview' && (
            <Overview
              stats={stats}
              alerts={alerts}
              blocks={blocks}
              now={now}
              loading={loading}
              onOpenAbout={() => setPage('about')}
              onOpenEvents={() => setPage('events')}
              onAnalyze={analyzeAlert}
            />
          )}
          {page === 'events' && <Events alerts={alerts} loading={loading} failed={!!fetchError} onAnalyze={analyzeAlert} />}
          {page === 'analyzer' && (
            <Analyzer input={analysisInput} setInput={setAnalysisInput} result={analysisResult} busy={isAnalyzing} onAnalyze={runAnalysis} />
          )}
          {page === 'about' && <About />}
          {page === 'setup' && <Setup />}

          <footer className="mt-12 border-t border-line pt-6 text-xs text-ink-faint">
            SentinelLog Pro · Open-source Linux log monitoring & automated threat response
          </footer>
        </main>
      </div>
    </div>
  );
}
