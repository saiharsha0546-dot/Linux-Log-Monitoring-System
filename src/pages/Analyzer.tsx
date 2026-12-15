import { FileSearch, AlertTriangle, Loader2 } from 'lucide-react';
import { Card, Button, Badge } from '../components/ui';
import { cn } from '../lib/utils';
import type { AnalysisResult } from '../lib/api';

const SAMPLES: { label: string; log: string }[] = [
  { label: 'SSH brute force', log: 'Dec 15 10:42:01 web-01 sshd[2231]: Failed password for invalid user admin from 185.220.101.4 port 52211 ssh2' },
  { label: 'Sudo violation', log: 'Dec 15 10:44:17 web-01 sudo:    guest : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/cat /etc/shadow' },
  { label: 'SQL injection', log: '103.77.192.4 - - [15/Dec/2026:10:45:03 +0000] "GET /products.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 162 "-" "sqlmap/1.7"' },
  { label: 'Out of memory', log: 'Dec 15 10:51:44 app-02 kernel: Out of memory: Killed process 18231 (java) total-vm:8123456kB, anon-rss:6234112kB' },
];

interface Props {
  input: string;
  setInput: (v: string) => void;
  result: AnalysisResult | null;
  busy: boolean;
  onAnalyze: (log: string) => void;
}

export default function Analyzer({ input, setInput, result, busy, onAnalyze }: Props) {
  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-5">
      <Card className="p-5 xl:col-span-2 self-start">
        <form
          onSubmit={(e) => { e.preventDefault(); if (!busy) onAnalyze(input); }}
          className="space-y-4"
        >
          <div>
            <label htmlFor="log-input" className="text-sm font-medium text-ink">Log entry</label>
            <p className="mt-0.5 text-xs text-ink-muted">Paste a line from syslog, auth.log, nginx/apache access logs or the kernel log.</p>
          </div>
          <textarea
            id="log-input"
            maxLength={4000}
            rows={7}
            className="w-full resize-y rounded-md border border-line bg-page p-3 font-mono text-[13px] leading-relaxed text-ink placeholder:text-ink-faint focus:border-accent/60 focus:outline-none"
            placeholder="e.g. sshd[2231]: Failed password for root from 185.220.101.4 port 52211 ssh2"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !busy) onAnalyze(input);
            }}
          />
          <div>
            <p className="mb-2 text-xs text-ink-muted">Examples</p>
            <div className="flex flex-wrap gap-2">
              {SAMPLES.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => setInput(s.log)}
                  className="rounded-md border border-line px-2 py-1 text-xs text-ink-muted hover:border-accent/50 hover:text-ink"
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>
          <div className="flex items-center justify-between gap-3 pt-1">
            <span className="text-xs text-ink-faint">{input.length}/4000 · Ctrl+Enter to run</span>
            <Button type="submit" variant="primary" disabled={busy || !input.trim()}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileSearch className="h-4 w-4" />}
              {busy ? 'Analyzing…' : 'Analyze'}
            </Button>
          </div>
        </form>
      </Card>

      <Card className="min-h-[320px] xl:col-span-3" >
        <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-4">
          <h3 className="text-sm font-semibold text-ink">Report</h3>
          {result?.source && <Badge>{result.source === 'gemini' ? 'Google Gemini' : 'Rule-based engine'}</Badge>}
        </div>
        <div className="p-5" role="status" aria-live="polite">
          {busy && (
            <div className="space-y-2">
              {[80, 95, 60, 88].map((w) => <div key={w} className="h-3 animate-pulse rounded bg-line" style={{ width: `${w}%` }} />)}
            </div>
          )}
          {!busy && !result && (
            <div className="flex h-full flex-col items-center justify-center py-12 text-center">
              <FileSearch className="h-8 w-8 text-ink-faint" />
              <p className="mt-3 text-sm text-ink-muted">Run an analysis to see the verdict, explanation and recommended actions.</p>
            </div>
          )}
          {!busy && result && (
            <div className="space-y-3">
              {result.isError && (
                <div className="flex items-center gap-2 text-sm font-medium text-critical">
                  <AlertTriangle className="h-4 w-4" /> Analysis failed
                </div>
              )}
              {result.note && (
                <p className="rounded-md border border-line bg-white/[0.03] px-3 py-2 text-xs text-ink-muted">{result.note}</p>
              )}
              <pre className={cn('whitespace-pre-wrap break-words font-sans text-sm leading-relaxed', result.isError ? 'text-ink-muted' : 'text-ink')}>
                {result.text}
              </pre>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
