import { Fragment, type ComponentType } from 'react';
import { FileText, Terminal, Radar, ShieldBan, LayoutDashboard, ArrowRight, ArrowDown, Github, Info } from 'lucide-react';
import { Card, Badge } from '../components/ui';
import { REPO_URL } from '../lib/api';

type Icon = ComponentType<{ className?: string }>;

const PIPELINE: { icon: Icon; title: string; file: string; text: string }[] = [
  { icon: FileText, title: 'Log sources', file: '/var/log/*', text: 'auth.log, syslog, nginx & apache access logs' },
  { icon: Terminal, title: 'Collect', file: 'monitor.sh', text: 'Follows the log files in real time and sends instant alerts' },
  { icon: Radar, title: 'Detect', file: 'anomaly_detection.py', text: 'Matches threat patterns and counts failures per IP' },
  { icon: ShieldBan, title: 'Respond', file: 'remediation_engine.py', text: 'Blocks attacking IPs with iptables, unblocks after 30 min' },
];

const RULES: { threat: string; trigger: string; response: string }[] = [
  { threat: 'SSH brute force', trigger: '5+ "Failed password" from one IP within 60 s', response: 'Alert + automatic IP block' },
  { threat: 'Web attack', trigger: 'SQL injection, XSS or path traversal in an HTTP request', response: 'Alert + automatic IP block' },
  { threat: 'Privilege escalation', trigger: '"user NOT in sudoers" or repeated sudo password failures', response: 'High-priority alert' },
  { threat: 'Web scanning', trigger: 'HTTP 401 / 403 / 444 responses', response: 'Logged for review' },
  { threat: 'System instability', trigger: 'Kernel panic, out-of-memory kill, segfault', response: 'Alert' },
];

const STACK: { area: string; items: string[] }[] = [
  { area: 'Monitoring & detection', items: ['Bash', 'Python 3', 'iptables'] },
  { area: 'Backend API', items: ['Node.js', 'Express', 'Google Gemini API'] },
  { area: 'Dashboard', items: ['React 19', 'TypeScript', 'Tailwind CSS', 'Recharts'] },
  { area: 'Hosting', items: ['Vercel (static site + serverless API)', 'systemd on the Linux host'] },
];

export default function About() {
  return (
    <div className="max-w-5xl space-y-8">
      <section>
        <p className="text-xs font-medium uppercase tracking-wider text-accent-soft">About the project</p>
        <h2 className="mt-2 text-2xl font-semibold tracking-tight text-ink">
          Real-time Linux log monitoring with automated threat response
        </h2>
        <p className="mt-3 text-[15px] leading-relaxed text-ink-muted">
          Every Linux server records who logs in, what runs with administrator rights and which web requests arrive.
          Attacks show up in these logs first, but nobody can read them around the clock. <span className="text-ink">SentinelLog Pro</span> reads
          them continuously, recognises common attack patterns, alerts the team and automatically blocks the attacking
          IP address for a limited time. This dashboard gives an overview of that activity and includes a log analyzer
          that explains any log line in plain language.
        </p>
        <div className="mt-4 flex flex-wrap gap-3">
          <a
            href={REPO_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-2 rounded-md border border-line bg-surface-raised px-3 py-1.5 text-sm font-medium text-ink hover:bg-white/[0.06]"
          >
            <Github className="h-4 w-4" /> Source code on GitHub
          </a>
        </div>
      </section>

      <section>
        <h3 className="text-base font-semibold text-ink">How it works</h3>
        <p className="mt-1 text-sm text-ink-muted">Each log line flows through one long-running pipeline on the monitored server.</p>
        <div className="mt-4 flex flex-col items-stretch gap-2 lg:flex-row lg:items-center">
          {PIPELINE.map((step, i) => (
            <Fragment key={step.title}>
              <Card className="flex-1 p-4">
                <div className="flex items-center gap-2">
                  <span className="flex h-7 w-7 items-center justify-center rounded-md bg-accent/15 text-accent-soft">
                    <step.icon className="h-4 w-4" />
                  </span>
                  <div>
                    <p className="text-xs text-ink-faint">Step {i + 1}</p>
                    <p className="text-sm font-semibold text-ink">{step.title}</p>
                  </div>
                </div>
                <p className="mt-3 font-mono text-xs text-accent-soft">{step.file}</p>
                <p className="mt-1 text-xs leading-relaxed text-ink-muted">{step.text}</p>
              </Card>
              {i < PIPELINE.length - 1 && (
                <div className="flex justify-center text-ink-faint" aria-hidden="true">
                  <ArrowRight className="hidden h-4 w-4 lg:block" />
                  <ArrowDown className="h-4 w-4 lg:hidden" />
                </div>
              )}
            </Fragment>
          ))}
        </div>
        <Card className="mt-3 flex items-start gap-3 p-4">
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-white/5 text-ink-muted">
            <LayoutDashboard className="h-4 w-4" />
          </span>
          <div>
            <p className="text-sm font-semibold text-ink">Dashboard & API <span className="ml-1 font-mono text-xs font-normal text-accent-soft">api/index.ts · src/</span></p>
            <p className="mt-1 text-xs leading-relaxed text-ink-muted">
              Each server pushes its detections, IP blocks and a heartbeat over HTTPS to this site, which stores them in a
              database. The dashboard visualises those events, detections and active blocks. Its log analyzer uses Google Gemini when an
              API key is configured, and a built-in rule engine otherwise, to explain a log entry and recommend next steps.
            </p>
          </div>
        </Card>
      </section>

      <section>
        <h3 className="text-base font-semibold text-ink">What it detects</h3>
        <Card className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[620px] text-sm">
            <thead className="text-left text-xs text-ink-muted">
              <tr>
                <th className="px-5 py-3 font-medium">Threat</th>
                <th className="px-5 py-3 font-medium">Triggered by</th>
                <th className="px-5 py-3 font-medium">Response</th>
              </tr>
            </thead>
            <tbody>
              {RULES.map((r) => (
                <tr key={r.threat} className="border-t border-line">
                  <td className="px-5 py-3 font-medium text-ink">{r.threat}</td>
                  <td className="px-5 py-3 text-ink-muted">{r.trigger}</td>
                  <td className="px-5 py-3 text-ink-muted">{r.response}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <p className="mt-2 text-xs text-ink-faint">
          Safety: loopback, private-network and whitelisted addresses are never blocked, and a dry-run mode logs firewall
          changes without applying them.
        </p>
      </section>

      <section>
        <h3 className="text-base font-semibold text-ink">Technology</h3>
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          {STACK.map((s) => (
            <Card key={s.area} className="p-4">
              <p className="text-xs font-medium text-ink-muted">{s.area}</p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {s.items.map((i) => <Badge key={i} className="text-ink">{i}</Badge>)}
              </div>
            </Card>
          ))}
        </div>
      </section>

      <Card className="flex items-start gap-3 p-4">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent-soft" />
        <div className="text-sm text-ink-muted">
          <p className="font-medium text-ink">Live data and demo data</p>
          <p className="mt-1">
            When a Linux server runs the monitor with dashboard reporting enabled, it sends its detections, IP blocks and a
            heartbeat to this site every few seconds, and the dashboard shows that live data (marked "Live" at the top).
            Until a server reports in, the dashboard shows generated sample data (marked "Demo data"). The log analyzer
            always works on any log line you paste. See <span className="text-ink">Setup &amp; docs</span> to connect a server.
          </p>
        </div>
      </Card>
    </div>
  );
}
