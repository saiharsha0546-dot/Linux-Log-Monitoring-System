import { useState, type ReactNode } from 'react';
import { Check, Copy, CheckCircle2 } from 'lucide-react';
import { Card, CardHeader } from '../components/ui';

function CodeBlock({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch { /* clipboard unavailable */ }
  };
  return (
    <div className="group relative">
      <pre className="overflow-x-auto rounded-md border border-line bg-page p-3 pr-10 font-mono text-[12.5px] leading-relaxed text-ink">{code}</pre>
      <button
        type="button"
        onClick={copy}
        aria-label="Copy to clipboard"
        className="absolute right-2 top-2 rounded p-1 text-ink-faint hover:bg-white/5 hover:text-ink"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-good" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <div className="flex gap-4">
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-line text-xs font-medium text-ink-muted">{n}</span>
      <div className="min-w-0 flex-1 space-y-2 pb-2">
        <p className="text-sm font-medium text-ink">{title}</p>
        {children}
      </div>
    </div>
  );
}

const ENV: [string, string, string][] = [
  ['LOG_FILES', 'syslog, auth.log, nginx/apache', 'Space-separated log files to follow'],
  ['BRUTE_FORCE_THRESHOLD', '5', 'Failed SSH logins per IP before blocking'],
  ['BRUTE_FORCE_WINDOW', '60', 'Time window in seconds for the threshold'],
  ['BLOCK_DURATION_MINUTES', '30', 'How long an IP stays blocked'],
  ['SENTINEL_WHITELIST', '—', 'IPs/CIDRs that are never blocked'],
  ['ALERT_WEBHOOK', '—', 'Slack-compatible webhook for alerts'],
  ['DRY_RUN', '0', 'Set to 1 to log firewall commands without running them'],
];

export default function Setup() {
  return (
    <div className="grid max-w-6xl grid-cols-1 gap-6 xl:grid-cols-2">
      <Card className="min-w-0">
        <CardHeader title="Install on a Linux server" description="Requires bash, python3 and iptables (root for enforcement)" />
        <div className="space-y-4 px-5 pb-5">
          <Step n={1} title="Get the code">
            <CodeBlock code={`git clone https://github.com/saiharsha0546-dot/Linux-Log-Monitoring-System.git /opt/sentinellog\ncd /opt/sentinellog && chmod +x scripts/*`} />
          </Step>
          <Step n={2} title="Try it safely (dry run)">
            <CodeBlock code="sudo DRY_RUN=1 scripts/monitor.sh" />
          </Step>
          <Step n={3} title="Run as a service">
            <CodeBlock code={`# /etc/systemd/system/sentinellog.service
[Unit]
Description=SentinelLog Monitor
After=network.target

[Service]
ExecStart=/opt/sentinellog/scripts/monitor.sh
Environment=SENTINEL_WHITELIST=203.0.113.10
Restart=on-failure
User=root

[Install]
WantedBy=multi-user.target`} />
            <CodeBlock code="sudo systemctl daemon-reload && sudo systemctl enable --now sentinellog" />
          </Step>
        </div>
      </Card>

      <div className="min-w-0 space-y-6">
        <Card className="min-w-0">
          <CardHeader title="Configuration" description="Environment variables read by the monitoring scripts" />
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full min-w-[520px] text-sm">
              <thead className="text-left text-xs text-ink-muted">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Variable</th>
                  <th className="px-5 py-2.5 font-medium">Default</th>
                  <th className="px-5 py-2.5 font-medium">Purpose</th>
                </tr>
              </thead>
              <tbody>
                {ENV.map(([k, d, p]) => (
                  <tr key={k} className="border-t border-line">
                    <td className="px-5 py-2.5 font-mono text-xs text-accent-soft">{k}</td>
                    <td className="px-5 py-2.5 text-xs text-ink-muted">{d}</td>
                    <td className="px-5 py-2.5 text-xs text-ink-muted">{p}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <CardHeader title="Dashboard" description="Run locally or deploy to Vercel" />
          <div className="space-y-3 px-5 pb-5">
            <CodeBlock code={`npm install\nnpm run dev        # http://localhost:3000`} />
            <p className="text-xs leading-relaxed text-ink-muted">
              On Vercel, add <code className="font-mono text-accent-soft">GEMINI_API_KEY</code> under Project → Settings →
              Environment Variables to enable AI analysis. The key is only used server-side.
            </p>
          </div>
        </Card>

        <Card>
          <CardHeader title="Hardening checklist" />
          <ul className="space-y-2.5 px-5 pb-5 text-sm text-ink-muted">
            {[
              'Disable SSH password and root login (PasswordAuthentication no, PermitRootLogin no)',
              'Run with DRY_RUN=1 first and review what would be blocked',
              'Whitelist admin and VPN ranges with SENTINEL_WHITELIST',
              'Forward alerts to your team channel with ALERT_WEBHOOK',
            ].map((t) => (
              <li key={t} className="flex gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-good" />
                <span>{t}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
