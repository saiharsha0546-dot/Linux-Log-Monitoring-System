import type { ComponentType, ReactNode } from 'react';
import { AlertOctagon, AlertTriangle, Info } from 'lucide-react';
import { cn } from '../lib/utils';
import type { Severity } from '../lib/api';

type Icon = ComponentType<{ className?: string }>;

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <section className={cn('rounded-lg border border-line bg-surface', className)}>
      {children}
    </section>
  );
}

export function CardHeader({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 px-5 pt-5 pb-4">
      <div className="min-w-0">
        <h3 className="text-sm font-semibold text-ink">{title}</h3>
        {description && <p className="mt-0.5 text-xs text-ink-muted">{description}</p>}
      </div>
      {action}
    </div>
  );
}

export function StatTile({ label, value, hint, icon: IconCmp, loading }: {
  label: string; value: ReactNode; hint?: string; icon: Icon; loading?: boolean;
}) {
  return (
    <Card className="p-4 sm:p-5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium text-ink-muted">{label}</p>
        <IconCmp className="h-4 w-4 text-ink-faint" />
      </div>
      {loading ? (
        <div className="mt-3 h-7 w-24 animate-pulse rounded bg-line" />
      ) : (
        <p className="mt-2 text-xl font-semibold tracking-tight text-ink sm:text-2xl">{value}</p>
      )}
      {hint && <p className="mt-1 text-xs text-ink-faint">{hint}</p>}
    </Card>
  );
}

const SEVERITY: Record<Severity, { label: string; icon: Icon; className: string }> = {
  CRITICAL: { label: 'Critical', icon: AlertOctagon, className: 'text-critical bg-critical/10 ring-critical/25' },
  WARNING: { label: 'Warning', icon: AlertTriangle, className: 'text-warning bg-warning/10 ring-warning/25' },
  INFO: { label: 'Info', icon: Info, className: 'text-ink-muted bg-white/5 ring-white/10' },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY[severity];
  return (
    <span className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset', s.className)}>
      <s.icon className="h-3 w-3" />
      {s.label}
    </span>
  );
}

export function Badge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-medium text-ink-muted ring-1 ring-inset ring-white/10', className)}>
      {children}
    </span>
  );
}

export function Button({ children, onClick, variant = 'secondary', disabled, type = 'button', className, title, ...rest }: {
  children: ReactNode; onClick?: () => void; variant?: 'primary' | 'secondary' | 'ghost'; disabled?: boolean;
  type?: 'button' | 'submit'; className?: string; title?: string; 'aria-label'?: string; 'aria-pressed'?: boolean;
}) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      title={title}
      {...rest}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 disabled:cursor-not-allowed disabled:opacity-50',
        variant === 'primary' && 'bg-accent text-white hover:bg-accent-strong',
        variant === 'secondary' && 'border border-line bg-surface-raised text-ink hover:bg-white/[0.06]',
        variant === 'ghost' && 'text-ink-muted hover:bg-white/5 hover:text-ink',
        className,
      )}
    >
      {children}
    </button>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="flex h-full min-h-24 items-center justify-center p-6 text-center text-sm text-ink-faint">{children}</div>;
}

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-sm text-ink-muted">{description}</p>}
      </div>
      {actions}
    </div>
  );
}
