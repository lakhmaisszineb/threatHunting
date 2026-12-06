import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, Play, Radio, RefreshCw, Square, Zap } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { InvestigationRecord, MonitoringStatus, SourceRecord } from '@/types';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function Monitoring() {
  const { t } = useTranslation();
  const [status, setStatus] = useState<MonitoringStatus | null>(null);
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [runs, setRuns] = useState<InvestigationRecord[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const [m, s, inv] = await Promise.all([
        api.getMonitoringStatus(),
        api.getSources(),
        api.getInvestigations({ mode: 'continuous_monitoring', limit: 20 }),
      ]);
      setStatus(m);
      setSources(s.items);
      setRuns(inv.items);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const handleAction = async (fn: () => Promise<unknown>, okMsg?: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
      if (okMsg) setNotice(okMsg);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const summary = status?.last_summary;

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('monitoringPage.title')}</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t('monitoringPage.subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
            {t('common.retry')}
          </Button>
          {status?.running ? (
            <Button
              variant="danger"
              size="sm"
              disabled={busy}
              onClick={() => void handleAction(() => api.stopMonitoring(), t('monitoringPage.stopped'))}
            >
              <Square className="mr-1.5 h-3.5 w-3.5" />
              {t('settings.stopMonitoring')}
            </Button>
          ) : (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void handleAction(() => api.startMonitoring(), t('monitoringPage.started'))}
            >
              <Play className="mr-1.5 h-3.5 w-3.5" />
              {t('settings.startMonitoring')}
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            isLoading={busy}
            onClick={() => void handleAction(() => api.tickMonitoring(), t('monitoringPage.tickCompleted'))}
          >
            <Zap className="mr-1.5 h-3.5 w-3.5" />
            {t('settings.runTick')}
          </Button>
        </div>
      </header>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}
      {notice && <p className="rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300">{notice}</p>}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="soc-card p-4">
          <p className="text-xs text-[var(--text-muted)]">{t('monitoringPage.statusLabel')}</p>
          <div className="mt-2 flex items-center gap-2">
            <Radio className={`h-5 w-5 ${status?.running ? 'text-emerald-500 animate-pulse' : 'text-slate-400'}`} />
            <Badge variant={status?.running ? 'success' : 'default'}>
              {status?.running ? t('overview.activeStatus') : t('overview.standbyStatus')}
            </Badge>
          </div>
        </div>
        <div className="soc-card p-4">
          <p className="text-xs text-[var(--text-muted)]">{t('monitoringPage.intervalLabel')}</p>
          <p className="mt-2 text-2xl font-bold">{status?.interval_seconds ?? '—'}s</p>
        </div>
        <div className="soc-card p-4">
          <p className="text-xs text-[var(--text-muted)]">{t('monitoringPage.triggerScore')}</p>
          <p className="mt-2 text-2xl font-bold">{status?.min_trigger_score ?? '—'}</p>
        </div>
        <div className="soc-card p-4">
          <p className="text-xs text-[var(--text-muted)]">{t('monitoringPage.lastCycle')}</p>
          <p className="mt-2 text-sm font-semibold">
            {status?.last_tick_at ? new Date(status.last_tick_at).toLocaleString() : t('overview.noCycleYet')}
          </p>
        </div>
      </div>

      {/* Last Cycle Activity */}
      <Card title={t('monitoringPage.lastSummaryTitle')} subtitle={t('monitoringPage.lastSummarySub')}>
        {summary ? (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
              <Metric label={t('monitoringPage.sourcesPolled')} value={summary.sources_polled ?? 0} />
              <Metric label={t('monitoringPage.eventsIngested')} value={summary.events_ingested ?? 0} />
              <Metric label={t('monitoringPage.eventsScanned')} value={summary.events_scanned ?? 0} />
              <Metric label={t('monitoringPage.alertsDetected')} value={summary.alerts_detected ?? 0} />
              <Metric label={t('monitoringPage.correlatedGroups')} value={summary.correlated_groups ?? 0} />
              <Metric label={t('monitoringPage.triggered')} value={summary.investigations_triggered?.length ?? 0} />
            </div>
            {summary.poll_errors && summary.poll_errors.length > 0 && (
              <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700 dark:border-red-900 dark:bg-red-950/30 dark:text-red-300">
                <strong>{t('monitoringPage.pollErrors')}</strong>
                <ul className="mt-1 list-disc pl-5">
                  {summary.poll_errors.map((err, idx) => (
                    <li key={idx}>{err}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('monitoringPage.noRunYet')}</p>
        )}
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title={t('monitoringPage.sourceHealth')} subtitle={t('monitoringPage.sourceHealthSub')}>
          {sources.length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {sources.map((s) => (
                <div key={s.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                  <div className="min-w-0">
                    <p className="font-medium text-[var(--text-primary)]">{s.name}</p>
                    <p className="text-xs text-[var(--text-muted)]">
                      {s.type} · {s.last_error || (s.last_success_at ? new Date(s.last_success_at).toLocaleString() : '—')}
                    </p>
                  </div>
                  <Badge variant={s.status === 'healthy' ? 'success' : s.status === 'error' ? 'critical' : s.status === 'degraded' ? 'medium' : 'default'}>
                    {s.status}
                  </Badge>
                </div>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>

        <Card title={t('monitoringPage.triggeredInvestigations')}>
          {runs.length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {runs.map((inv) => (
                <Link key={inv.id} to={`/investigations/${inv.id}`} className="flex items-center justify-between gap-3 py-2.5 hover:opacity-80">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-sm text-[var(--text-primary)]">
                      {inv.source.entity || inv.id}
                    </p>
                    <p className="text-xs text-[var(--text-muted)]">{new Date(inv.created_at).toLocaleString()}</p>
                  </div>
                  <Badge variant={inv.highest_severity === 'none' ? 'default' : sevVariant(inv.highest_severity)}>
                    {inv.highest_severity}
                  </Badge>
                  <ArrowUpRight className="h-4 w-4 text-[var(--text-muted)]" />
                </Link>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>
      </div>
    </section>
  );
}

function Metric({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg bg-[var(--surface-subtle)] p-3">
      <p className="text-[11px] text-[var(--text-muted)]">{label}</p>
      <p className="mt-1 text-xl font-bold text-[var(--text-primary)]">{value}</p>
    </div>
  );
}
