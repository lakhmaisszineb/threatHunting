import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Database,
  FileSearch,
  FileUp,
  Globe,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { format } from 'date-fns';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type {
  AlertRecord,
  MonitoringStatus,
  NormalizedEventRecord,
  SettingsResponse,
  SourceRecord,
  StatsResponse,
} from '@/types';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#DC2626',
  high: '#EA580C',
  medium: '#D97706',
  low: '#16A34A',
  unknown: '#64748B',
};

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--chart-tooltip-bg)',
  borderColor: 'var(--chart-tooltip-border)',
  borderRadius: '0.5rem',
  color: 'var(--text-primary)',
  fontSize: '12px',
};

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function Overview() {
  const { t } = useTranslation();
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [events, setEvents] = useState<NormalizedEventRecord[]>([]);
  const [monitoring, setMonitoring] = useState<MonitoringStatus | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [st, cfg, src, al, ev, mon] = await Promise.all([
        api.getStats(),
        api.getSettings().catch(() => null),
        api.getSources().catch(() => ({ total: 0, items: [] })),
        api.getAlerts({ limit: 6 }).catch(() => ({ total: 0, items: [] })),
        api.getEvents({ limit: 6 }).catch(() => ({ total: 0, limit: 6, offset: 0, items: [] })),
        api.getMonitoringStatus().catch(() => null),
      ]);
      setStats(st);
      setSettings(cfg);
      setSources(src.items);
      setAlerts(al.items);
      setEvents(ev.items);
      setMonitoring(mon);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  const trendData = (stats?.investigations_per_day ?? []).map((d) => ({
    name: format(new Date(d.date + 'T00:00:00'), 'dd/MM'),
    count: d.count,
  }));

  const severityData = Object.entries(stats?.severity_distribution ?? {})
    .filter(([, value]) => value > 0)
    .map(([name, value]) => ({
      name,
      value,
      color: SEVERITY_COLORS[name] ?? '#64748B',
    }));

  const behaviorData = Object.entries(stats?.behavior_distribution ?? {})
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const modeData = Object.entries(stats?.by_mode ?? {}).map(([name, count]) => ({ name, count }));
  const statusEntries = Object.entries(stats?.by_status ?? {});

  const criticalCount = stats?.severity_distribution?.critical ?? 0;
  const highCount = stats?.severity_distribution?.high ?? 0;
  const activeInvCount = (stats?.by_status?.running ?? 0) + (stats?.by_status?.queued ?? 0);
  const completedInvCount = stats?.by_status?.completed ?? 0;

  return (
    <section className="space-y-6">
      {/* Header + Quick Actions */}
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">{t('overview.title')}</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t('overview.subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} isLoading={loading}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
            {t('common.retry')}
          </Button>
          <Link to="/sources">
            <Button variant="outline" size="sm">
              <Upload className="mr-1.5 h-3.5 w-3.5" />
              {t('overview.qaImport')}
            </Button>
          </Link>
          <Link to="/events">
            <Button variant="outline" size="sm">
              <Activity className="mr-1.5 h-3.5 w-3.5" />
              {t('overview.qaEvents')}
            </Button>
          </Link>
          <Link to="/new">
            <Button size="sm">
              <FileUp className="mr-1.5 h-3.5 w-3.5" />
              {t('nav.new_investigation')}
            </Button>
          </Link>
        </div>
      </header>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}

      {/* Primary KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <KpiCard
          icon={Activity}
          tone="cyan"
          label={t('overview.total_events')}
          value={stats?.total_events ?? '—'}
          sub={`${sources.length} ${t('overview.sourcesLabel')}`}
        />
        <KpiCard
          icon={ShieldAlert}
          tone="orange"
          label={t('overview.total_alerts')}
          value={stats?.total_alerts ?? '—'}
          sub={`${stats?.open_alerts ?? 0} ${t('overview.openLabel')}`}
        />
        <KpiCard
          icon={ShieldAlert}
          tone="red"
          label={t('overview.criticalHigh')}
          value={stats ? `${criticalCount} / ${highCount}` : '—'}
          sub={t('overview.criticalHighSub')}
        />
        <KpiCard
          icon={FileSearch}
          tone="purple"
          label={t('overview.investigationsKpi')}
          value={stats ? `${completedInvCount}` : '—'}
          sub={`${activeInvCount} ${t('overview.activeLabel')}`}
        />
        <KpiCard
          icon={Database}
          tone="green"
          label={t('overview.connected_sources')}
          value={stats ? `${stats.healthy_sources ?? 0} / ${stats.total_sources ?? 0}` : '—'}
          sub={t('overview.healthyTotal')}
        />
        <KpiCard
          icon={Radio}
          tone={monitoring?.running ? 'green' : 'neutral'}
          label={t('overview.monitoringKpi')}
          value={monitoring?.running ? t('overview.activeStatus') : t('overview.standbyStatus')}
          sub={
            monitoring?.last_tick_at
              ? `${t('overview.lastCycle')}: ${new Date(monitoring.last_tick_at).toLocaleTimeString()}`
              : t('overview.noCycleYet')
          }
        />
      </div>

      {/* Charts Row 1: Trend + Severity Donut */}
      <div className="grid gap-5 lg:grid-cols-3">
        <Card title={t('overview.per_day')} subtitle={t('overview.trend')} className="lg:col-span-2">
          <div className="h-64">
            {trendData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData}>
                  <defs>
                    <linearGradient id="konanArea" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#7653C7" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#7653C7" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--chart-grid)" />
                  <XAxis dataKey="name" stroke="var(--chart-axis)" fontSize={12} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} stroke="var(--chart-axis)" fontSize={12} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area type="monotone" dataKey="count" stroke="#7653C7" strokeWidth={2.5} fill="url(#konanArea)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</div>
            )}
          </div>
        </Card>

        <Card title={t('overview.severityChart')} subtitle={t('overview.severityChartSub')}>
          <div className="h-64">
            {severityData.length ? (
              <div className="flex h-full flex-col items-center justify-between">
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={severityData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={45}
                        outerRadius={72}
                        paddingAngle={3}
                      >
                        {severityData.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex flex-wrap justify-center gap-3 text-xs">
                  {severityData.map((s) => (
                    <span key={s.name} className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                      <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: s.color }} />
                      <span className="capitalize">{s.name}</span>
                      <strong className="text-[var(--text-primary)]">{s.value}</strong>
                    </span>
                  ))}
                </div>
              </div>
            ) : (
              <div className="flex h-full items-center justify-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</div>
            )}
          </div>
        </Card>
      </div>

      {/* Charts Row 2: Threat Behaviors + Modes & Status */}
      <div className="grid gap-5 lg:grid-cols-3">
        <Card title={t('overview.threatCategories')} subtitle={t('overview.threatCategoriesSub')} className="lg:col-span-2">
          <div className="h-60">
            {behaviorData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={behaviorData} layout="vertical" margin={{ left: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--chart-grid)" />
                  <XAxis type="number" allowDecimals={false} stroke="var(--chart-axis)" fontSize={12} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="name" width={135} stroke="var(--chart-axis)" fontSize={11} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" fill="#0EA5E9" radius={[0, 5, 5, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</div>
            )}
          </div>
        </Card>

        <Card title={t('overview.modesAndStatus')} subtitle={t('overview.modesAndStatusSub')}>
          <div className="space-y-4">
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">{t('overview.byMode')}</p>
              {modeData.length ? (
                <div className="space-y-2">
                  {modeData.map((m) => (
                    <div key={m.name} className="flex items-center justify-between rounded-lg bg-[var(--surface-subtle)] px-3 py-2 text-xs">
                      <span className="font-medium text-[var(--text-primary)]">{m.name}</span>
                      <Badge variant="info">{m.count}</Badge>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[var(--text-muted)]">{t('common.no_data')}</p>
              )}
            </div>
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">{t('overview.byStatus')}</p>
              {statusEntries.length ? (
                <div className="flex flex-wrap gap-2">
                  {statusEntries.map(([st, count]) => (
                    <Badge key={st} variant={st === 'completed' ? 'success' : st === 'failed' ? 'critical' : 'default'}>
                      {st}: {count}
                    </Badge>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[var(--text-muted)]">{t('common.no_data')}</p>
              )}
            </div>
          </div>
        </Card>
      </div>

      {/* Operational Feeds: Recent Alerts + Recent Investigations */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card
          title={t('overview.recentAlerts')}
          action={
            <Link className="inline-flex items-center gap-1 text-xs font-medium text-konan-purple hover:underline" to="/alerts">
              {t('nav.viewAll')} <ArrowRight className="h-3 w-3" />
            </Link>
          }
        >
          {alerts.length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {alerts.map((a) => (
                <Link
                  key={a.id}
                  to={`/investigations/${a.investigation_id}`}
                  className="flex items-center justify-between gap-3 py-2.5 text-sm hover:opacity-80"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-medium text-[var(--text-primary)]">{a.rule ?? a.behavior ?? 'alert'}</span>
                      <Badge>{a.status}</Badge>
                    </div>
                    <p className="mt-0.5 truncate font-mono text-xs text-[var(--text-muted)]">
                      {a.src_ip ?? '—'} → {a.dst_ip ?? '—'}
                    </p>
                  </div>
                  <Badge variant={sevVariant(a.severity)}>{a.severity}</Badge>
                </Link>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>

        <Card
          title={t('overview.recent_activity')}
          action={
            <Link className="inline-flex items-center gap-1 text-xs font-medium text-konan-purple hover:underline" to="/investigations">
              {t('overview.open_history')} <ArrowRight className="h-3 w-3" />
            </Link>
          }
        >
          {(stats?.recent ?? []).length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {(stats?.recent ?? []).slice(0, 6).map((inv) => (
                <Link to={`/investigations/${inv.id}`} key={inv.id} className="flex items-center gap-3 py-2.5 hover:opacity-80">
                  <span className="h-2 w-2 shrink-0 rounded-full bg-konan-purple" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-[var(--text-primary)]">
                      {inv.source.file || inv.source.entity || `${t('history.investigation')} ${inv.id}`}
                    </p>
                    <p className="text-xs text-[var(--text-muted)]">
                      {inv.mode} · {new Date(inv.created_at).toLocaleString()}
                    </p>
                  </div>
                  <Badge variant={inv.status === 'completed' ? 'success' : inv.status === 'failed' ? 'critical' : 'default'}>
                    {t(`investigations.status.${inv.status}`)}
                  </Badge>
                  <Badge variant={inv.highest_severity === 'none' ? 'default' : sevVariant(inv.highest_severity)}>
                    {t(`investigations.severity.${inv.highest_severity}`)}
                  </Badge>
                </Link>
              ))}
            </div>
          ) : (
            <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>
      </div>

      {/* Bottom Row: Recent Events + Source Health + Threat Intel & Platform Health */}
      <div className="grid gap-5 lg:grid-cols-3">
        <Card
          title={t('overview.recentEvents')}
          className="lg:col-span-2"
          action={
            <Link className="inline-flex items-center gap-1 text-xs font-medium text-konan-purple hover:underline" to="/events">
              {t('nav.viewAll')} <ArrowRight className="h-3 w-3" />
            </Link>
          }
        >
          {events.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[var(--text-muted)]">
                  <tr>
                    <th className="p-2">{t('events.timestamp')}</th>
                    <th className="p-2">{t('events.source')}</th>
                    <th className="p-2">{t('events.type')}</th>
                    <th className="p-2">{t('detail.source')}</th>
                    <th className="p-2">{t('detail.destination')}</th>
                    <th className="p-2">{t('events.description')}</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id} className="border-t border-[var(--border-subtle)]">
                      <td className="whitespace-nowrap p-2 font-mono">{ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '—'}</td>
                      <td className="p-2"><Badge>{ev.source_type}</Badge></td>
                      <td className="p-2">{ev.event_type}</td>
                      <td className="p-2 font-mono">{ev.source_ip ?? '—'}</td>
                      <td className="p-2 font-mono">{ev.destination_ip ?? '—'}</td>
                      <td className="max-w-[200px] truncate p-2 text-[var(--text-secondary)]">{ev.description ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>

        <Card
          title={t('overview.platformHealth')}
          action={
            <Link className="inline-flex items-center gap-1 text-xs font-medium text-konan-purple hover:underline" to="/sources">
              {t('nav.sources')} <ArrowRight className="h-3 w-3" />
            </Link>
          }
        >
          <div className="space-y-3 text-xs">
            {sources.slice(0, 5).map((s) => (
              <div key={s.id} className="flex items-center justify-between gap-2 rounded-lg bg-[var(--surface-subtle)] px-3 py-2">
                <div className="min-w-0">
                  <p className="truncate font-medium text-[var(--text-primary)]">{s.name}</p>
                  <p className="text-[11px] text-[var(--text-muted)]">{s.type}</p>
                </div>
                <Badge variant={s.status === 'healthy' ? 'success' : s.status === 'error' ? 'critical' : s.status === 'degraded' ? 'medium' : 'default'}>
                  {s.status}
                </Badge>
              </div>
            ))}
            {!sources.length && <p className="text-[var(--text-muted)]">{t('overview.noSources')}</p>}

            {settings && (
              <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                    <Globe className="h-3.5 w-3.5 text-konan-purple" /> MITRE ATT&amp;CK
                  </span>
                  <span className="font-semibold text-[var(--text-primary)]">{settings.mitre.techniques_loaded}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" /> Local IOCs
                  </span>
                  <span className="font-semibold text-[var(--text-primary)]">{settings.cti.local_iocs_count ?? 0}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                    <CheckCircle2 className="h-3.5 w-3.5 text-sky-500" /> Zeek / VirusTotal
                  </span>
                  <span className="font-semibold text-[var(--text-primary)]">
                    {settings.zeek.installed ? 'Zeek OK' : 'Zeek Off'} · {settings.cti.virustotal_configured ? 'VT On' : 'Offline'}
                  </span>
                </div>
              </div>
            )}
          </div>
        </Card>
      </div>
    </section>
  );
}

function KpiCard({
  icon: Icon,
  label,
  value,
  sub,
  tone,
}: {
  icon: typeof FileSearch;
  label: string;
  value: string | number;
  sub: string;
  tone: 'purple' | 'cyan' | 'green' | 'orange' | 'red' | 'neutral';
}) {
  const tones = {
    purple: 'bg-konan-purple/10 text-konan-purple dark:text-konan-lavender',
    cyan: 'bg-sky-500/10 text-sky-600 dark:text-sky-400',
    green: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
    orange: 'bg-orange-500/10 text-orange-600 dark:text-orange-400',
    red: 'bg-red-500/10 text-red-600 dark:text-red-400',
    neutral: 'bg-slate-500/10 text-slate-600 dark:text-slate-400',
  };

  return (
    <article className="soc-card p-4">
      <div className="flex items-start justify-between gap-2">
        <p className="text-xs font-medium text-[var(--text-muted)]">{label}</p>
        <span className={`rounded-lg p-2 ${tones[tone]}`}>
          <Icon className="h-4 w-4" />
        </span>
      </div>
      <p className="mt-2 text-2xl font-bold tracking-tight text-[var(--text-primary)]">{value}</p>
      <p className="mt-1 truncate text-[11px] text-[var(--text-muted)]">{sub}</p>
    </article>
  );
}
