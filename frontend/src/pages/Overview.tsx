import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ArrowRight, Database, FileSearch, Radio, ShieldAlert, TrendingUp } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { format } from 'date-fns';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { StatsResponse } from '@/types';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

export function Overview() {
  const { t } = useTranslation();
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.getStats().then(setStats).catch((e) => setError(e.message));
  }, []);

  const chartData = (stats?.investigations_per_day ?? []).map((d) => ({
    name: format(new Date(d.date + 'T00:00:00'), 'dd/MM'),
    count: d.count,
  }));
  const critical = (stats?.severity_distribution?.critical ?? 0) + (stats?.severity_distribution?.high ?? 0);

  return (
    <section className="space-y-7">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">{t('overview.title')}</h1>
          <p className="mt-1 text-sm text-gray-500">{t('overview.subtitle')}</p>
        </div>
        <div className="flex items-center gap-3">
          {stats && (
            <Badge variant={stats.monitoring_running ? 'success' : 'default'}>
              <Radio className="mr-1 h-3 w-3" />
              {stats.monitoring_running ? t('overview.monitoringOn') : t('overview.monitoringOff')}
            </Badge>
          )}
          <Link to="/new">
            <Button>
              {t('nav.new_investigation')}
              <ArrowRight className="ml-2 h-4 w-4" />
            </Button>
          </Link>
        </div>
      </header>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat
          icon={Database}
          label={t('overview.connected_sources')}
          value={stats ? `${stats.healthy_sources ?? 0} / ${stats.total_sources ?? 0}` : '—'}
        />
        <Stat
          icon={Activity}
          label={t('overview.total_events')}
          value={stats?.total_events ?? '—'}
        />
        <Stat
          icon={ShieldAlert}
          label={t('overview.active_threats')}
          value={stats ? `${stats.open_alerts ?? critical}` : '—'}
        />
        <Stat
          icon={FileSearch}
          label={t('overview.total_investigations')}
          value={stats?.total_investigations ?? '—'}
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <Stat icon={TrendingUp} label={t('overview.completed')} value={stats?.by_status.completed ?? '—'} />
        <Stat icon={ShieldAlert} label={t('overview.alerts_processed')} value={stats?.total_alerts ?? '—'} />
      </div>

      <div className="grid gap-5 xl:grid-cols-5">
        <article className="glass-card p-5 xl:col-span-3">
          <div className="mb-5 flex items-center justify-between">
            <h2 className="font-semibold">{t('overview.per_day')}</h2>
            <span className="text-xs text-gray-500">{t('overview.trend')}</span>
          </div>
          <div className="h-64">
            {chartData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e5e7eb" />
                  <XAxis dataKey="name" axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} axisLine={false} tickLine={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#7653C7" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-sm text-gray-500">{t('common.no_data')}</div>
            )}
          </div>
        </article>

        <article className="glass-card p-5 xl:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="font-semibold">{t('overview.recent_activity')}</h2>
            <Link className="text-xs font-medium text-konan-purple" to="/investigations">
              {t('overview.open_history')}
            </Link>
          </div>
          <div className="divide-y divide-gray-100 dark:divide-gray-800">
            {(stats?.recent ?? []).slice(0, 5).map((inv) => (
              <Link to={`/investigations/${inv.id}`} key={inv.id} className="flex items-center gap-3 py-3">
                <span className="h-2 w-2 rounded-full bg-konan-purple" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">
                    {inv.source.file || inv.source.entity || `${t('history.investigation')} ${inv.id}`}
                  </span>
                  <span className="text-xs text-gray-500">{new Date(inv.created_at).toLocaleString()}</span>
                </span>
                <Badge variant={inv.highest_severity === 'none' ? 'default' : inv.highest_severity}>
                  {t(`investigations.severity.${inv.highest_severity}`)}
                </Badge>
              </Link>
            ))}
            {!stats?.recent.length && <p className="py-8 text-center text-sm text-gray-500">{t('common.no_data')}</p>}
          </div>
        </article>
      </div>
    </section>
  );
}

function Stat({ icon: Icon, label, value }: { icon: typeof FileSearch; label: string; value: string | number }) {
  return (
    <article className="glass-card flex items-start justify-between p-5">
      <div>
        <p className="text-sm text-gray-500">{label}</p>
        <p className="mt-2 text-2xl font-bold">{value}</p>
      </div>
      <span className="rounded-xl bg-konan-purple/10 p-3 text-konan-purple">
        <Icon className="h-5 w-5" />
      </span>
    </article>
  );
}
