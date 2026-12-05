import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { AlertRecord, AlertStatus } from '@/types';
import { Badge } from '@/components/ui/Badge';

export function Alerts() {
  const { t } = useTranslation();
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.getAlerts({
        severity: severity || undefined,
        status: status || undefined,
        limit: 100,
      });
      setAlerts(res.items);
      setTotal(res.total);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [severity, status]);

  useEffect(() => {
    const tId = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const changeStatus = async (id: string, nextStatus: AlertStatus) => {
    try {
      await api.updateAlertStatus(id, nextStatus);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <section className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold">{t('alertsPage.title')}</h1>
        <p className="mt-1 text-sm text-gray-500">{t('alertsPage.subtitle')}</p>
      </header>

      <div className="glass-card flex flex-wrap gap-3 p-4">
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
        >
          <option value="">{t('events.allSeverities')}</option>
          {['critical', 'high', 'medium', 'low'].map((v) => (
            <option key={v} value={v}>{t(`investigations.severity.${v}`)}</option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
        >
          <option value="">{t('history.allStatuses')}</option>
          {['open', 'acknowledged', 'resolved', 'false_positive'].map((v) => (
            <option key={v} value={v}>{v}</option>
          ))}
        </select>
        <span className="ml-auto self-center text-xs text-gray-500">{total} {t('alertsPage.count')}</span>
      </div>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}

      <div className="glass-card divide-y divide-gray-100 dark:divide-gray-800">
        {alerts.map((a) => (
          <div key={a.id} className="flex flex-wrap items-start justify-between gap-4 p-4">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-konan-orange" />
                <span className="font-semibold">{a.rule ?? a.behavior ?? 'alert'}</span>
                <Badge variant={(['critical', 'high', 'medium', 'low'].includes(a.severity) ? a.severity : 'default') as 'default'}>
                  {a.severity}
                </Badge>
                <Badge>{a.status}</Badge>
              </div>
              <p className="text-sm text-gray-600 dark:text-gray-300">{a.description}</p>
              <p className="font-mono text-xs text-gray-500">
                {a.src_ip ?? '—'} → {a.dst_ip ?? '—'} · {new Date(a.investigated_at).toLocaleString()}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={a.status}
                onChange={(e) => void changeStatus(a.id, e.target.value as AlertStatus)}
                className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 text-xs dark:border-gray-700 dark:bg-[#231E30]"
              >
                <option value="open">open</option>
                <option value="acknowledged">acknowledged</option>
                <option value="resolved">resolved</option>
                <option value="false_positive">false_positive</option>
              </select>
              <Link
                to={`/investigations/${a.investigation_id}`}
                className="inline-flex items-center gap-1 rounded-lg border border-gray-200 px-2.5 py-1.5 text-xs font-medium text-konan-purple hover:bg-konan-purple/10 dark:border-gray-700"
              >
                {t('alertsPage.viewInv')}
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        ))}
        {!alerts.length && !error && <p className="p-10 text-center text-sm text-gray-500">{t('common.no_data')}</p>}
      </div>
    </section>
  );
}
