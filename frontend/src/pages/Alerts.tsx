import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, Eye, Search, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { AlertRecord, AlertStatus } from '@/types';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Modal } from '@/components/ui/Modal';

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function Alerts() {
  const { t } = useTranslation();
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [behavior, setBehavior] = useState('');
  const [search, setSearch] = useState('');
  const [readState, setReadState] = useState('');
  const [selected, setSelected] = useState<AlertRecord | null>(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.getAlerts({
        severity: severity || undefined,
        status: status || undefined,
        behavior: behavior || undefined,
        unread: readState ? readState === 'unread' : undefined,
        limit: 200,
      });
      setAlerts(res.items);
      setTotal(res.total);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [severity, status, behavior, readState]);

  useEffect(() => {
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
    const interval = window.setInterval(() => {
      void load();
    }, 30000);
    return () => {
      window.clearTimeout(tId);
      window.clearInterval(interval);
    };
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return alerts;
    return alerts.filter((a) =>
      `${a.rule ?? ''} ${a.behavior ?? ''} ${a.description ?? ''} ${a.src_ip ?? ''} ${a.dst_ip ?? ''}`
        .toLowerCase()
        .includes(q)
    );
  }, [alerts, search]);

  const changeStatus = async (id: string, nextStatus: AlertStatus) => {
    try {
      await api.updateAlertStatus(id, nextStatus);
      await load();
      if (selected?.id === id) {
        setSelected((prev) => (prev ? { ...prev, status: nextStatus } : prev));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const openAlertDetails = async (alert: AlertRecord) => {
    setSelected(alert);
    if (!alert.is_read) {
      try {
        await api.markAlertRead(alert.id);
        setSelected((prev) => (prev?.id === alert.id ? { ...prev, is_read: true, unread: false } : prev));
        setAlerts((items) => items.map((item) => item.id === alert.id
          ? { ...item, is_read: true, unread: false }
          : item));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    }
  };

  return (
    <section className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('alertsPage.title')}</h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">{t('alertsPage.subtitle')}</p>
      </header>

      <div className="soc-card grid gap-3 p-4 md:grid-cols-6">
        <label className="relative md:col-span-2">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('alertsPage.searchPlaceholder')}
            className="soc-input w-full pl-9"
          />
        </label>
        <select
          value={readState}
          onChange={(e) => setReadState(e.target.value)}
          className="soc-select"
          aria-label={t('alertsPage.readFilter')}
        >
          <option value="">{t('alertsPage.allRead')}</option>
          <option value="unread">{t('alertsPage.unread')}</option>
          <option value="read">{t('alertsPage.read')}</option>
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="soc-select">
          <option value="">{t('events.allSeverities')}</option>
          {['critical', 'high', 'medium', 'low'].map((v) => (
            <option key={v} value={v}>
              {t(`investigations.severity.${v}`)}
            </option>
          ))}
        </select>
        <select value={behavior} onChange={(e) => setBehavior(e.target.value)} className="soc-select">
          <option value="">{t('new.allBehaviors')}</option>
          {['port_scanning', 'beaconing', 'dns_anomaly', 'suspicious_outbound', 'siem_alert', 'ids_siem_alert'].map((v) => (
            <option key={v} value={v}>
              {v}
            </option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)} className="soc-select">
          <option value="">{t('history.allStatuses')}</option>
          {['open', 'acknowledged', 'resolved', 'false_positive'].map((v) => (
            <option key={v} value={v}>
              {v}
            </option>
          ))}
        </select>
      </div>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}

      <div className="soc-card">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-2.5 text-xs text-[var(--text-muted)]">
          <span>
            {filtered.length} / {total} {t('alertsPage.count')}
          </span>
        </div>

        <div className="divide-y divide-[var(--border-subtle)]">
          {filtered.map((a) => (
            <div key={a.id} className="flex flex-wrap items-start justify-between gap-4 p-4">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-orange-500" />
                  <span className="font-semibold text-[var(--text-primary)]">{a.rule ?? a.behavior ?? 'alert'}</span>
                  {a.behavior && <Badge variant="info">{a.behavior}</Badge>}
                  <Badge variant={sevVariant(a.severity)}>{a.severity}</Badge>
                  <Badge variant={a.status === 'resolved' ? 'success' : a.status === 'open' ? 'warning' : 'default'}>{a.status}</Badge>
                </div>
                <p className="text-sm text-[var(--text-secondary)]">{a.description}</p>
                <p className="font-mono text-xs text-[var(--text-muted)]">
                  {a.src_ip ?? '—'} → {a.dst_ip ?? '—'} · {new Date(a.investigated_at).toLocaleString()}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="ghost" onClick={() => void openAlertDetails(a)} title={t('alertsPage.details')}>
                  <Eye className="h-4 w-4" />
                </Button>
                <select
                  value={a.status}
                  onChange={(e) => void changeStatus(a.id, e.target.value as AlertStatus)}
                  className="soc-select py-1 text-xs"
                >
                  <option value="open">open</option>
                  <option value="acknowledged">acknowledged</option>
                  <option value="resolved">resolved</option>
                  <option value="false_positive">false_positive</option>
                </select>
                <Link
                  to={`/investigations/${a.investigation_id}`}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-medium text-konan-purple hover:bg-konan-purple/10 dark:text-konan-lavender"
                >
                  {t('alertsPage.viewInv')}
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </div>
          ))}
          {!filtered.length && !error && <p className="p-10 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>}
        </div>
      </div>

      <Modal
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected?.rule ?? selected?.behavior ?? 'Alert'}
        subtitle={selected ? `${selected.id} · ${selected.investigation_mode ?? ''}` : ''}
      >
        {selected && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap gap-2">
              <Badge variant={sevVariant(selected.severity)}>{selected.severity}</Badge>
              <Badge>{selected.status}</Badge>
              {selected.confidence && <Badge variant="info">{t('detail.confidence')}: {selected.confidence}</Badge>}
            </div>
            <p className="text-[var(--text-secondary)]">{selected.description}</p>
            {selected.criteria && (
              <div>
                <h3 className="text-xs font-semibold uppercase text-[var(--text-muted)]">{t('alertsPage.criteria')}</h3>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">{selected.criteria}</p>
              </div>
            )}
            {selected.evidence && (
              <div>
                <h3 className="mb-1 text-xs font-semibold uppercase text-[var(--text-muted)]">{t('detail.evidence')}</h3>
                <pre className="soc-code max-h-56 overflow-auto p-3">{JSON.stringify(selected.evidence, null, 2)}</pre>
              </div>
            )}
            {selected.recommended_steps && selected.recommended_steps.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase text-[var(--text-muted)]">{t('detail.nextSteps')}</h3>
                <ul className="mt-1 list-disc pl-5 text-xs text-[var(--text-secondary)]">
                  {selected.recommended_steps.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </Modal>
    </section>
  );
}
