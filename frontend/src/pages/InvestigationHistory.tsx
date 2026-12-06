import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, FileSearch, Plus, Search, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { InvestigationRecord } from '@/types';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function InvestigationHistory() {
  const { t } = useTranslation();
  const [items, setItems] = useState<InvestigationRecord[]>([]);
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('');
  const [mode, setMode] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const r = await api.getInvestigations({
        q: query || undefined,
        status: status || undefined,
        mode: mode || undefined,
      });
      setItems(r.items);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [query, status, mode]);

  useEffect(() => {
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const handleDelete = async (e: React.MouseEvent, id: string) => {
    e.preventDefault();
    e.stopPropagation();
    if (!window.confirm(t('detail.confirmDelete'))) return;
    await api.deleteInvestigation(id);
    await load();
  };

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('history.title')}</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t('history.subtitle')}</p>
        </div>
        <Link to="/new">
          <Button size="sm">
            <Plus className="mr-1.5 h-4 w-4" />
            {t('nav.new_investigation')}
          </Button>
        </Link>
      </header>

      <div className="soc-card flex flex-col gap-3 p-4 md:flex-row">
        <label className="relative flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
          <input
            aria-label={t('history.search')}
            placeholder={t('history.search')}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="soc-input w-full pl-9"
          />
        </label>
        <select aria-label={t('history.filterStatus')} value={status} onChange={(e) => setStatus(e.target.value)} className="soc-select">
          <option value="">{t('history.allStatuses')}</option>
          {['queued', 'running', 'completed', 'failed'].map((v) => (
            <option key={v} value={v}>
              {t(`investigations.status.${v}`)}
            </option>
          ))}
        </select>
        <select aria-label={t('history.filterMode')} value={mode} onChange={(e) => setMode(e.target.value)} className="soc-select">
          <option value="">{t('history.allModes')}</option>
          <option value="proactive_hunting">{t('history.pcap')}</option>
          <option value="alert_triggered">{t('history.alert')}</option>
          <option value="continuous_monitoring">{t('history.monitoring')}</option>
        </select>
      </div>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}

      <div className="soc-card divide-y divide-[var(--border-subtle)]">
        {items.map((item) => (
          <Link
            key={item.id}
            to={`/investigations/${item.id}`}
            className="flex flex-wrap items-center gap-4 p-4 transition-colors hover:bg-[var(--surface-hover)]"
          >
            <span className="rounded-lg bg-konan-purple/10 p-2.5 text-konan-purple dark:text-konan-lavender">
              <FileSearch className="h-5 w-5" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate font-semibold text-[var(--text-primary)]">
                {item.source.file || item.source.entity || `${t('history.investigation')} ${item.id}`}
              </p>
              <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                <span className="font-mono">{item.id}</span> · {item.mode} · {item.alert_count} {t('alertsPage.count')} ·{' '}
                {new Date(item.created_at).toLocaleString()}
              </p>
            </div>
            <div className="flex items-center gap-2">
              {item.confidence && <Badge>{item.confidence}</Badge>}
              <Badge variant={item.status === 'completed' ? 'success' : item.status === 'failed' ? 'critical' : 'info'}>
                {t(`investigations.status.${item.status}`)}
              </Badge>
              <Badge variant={item.highest_severity === 'none' ? 'default' : sevVariant(item.highest_severity)}>
                {t(`investigations.severity.${item.highest_severity}`)}
              </Badge>
              <button
                type="button"
                onClick={(e) => void handleDelete(e, item.id)}
                className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-950/40"
                title={t('detail.delete')}
              >
                <Trash2 className="h-4 w-4" />
              </button>
              <ArrowUpRight className="h-4 w-4 text-[var(--text-muted)]" />
            </div>
          </Link>
        ))}
        {!items.length && !error && <p className="p-10 text-center text-sm text-[var(--text-muted)]">{t('history.empty')}</p>}
      </div>
    </section>
  );
}
