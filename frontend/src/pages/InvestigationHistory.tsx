import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search, FileSearch, ArrowUpRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { InvestigationRecord } from '@/types';
import { Badge } from '@/components/ui/Badge';

export function InvestigationHistory() {
  const { t } = useTranslation();
  const [items, setItems] = useState<InvestigationRecord[]>([]);
  const [query, setQuery] = useState(''); const [status, setStatus] = useState(''); const [mode, setMode] = useState(''); const [error, setError] = useState('');
  useEffect(() => { api.getInvestigations({ q: query || undefined, status: status || undefined, mode: mode || undefined }).then(r => setItems(r.items)).catch(e => setError(e.message)); }, [query, status, mode]);
  return <section className="space-y-6"><header><h1 className="text-2xl font-bold">{t('history.title')}</h1><p className="mt-1 text-sm text-gray-500">{t('history.subtitle')}</p></header>
    <div className="glass-card flex flex-col gap-3 p-4 md:flex-row"><label className="relative flex-1"><Search className="absolute left-3 top-3 h-4 w-4 text-gray-400"/><input aria-label={t('history.search')} placeholder={t('history.search')} value={query} onChange={e => setQuery(e.target.value)} className="w-full rounded-lg border border-gray-200 bg-transparent py-2 pl-9 pr-3 text-sm dark:border-gray-700"/></label>
      <select aria-label={t('history.filterStatus')} value={status} onChange={e => setStatus(e.target.value)} className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"><option value="">{t('history.allStatuses')}</option>{['queued','running','completed','failed'].map(v=><option key={v} value={v}>{t(`investigations.status.${v}`)}</option>)}</select>
      <select aria-label={t('history.filterMode')} value={mode} onChange={e => setMode(e.target.value)} className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"><option value="">{t('history.allModes')}</option><option value="proactive_hunting">{t('history.pcap')}</option><option value="alert_triggered">{t('history.alert')}</option><option value="continuous_monitoring">{t('history.monitoring')}</option></select></div>
    {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}
    <div className="glass-card divide-y divide-gray-100 dark:divide-gray-800">{items.map(item=><Link key={item.id} to={`/investigations/${item.id}`} className="flex items-center gap-4 p-4 hover:bg-gray-50 dark:hover:bg-gray-800/40"><span className="rounded-lg bg-konan-purple/10 p-2 text-konan-purple"><FileSearch className="h-5 w-5"/></span><span className="min-w-0 flex-1"><span className="block truncate font-medium">{item.source.file || item.source.entity || `${t('history.investigation')} ${item.id}`}</span><span className="text-xs text-gray-500">{item.mode} · {new Date(item.created_at).toLocaleString()}</span></span><Badge variant={item.status === 'completed' ? 'success' : item.status === 'failed' ? 'critical' : 'default'}>{t(`investigations.status.${item.status}`)}</Badge><Badge variant={item.highest_severity === 'none' ? 'default' : item.highest_severity}>{t(`investigations.severity.${item.highest_severity}`)}</Badge><ArrowUpRight className="h-4 w-4 text-gray-400"/></Link>)}{!items.length && !error && <p className="p-10 text-center text-sm text-gray-500">{t('history.empty')}</p>}</div></section>;
}
