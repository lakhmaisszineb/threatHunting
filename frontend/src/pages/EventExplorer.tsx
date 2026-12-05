import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Eye, X, Crosshair } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { NormalizedEventRecord } from '@/types';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

export function EventExplorer() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [events, setEvents] = useState<NormalizedEventRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<NormalizedEventRecord | null>(null);
  const [error, setError] = useState('');

  const [text, setText] = useState('');
  const [ip, setIp] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [severity, setSeverity] = useState('');
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const load = useCallback(async () => {
    try {
      const res = await api.getEvents({
        text: text || undefined,
        ip: ip || undefined,
        source_type: sourceType || undefined,
        severity: severity || undefined,
        start: start ? new Date(start).toISOString() : undefined,
        end: end ? new Date(end).toISOString() : undefined,
        limit,
        offset,
      });
      setEvents(res.items);
      setTotal(res.total);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [text, ip, sourceType, severity, start, end, offset]);

  useEffect(() => {
    const tId = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const huntIp = async (targetIp: string) => {
    try {
      const res = await api.startStoredHunt({ ip: targetIp });
      navigate(`/investigations/${res.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <section className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold">{t('events.title')}</h1>
        <p className="mt-1 text-sm text-gray-500">{t('events.subtitle')}</p>
      </header>

      <div className="glass-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-6">
        <label className="relative lg:col-span-2">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-gray-400" />
          <input
            value={text}
            onChange={(e) => { setOffset(0); setText(e.target.value); }}
            placeholder={t('events.searchText')}
            className="w-full rounded-lg border border-gray-200 bg-transparent py-2 pl-9 pr-3 text-sm dark:border-gray-700"
          />
        </label>
        <input
          value={ip}
          onChange={(e) => { setOffset(0); setIp(e.target.value); }}
          placeholder={t('events.filterIp')}
          className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
        />
        <select
          value={sourceType}
          onChange={(e) => { setOffset(0); setSourceType(e.target.value); }}
          className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
        >
          <option value="">{t('events.allSources')}</option>
          {['zeek', 'suricata', 'wazuh', 'firewall', 'syslog', 'webhook', 'splunk'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => { setOffset(0); setSeverity(e.target.value); }}
          className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
        >
          <option value="">{t('events.allSeverities')}</option>
          {['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <div className="flex gap-2">
          <input
            type="datetime-local"
            value={start}
            onChange={(e) => { setOffset(0); setStart(e.target.value); }}
            aria-label="Start"
            className="w-full rounded-lg border border-gray-200 bg-transparent px-2 py-2 text-xs dark:border-gray-700"
          />
          <input
            type="datetime-local"
            value={end}
            onChange={(e) => { setOffset(0); setEnd(e.target.value); }}
            aria-label="End"
            className="w-full rounded-lg border border-gray-200 bg-transparent px-2 py-2 text-xs dark:border-gray-700"
          />
        </div>
      </div>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}

      <article className="glass-card p-5">
        <div className="mb-3 flex items-center justify-between text-xs text-gray-500">
          <span>{total} {t('events.matching')}</span>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
              ←
            </Button>
            <Button size="sm" variant="outline" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>
              →
            </Button>
          </div>
        </div>

        {events.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-gray-500">
                <tr>
                  <th className="p-2">{t('events.timestamp')}</th>
                  <th className="p-2">{t('events.source')}</th>
                  <th className="p-2">{t('events.type')}</th>
                  <th className="p-2">{t('detail.severity')}</th>
                  <th className="p-2">{t('detail.source')}</th>
                  <th className="p-2">{t('detail.destination')}</th>
                  <th className="p-2">{t('events.description')}</th>
                  <th className="p-2"></th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr key={ev.id} className="border-t border-gray-100 hover:bg-gray-50 dark:border-gray-800 dark:hover:bg-gray-800/40">
                    <td className="whitespace-nowrap p-2 font-mono text-xs">{ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '—'}</td>
                    <td className="p-2">{ev.source_type}</td>
                    <td className="p-2">{ev.event_type}</td>
                    <td className="p-2">
                      <Badge variant={(['critical', 'high', 'medium', 'low'].includes(ev.severity) ? ev.severity : 'default') as 'default'}>
                        {ev.severity}
                      </Badge>
                    </td>
                    <td className="p-2 font-mono text-xs">
                      {ev.source_ip ?? '—'}{ev.source_port != null ? `:${ev.source_port}` : ''}
                    </td>
                    <td className="p-2 font-mono text-xs">
                      {ev.destination_ip ?? '—'}{ev.destination_port != null ? `:${ev.destination_port}` : ''}
                    </td>
                    <td className="max-w-xs truncate p-2 text-xs">{ev.description ?? '—'}</td>
                    <td className="p-2">
                      <Button size="sm" variant="ghost" onClick={() => setSelected(ev)}>
                        <Eye className="h-4 w-4" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="py-8 text-center text-sm text-gray-500">{t('common.no_data')}</p>
        )}
      </article>

      {selected && (
        <div className="glass-card space-y-4 border-2 border-konan-purple/30 p-5">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">{t('events.detailTitle')} · {selected.id}</h2>
            <div className="flex gap-2">
              {selected.source_ip && (
                <Button size="sm" variant="outline" onClick={() => void huntIp(selected.source_ip!)}>
                  <Crosshair className="mr-1 h-3.5 w-3.5" />
                  {t('events.huntIp')} ({selected.source_ip})
                </Button>
              )}
              <Button size="sm" variant="ghost" onClick={() => setSelected(null)}>
                <X className="h-4 w-4" />
              </Button>
            </div>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase text-gray-500">{t('events.normalizedFields')}</h3>
              <pre className="max-h-64 overflow-auto rounded-lg bg-gray-900 p-3 text-xs text-gray-100">
                {JSON.stringify(selected.normalized_fields, null, 2)}
              </pre>
            </div>
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase text-gray-500">{t('events.rawEvent')}</h3>
              <pre className="max-h-64 overflow-auto rounded-lg bg-gray-900 p-3 text-xs text-gray-100">
                {typeof selected.raw_event === 'string' ? selected.raw_event : JSON.stringify(selected.raw_event, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
