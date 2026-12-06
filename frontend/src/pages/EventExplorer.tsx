import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Crosshair, Eye, Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { NormalizedEventRecord, SourceRecord } from '@/types';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Modal } from '@/components/ui/Modal';

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function EventExplorer() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [events, setEvents] = useState<NormalizedEventRecord[]>([]);
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<NormalizedEventRecord | null>(null);
  const [error, setError] = useState('');

  const [text, setText] = useState('');
  const [ip, setIp] = useState('');
  const [hostname, setHostname] = useState('');
  const [sourceId, setSourceId] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [severity, setSeverity] = useState('');
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 50;

  useEffect(() => {
    api.getSources().then((r) => setSources(r.items)).catch(() => {});
  }, []);

  const load = useCallback(async () => {
    try {
      const res = await api.getEvents({
        text: text || undefined,
        ip: ip || undefined,
        hostname: hostname || undefined,
        source_id: sourceId || undefined,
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
  }, [text, ip, hostname, sourceId, sourceType, severity, start, end, offset]);

  useEffect(() => {
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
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
        <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('events.title')}</h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">{t('events.subtitle')}</p>
      </header>

      <div className="soc-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <label className="relative">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
          <input
            value={text}
            onChange={(e) => {
              setOffset(0);
              setText(e.target.value);
            }}
            placeholder={t('events.searchText')}
            className="soc-input w-full pl-9"
          />
        </label>
        <input
          value={ip}
          onChange={(e) => {
            setOffset(0);
            setIp(e.target.value);
          }}
          placeholder={t('events.filterIp')}
          className="soc-input"
        />
        <input
          value={hostname}
          onChange={(e) => {
            setOffset(0);
            setHostname(e.target.value);
          }}
          placeholder={t('events.filterHost')}
          className="soc-input"
        />
        <select
          value={sourceId}
          onChange={(e) => {
            setOffset(0);
            setSourceId(e.target.value);
          }}
          className="soc-select"
        >
          <option value="">{t('events.allSourceInstances')}</option>
          {sources.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} ({s.type})
            </option>
          ))}
        </select>

        <select
          value={sourceType}
          onChange={(e) => {
            setOffset(0);
            setSourceType(e.target.value);
          }}
          className="soc-select"
        >
          <option value="">{t('events.allSources')}</option>
          {['zeek', 'suricata', 'wazuh', 'firewall', 'syslog', 'webhook', 'splunk'].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setOffset(0);
            setSeverity(e.target.value);
          }}
          className="soc-select"
        >
          <option value="">{t('events.allSeverities')}</option>
          {['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <input
          type="datetime-local"
          value={start}
          onChange={(e) => {
            setOffset(0);
            setStart(e.target.value);
          }}
          aria-label="Start"
          className="soc-input text-xs"
        />
        <input
          type="datetime-local"
          value={end}
          onChange={(e) => {
            setOffset(0);
            setEnd(e.target.value);
          }}
          aria-label="End"
          className="soc-input text-xs"
        />
      </div>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}

      <article className="soc-card p-5">
        <div className="mb-3 flex items-center justify-between text-xs text-[var(--text-muted)]">
          <span>
            {total} {t('events.matching')}
          </span>
          <div className="flex items-center gap-2">
            <span>
              {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)}
            </span>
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
              <thead className="text-xs text-[var(--text-muted)]">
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
                  <tr key={ev.id} className="border-t border-[var(--border-subtle)] hover:bg-[var(--surface-hover)]">
                    <td className="whitespace-nowrap p-2 font-mono text-xs">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '—'}
                    </td>
                    <td className="p-2">
                      <Badge>{ev.source_type}</Badge>
                    </td>
                    <td className="p-2 text-xs">{ev.event_type}</td>
                    <td className="p-2">
                      <Badge variant={sevVariant(ev.severity)}>{ev.severity}</Badge>
                    </td>
                    <td className="p-2 font-mono text-xs">
                      {ev.source_ip ?? '—'}
                      {ev.source_port != null ? `:${ev.source_port}` : ''}
                    </td>
                    <td className="p-2 font-mono text-xs">
                      {ev.destination_ip ?? '—'}
                      {ev.destination_port != null ? `:${ev.destination_port}` : ''}
                    </td>
                    <td className="max-w-xs truncate p-2 text-xs text-[var(--text-secondary)]">{ev.description ?? '—'}</td>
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
          <p className="py-8 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
        )}
      </article>

      <Modal
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={`${t('events.detailTitle')} · ${selected?.id ?? ''}`}
        subtitle={selected ? `${selected.source_type} / ${selected.event_type} · ${selected.protocol ?? '—'}` : ''}
        maxWidth="max-w-4xl"
      >
        {selected && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-2 text-xs">
                <Badge variant={sevVariant(selected.severity)}>{selected.severity}</Badge>
                {selected.hostname && <Badge variant="info">{selected.hostname}</Badge>}
                <span className="font-mono text-[var(--text-muted)]">fp: {selected.fingerprint.slice(0, 16)}...</span>
              </div>
              {selected.source_ip && (
                <Button size="sm" variant="outline" onClick={() => void huntIp(selected.source_ip!)}>
                  <Crosshair className="mr-1.5 h-3.5 w-3.5" />
                  {t('events.huntIp')} ({selected.source_ip})
                </Button>
              )}
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase text-[var(--text-muted)]">{t('events.normalizedFields')}</h3>
                <pre className="soc-code max-h-72 overflow-auto p-3">{JSON.stringify(selected.normalized_fields, null, 2)}</pre>
              </div>
              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase text-[var(--text-muted)]">{t('events.rawEvent')}</h3>
                <pre className="soc-code max-h-72 overflow-auto p-3">
                  {typeof selected.raw_event === 'string' ? selected.raw_event : JSON.stringify(selected.raw_event, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </Modal>
    </section>
  );
}
