import { useCallback, useEffect, useMemo, useState } from 'react';
import { ExternalLink, Globe2, Plus, Search, Shield, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { LocalIOCEntry, MitreTechnique } from '@/types';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';

export function ThreatIntel() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<'iocs' | 'local' | 'mitre'>('iocs');
  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [localEntries, setLocalEntries] = useState<LocalIOCEntry[]>([]);
  const [techniques, setTechniques] = useState<MitreTechnique[]>([]);
  const [mitreTotal, setMitreTotal] = useState(0);
  const [error, setError] = useState('');

  // IOC Filters
  const [iocSearch, setIocSearch] = useState('');
  const [iocTypeFilter, setIocTypeFilter] = useState('');

  // Add local IOC form
  const [iocType, setIocType] = useState<'ip' | 'domain' | 'url' | 'hash'>('ip');
  const [iocValue, setIocValue] = useState('');
  const [verdict, setVerdict] = useState<'malicious' | 'suspicious' | 'benign'>('malicious');
  const [desc, setDesc] = useState('');

  // MITRE search
  const [mitreQuery, setMitreQuery] = useState('');
  const [mitreTactic, setMitreTactic] = useState('');

  const load = useCallback(async () => {
    try {
      const [obs, loc, mitre] = await Promise.all([
        api.getObservedIocs(),
        api.getLocalIocs(),
        api.getMitreTechniques({ q: mitreQuery || undefined, tactic: mitreTactic || undefined, limit: 60 }),
      ]);
      setItems(obs.items);
      setLocalEntries(loc.items);
      setTechniques(mitre.items);
      setMitreTotal(mitre.total);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [mitreQuery, mitreTactic]);

  useEffect(() => {
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const filteredIocs = useMemo(() => {
    const q = iocSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (iocTypeFilter && String(item.type ?? '') !== iocTypeFilter) return false;
      if (q && !String(item.value ?? '').toLowerCase().includes(q)) return false;
      return true;
    });
  }, [items, iocSearch, iocTypeFilter]);

  const handleAddLocal = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.addLocalIoc({ type: iocType, value: iocValue, verdict, description: desc });
      setIocValue('');
      setDesc('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('intel.title')}</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t('intel.subtitle')}</p>
        </div>
        <div className="flex gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--surface-card)] p-1">
          {(
            [
              ['iocs', `${t('intel.tabObserved')} (${items.length})`],
              ['local', `${t('intel.tabLocal')} (${localEntries.length})`],
              ['mitre', `MITRE ATT&CK (${mitreTotal})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                tab === key
                  ? 'bg-konan-purple text-white'
                  : 'text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </header>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}

      {tab === 'iocs' && (
        <div className="space-y-4">
          <div className="soc-card flex flex-wrap gap-3 p-4">
            <label className="relative flex-1 min-w-[200px]">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
              <input
                value={iocSearch}
                onChange={(e) => setIocSearch(e.target.value)}
                placeholder={t('intel.searchIoc')}
                className="soc-input w-full pl-9"
              />
            </label>
            <select value={iocTypeFilter} onChange={(e) => setIocTypeFilter(e.target.value)} className="soc-select">
              <option value="">{t('intel.allTypes')}</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="hash">Hash</option>
            </select>
          </div>

          <div className="soc-card divide-y divide-[var(--border-subtle)]">
            {filteredIocs.map((item, i) => {
              const cti = item.cti && typeof item.cti === 'object' ? (item.cti as Record<string, unknown>) : null;
              const v = cti ? String(cti.verdict ?? '') : '';
              return (
                <div key={`${String(item.value)}-${i}`} className="flex flex-wrap items-center gap-4 p-4">
                  <span className="rounded-lg bg-konan-purple/10 p-2 text-konan-purple">
                    <Globe2 className="h-5 w-5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="break-all font-mono text-sm text-[var(--text-primary)]">{String(item.value ?? '')}</p>
                    <p className="mt-1 text-xs text-[var(--text-muted)]">
                      {String(item.type ?? 'IOC')} · {String(item.cti_status ?? t('intel.notEnriched'))}
                      {cti?.owner ? ` · ${String(cti.owner)}` : ''}
                    </p>
                  </div>
                  <Badge variant={v === 'malicious' ? 'critical' : v === 'suspicious' ? 'medium' : 'default'}>
                    {v || t('intel.noVerdict')}
                  </Badge>
                </div>
              );
            })}
            {!filteredIocs.length && !error && (
              <p className="p-10 text-center text-sm text-[var(--text-muted)]">{t('intel.empty')}</p>
            )}
          </div>
        </div>
      )}

      {tab === 'local' && (
        <div className="space-y-4">
          <Card title={t('intel.localFeedTitle')} subtitle={t('intel.localFeedSubtitle')}>
            <form onSubmit={handleAddLocal} className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-4">
                <select value={iocType} onChange={(e) => setIocType(e.target.value as typeof iocType)} className="soc-select">
                  <option value="ip">IP</option>
                  <option value="domain">Domain</option>
                  <option value="url">URL</option>
                  <option value="hash">Hash</option>
                </select>
                <input
                  required
                  value={iocValue}
                  onChange={(e) => setIocValue(e.target.value)}
                  placeholder="203.0.113.42 / evil.test / sha256..."
                  className="soc-input sm:col-span-2"
                />
                <select value={verdict} onChange={(e) => setVerdict(e.target.value as typeof verdict)} className="soc-select">
                  <option value="malicious">malicious</option>
                  <option value="suspicious">suspicious</option>
                  <option value="benign">benign</option>
                </select>
              </div>
              <div className="flex gap-3">
                <input
                  value={desc}
                  onChange={(e) => setDesc(e.target.value)}
                  placeholder={t('intel.descriptionPlaceholder')}
                  className="soc-input flex-1"
                />
                <Button type="submit" disabled={!iocValue.trim()}>
                  <Plus className="mr-1.5 h-4 w-4" />
                  {t('intel.addButton')}
                </Button>
              </div>
            </form>
          </Card>

          <Card title={`${t('intel.localEntries')} (${localEntries.length})`}>
            {localEntries.length ? (
              <div className="divide-y divide-[var(--border-subtle)]">
                {localEntries.map((entry) => (
                  <div key={entry.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                    <div className="min-w-0 flex-1">
                      <span className="break-all font-mono text-[var(--text-primary)]">{entry.value}</span>
                      <span className="ml-2 text-xs text-[var(--text-muted)]">
                        {entry.type} · {entry.source}
                      </span>
                      {entry.description && <p className="text-xs text-[var(--text-muted)]">{entry.description}</p>}
                    </div>
                    <Badge variant={entry.verdict === 'malicious' ? 'critical' : entry.verdict === 'suspicious' ? 'medium' : 'success'}>
                      {entry.verdict}
                    </Badge>
                    {!entry.id.startsWith('file-') && (
                      <Button size="sm" variant="ghost" onClick={() => void api.deleteLocalIoc(entry.id).then(load)}>
                        <Trash2 className="h-4 w-4 text-red-500" />
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
            )}
          </Card>
        </div>
      )}

      {tab === 'mitre' && (
        <div className="space-y-4">
          <div className="soc-card flex flex-wrap gap-3 p-4">
            <label className="relative flex-1 min-w-[200px]">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" />
              <input
                value={mitreQuery}
                onChange={(e) => setMitreQuery(e.target.value)}
                placeholder={t('intel.searchMitre')}
                className="soc-input w-full pl-9"
              />
            </label>
            <select value={mitreTactic} onChange={(e) => setMitreTactic(e.target.value)} className="soc-select">
              <option value="">{t('intel.allTactics')}</option>
              {[
                'reconnaissance',
                'initial-access',
                'execution',
                'persistence',
                'privilege-escalation',
                'defense-evasion',
                'credential-access',
                'discovery',
                'lateral-movement',
                'collection',
                'command-and-control',
                'exfiltration',
              ].map((tac) => (
                <option key={tac} value={tac}>
                  {tac}
                </option>
              ))}
            </select>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {techniques.map((tech) => (
              <article key={tech.technique_id} className="soc-card space-y-2 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <span className="font-mono text-xs font-bold text-konan-purple dark:text-konan-lavender">
                      {tech.technique_id}
                    </span>
                    <h3 className="font-semibold text-[var(--text-primary)]">{tech.name}</h3>
                  </div>
                  {tech.url && (
                    <a href={tech.url} target="_blank" rel="noreferrer" className="text-konan-purple hover:underline">
                      <ExternalLink className="h-4 w-4" />
                    </a>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {tech.tactics.map((tac) => (
                    <Badge key={tac} variant="info">
                      <Shield className="h-3 w-3" /> {tac}
                    </Badge>
                  ))}
                </div>
                <p className="text-xs leading-relaxed text-[var(--text-secondary)]">{tech.description}</p>
              </article>
            ))}
            {!techniques.length && !error && (
              <p className="col-span-2 py-8 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
