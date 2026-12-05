import { useCallback, useEffect, useState } from 'react';
import { ExternalLink, Globe2, Plus, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { LocalIOCEntry } from '@/types';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

export function ThreatIntel() {
  const { t } = useTranslation();
  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [localEntries, setLocalEntries] = useState<LocalIOCEntry[]>([]);
  const [error, setError] = useState('');

  const [iocType, setIocType] = useState<'ip' | 'domain' | 'url' | 'hash'>('ip');
  const [iocValue, setIocValue] = useState('');
  const [verdict, setVerdict] = useState<'malicious' | 'suspicious' | 'benign'>('malicious');
  const [desc, setDesc] = useState('');

  const load = useCallback(async () => {
    try {
      const [obs, loc] = await Promise.all([api.getObservedIocs(), api.getLocalIocs()]);
      setItems(obs.items);
      setLocalEntries(loc.items);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const tId = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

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
      <header>
        <h1 className="text-2xl font-bold">{t('intel.title')}</h1>
        <p className="mt-1 text-sm text-gray-500">{t('intel.subtitle')}</p>
      </header>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}

      <form onSubmit={handleAddLocal} className="glass-card space-y-3 p-5">
        <div className="flex items-center gap-2 font-semibold">
          <Plus className="h-4 w-4 text-konan-purple" />
          <h2>{t('intel.localFeedTitle')}</h2>
        </div>
        <div className="grid gap-3 sm:grid-cols-4">
          <select
            value={iocType}
            onChange={(e) => setIocType(e.target.value as typeof iocType)}
            className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
          >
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
            className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700 sm:col-span-2"
          />
          <select
            value={verdict}
            onChange={(e) => setVerdict(e.target.value as typeof verdict)}
            className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
          >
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
            className="flex-1 rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
          />
          <Button type="submit" disabled={!iocValue.trim()}>
            {t('intel.addButton')}
          </Button>
        </div>
      </form>

      {localEntries.length > 0 && (
        <article className="glass-card divide-y divide-gray-100 p-5 dark:divide-gray-800">
          <h2 className="mb-3 font-semibold">{t('intel.localEntries')} ({localEntries.length})</h2>
          {localEntries.map((entry) => (
            <div key={entry.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
              <div className="min-w-0 flex-1">
                <span className="break-all font-mono">{entry.value}</span>
                <span className="ml-2 text-xs text-gray-500">
                  {entry.type} · {entry.source}
                </span>
                {entry.description && <p className="text-xs text-gray-500">{entry.description}</p>}
              </div>
              <Badge variant={entry.verdict === 'malicious' ? 'critical' : entry.verdict === 'suspicious' ? 'medium' : 'success'}>
                {entry.verdict}
              </Badge>
              {!entry.id.startsWith('file-') && (
                <Button size="sm" variant="ghost" onClick={() => void api.deleteLocalIoc(entry.id).then(load)}>
                  <Trash2 className="h-4 w-4 text-konan-red" />
                </Button>
              )}
            </div>
          ))}
        </article>
      )}

      <div className="glass-card divide-y divide-gray-100 dark:divide-gray-800">
        {items.map((item, i) => (
          <div key={`${String(item.value)}-${i}`} className="flex flex-wrap items-center gap-4 p-4">
            <span className="rounded-lg bg-konan-purple/10 p-2 text-konan-purple">
              <Globe2 className="h-5 w-5" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="break-all font-mono text-sm">{String(item.value ?? '')}</p>
              <p className="mt-1 text-xs text-gray-500">
                {String(item.type ?? 'IOC')} · {String(item.cti_status ?? t('intel.notEnriched'))}
              </p>
            </div>
            <span className="text-sm text-gray-600 dark:text-gray-300">
              {item.cti && typeof item.cti === 'object'
                ? String((item.cti as Record<string, unknown>).verdict ?? '')
                : t('intel.noVerdict')}
            </span>
          </div>
        ))}
        {!items.length && !error && <p className="p-10 text-center text-sm text-gray-500">{t('intel.empty')}</p>}
      </div>

      <a className="inline-flex items-center gap-2 text-sm text-konan-purple" href="https://attack.mitre.org/" target="_blank" rel="noreferrer">
        MITRE ATT&amp;CK <ExternalLink className="h-4 w-4" />
      </a>
    </section>
  );
}
