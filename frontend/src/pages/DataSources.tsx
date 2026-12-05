import { useCallback, useEffect, useState } from 'react';
import { Database, Play, Plus, RefreshCw, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { FileImportRecord, SourceRecord } from '@/types';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

export function DataSources() {
  const { t } = useTranslation();
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [imports, setImports] = useState<FileImportRecord[]>([]);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const [name, setName] = useState('');
  const [type, setType] = useState<'wazuh' | 'splunk' | 'syslog' | 'webhook' | 'file_import'>('syslog');
  const [host, setHost] = useState('127.0.0.1');
  const [port, setPort] = useState('5514');
  const [protocol, setProtocol] = useState('udp');
  const [url, setUrl] = useState('');
  const [secretEnv, setSecretEnv] = useState('THREATHUNT_WEBHOOK_TEST_SECRET');
  const [splunkQuery, setSplunkQuery] = useState('search index=*');

  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadSourceId, setUploadSourceId] = useState('');

  const load = useCallback(async () => {
    try {
      const [sRes, iRes] = await Promise.all([api.getSources(), api.getImports(15)]);
      setSources(sRes.items);
      setImports(iRes.items);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const tId = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    setBusy(true);
    try {
      let config: Record<string, unknown> = {};
      if (type === 'syslog') {
        config = { protocol, host, port: Number(port) || 5514 };
      } else if (type === 'webhook') {
        config = { webhook_secret_env: secretEnv };
      } else if (type === 'wazuh') {
        config = { url, user_env: 'SIEM_USER', password_env: 'SIEM_PASSWORD' };
      } else if (type === 'splunk') {
        config = { base_url: url, token_env: secretEnv, query: splunkQuery };
      }
      await api.createSource({ name, type, config, enabled: true });
      setName('');
      setMessage(t('sources.created'));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async () => {
    if (!uploadFile) return;
    setError('');
    setMessage('');
    setBusy(true);
    try {
      const res = await api.ingestFile(uploadFile, uploadSourceId || undefined);
      setMessage(`${uploadFile.name}: ${res.inserted} ${t('sources.inserted')}, ${res.duplicates} ${t('sources.duplicates')}`);
      setUploadFile(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const statusBadge = (status: string) => {
    if (status === 'healthy') return 'success';
    if (status === 'error') return 'critical';
    if (status === 'degraded') return 'medium';
    return 'default';
  };

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">{t('sources.title')}</h1>
          <p className="mt-1 text-sm text-gray-500">{t('sources.subtitle')}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()}>
          <RefreshCw className="mr-2 h-4 w-4" />
          {t('common.retry')}
        </Button>
      </header>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}
      {message && <p className="rounded-lg bg-konan-lime/10 p-3 text-sm text-green-700 dark:text-konan-lime">{message}</p>}

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={handleCreate} className="glass-card space-y-4 p-5">
          <div className="flex items-center gap-2 font-semibold">
            <Plus className="h-4 w-4 text-konan-purple" />
            <h2>{t('sources.addTitle')}</h2>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('sources.namePlaceholder')}
              className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
            />
            <select
              value={type}
              onChange={(e) => setType(e.target.value as typeof type)}
              className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
            >
              <option value="syslog">Syslog (UDP/TCP)</option>
              <option value="webhook">Webhook (HMAC-SHA256)</option>
              <option value="wazuh">Wazuh Indexer</option>
              <option value="splunk">Splunk</option>
              <option value="file_import">File Import</option>
            </select>
          </div>

          {type === 'syslog' && (
            <div className="grid gap-3 sm:grid-cols-3">
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
              >
                <option value="udp">UDP</option>
                <option value="tcp">TCP</option>
              </select>
              <input
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="127.0.0.1"
                className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
              />
              <input
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="5514"
                className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
              />
            </div>
          )}

          {(type === 'wazuh' || type === 'splunk') && (
            <div className="space-y-2">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={type === 'wazuh' ? 'https://wazuh-indexer:9200' : 'https://splunk:8089'}
                className="w-full rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
              />
              {type === 'splunk' && (
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    value={secretEnv}
                    onChange={(e) => setSecretEnv(e.target.value)}
                    placeholder="SPLUNK_TOKEN"
                    className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
                  />
                  <input
                    value={splunkQuery}
                    onChange={(e) => setSplunkQuery(e.target.value)}
                    placeholder="search index=*"
                    className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
                  />
                </div>
              )}
            </div>
          )}

          {type === 'webhook' && (
            <input
              value={secretEnv}
              onChange={(e) => setSecretEnv(e.target.value)}
              placeholder="THREATHUNT_WEBHOOK_TEST_SECRET"
              className="w-full rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
            />
          )}

          <Button type="submit" disabled={busy || !name.trim()} isLoading={busy}>
            {t('sources.createButton')}
          </Button>
        </form>

        <div className="glass-card space-y-4 p-5">
          <div className="flex items-center gap-2 font-semibold">
            <Upload className="h-4 w-4 text-konan-purple" />
            <h2>{t('sources.ingestTitle')}</h2>
          </div>
          <p className="text-xs text-gray-500">{t('sources.ingestSubtitle')}</p>
          <input
            type="file"
            onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
            className="block w-full text-sm text-gray-500 file:mr-4 file:rounded-lg file:border-0 file:bg-konan-purple/10 file:px-4 file:py-2 file:text-sm file:font-semibold file:text-konan-purple"
          />
          <select
            value={uploadSourceId}
            onChange={(e) => setUploadSourceId(e.target.value)}
            className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
          >
            <option value="">{t('sources.autoSource')}</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.type})
              </option>
            ))}
          </select>
          <Button disabled={!uploadFile || busy} isLoading={busy} onClick={() => void handleUpload()}>
            {t('sources.ingestButton')}
          </Button>
        </div>
      </div>

      <article className="glass-card p-5">
        <div className="mb-4 flex items-center gap-2 font-semibold">
          <Database className="h-4 w-4 text-konan-purple" />
          <h2>{t('sources.configured')} ({sources.length})</h2>
        </div>
        {sources.length ? (
          <div className="divide-y divide-gray-100 dark:divide-gray-800">
            {sources.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center justify-between gap-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{s.name}</span>
                    <Badge>{s.type}</Badge>
                    <Badge variant={statusBadge(s.status)}>{s.status}</Badge>
                    {!s.enabled && <Badge>disabled</Badge>}
                  </div>
                  <p className="mt-1 font-mono text-xs text-gray-500">ID: {s.id}</p>
                  {s.last_error && <p className="mt-1 text-xs text-konan-red">{s.last_error}</p>}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      setError('');
                      setMessage('');
                      try {
                        await api.testSource(s.id);
                        setMessage(`${s.name}: OK`);
                        await load();
                      } catch (err) {
                        setError(err instanceof Error ? err.message : String(err));
                        await load();
                      }
                    }}
                  >
                    <ShieldCheck className="mr-1 h-3.5 w-3.5" />
                    {t('sources.test')}
                  </Button>
                  {(s.type === 'wazuh' || s.type === 'splunk') && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        setError('');
                        setMessage('');
                        try {
                          const r = await api.collectSource(s.id);
                          setMessage(`${s.name}: ${String(r.inserted ?? 0)} ${t('sources.inserted')}`);
                          await load();
                        } catch (err) {
                          setError(err instanceof Error ? err.message : String(err));
                          await load();
                        }
                      }}
                    >
                      <Play className="mr-1 h-3.5 w-3.5" />
                      {t('sources.collect')}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      await api.updateSource(s.id, { enabled: !s.enabled });
                      await load();
                    }}
                  >
                    {s.enabled ? t('sources.disable') : t('sources.enable')}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      await api.deleteSource(s.id);
                      await load();
                    }}
                  >
                    <Trash2 className="h-4 w-4 text-konan-red" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-gray-500">{t('common.no_data')}</p>
        )}
      </article>

      <article className="glass-card p-5">
        <h2 className="mb-3 font-semibold">{t('sources.recentImports')}</h2>
        {imports.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-gray-500">
                <tr>
                  <th className="p-2">{t('sources.file')}</th>
                  <th className="p-2">{t('sources.format')}</th>
                  <th className="p-2">{t('sources.status')}</th>
                  <th className="p-2">{t('sources.events')}</th>
                </tr>
              </thead>
              <tbody>
                {imports.map((imp) => (
                  <tr key={imp.id} className="border-t border-gray-100 dark:border-gray-800">
                    <td className="p-2 font-mono text-xs">{imp.filename}</td>
                    <td className="p-2">{imp.detected_format ?? '—'}</td>
                    <td className="p-2">
                      <Badge variant={imp.status === 'parsed' ? 'success' : imp.status === 'failed' ? 'critical' : 'default'}>
                        {imp.status}
                      </Badge>
                    </td>
                    <td className="p-2">{imp.events_new} / {imp.events_total}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-gray-500">{t('common.no_data')}</p>
        )}
      </article>
    </section>
  );
}
