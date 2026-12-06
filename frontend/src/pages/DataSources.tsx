import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Edit3,
  HelpCircle,
  History,
  Info,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { CollectionRunRecord, FileImportRecord, SourceRecord } from '@/types';
import { INTEGRATION_CATALOG, getGuide, type SourceKind } from '@/components/sources/sourceCatalog';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { Modal } from '@/components/ui/Modal';

export function DataSources() {
  const { t } = useTranslation();
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [imports, setImports] = useState<FileImportRecord[]>([]);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  // Selected integration guide & create/edit modal
  const [selectedKind, setSelectedKind] = useState<SourceKind>('wazuh');
  const [guideKind, setGuideKind] = useState<SourceKind | null>(null);
  const [editingSource, setEditingSource] = useState<SourceRecord | null>(null);
  const [runsModalSource, setRunsModalSource] = useState<SourceRecord | null>(null);
  const [runs, setRuns] = useState<CollectionRunRecord[]>([]);

  // Form fields (exact backend schemas per connector)
  const [name, setName] = useState('');
  const [enabled, setEnabled] = useState(true);
  // Wazuh
  const [wazuhUrl, setWazuhUrl] = useState('');
  const [wazuhUserEnv, setWazuhUserEnv] = useState('SIEM_USER');
  const [wazuhPasswordEnv, setWazuhPasswordEnv] = useState('SIEM_PASSWORD');
  const [wazuhIndex, setWazuhIndex] = useState('wazuh-alerts-*');
  const [wazuhVerifyTls, setWazuhVerifyTls] = useState(true);
  const [wazuhTimeout, setWazuhTimeout] = useState('15');
  // Splunk
  const [splunkUrl, setSplunkUrl] = useState('');
  const [splunkTokenEnv, setSplunkTokenEnv] = useState('SPLUNK_TOKEN');
  const [splunkQuery, setSplunkQuery] = useState('search index=*');
  const [splunkEarliest, setSplunkEarliest] = useState('-24h');
  const [splunkLimit, setSplunkLimit] = useState('500');
  const [splunkVerifySsl, setSplunkVerifySsl] = useState(true);
  // Syslog
  const [syslogProtocol, setSyslogProtocol] = useState<'udp' | 'tcp'>('udp');
  const [syslogHost, setSyslogHost] = useState('127.0.0.1');
  const [syslogPort, setSyslogPort] = useState('5514');
  // Webhook
  const [webhookSecretEnv, setWebhookSecretEnv] = useState('THREATHUNT_WEBHOOK_TEST_SECRET');
  const [webhookTokenEnv, setWebhookTokenEnv] = useState('');
  const [webhookEventType, setWebhookEventType] = useState('webhook_event');

  // File ingestion
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadSourceId, setUploadSourceId] = useState('');
  const [fieldMappingJson, setFieldMappingJson] = useState('');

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
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const populateFormFromSource = (src: SourceRecord) => {
    const cfg = src.config ?? {};
    setEditingSource(src);
    setSelectedKind((src.type as SourceKind) || 'file_import');
    setName(src.name);
    setEnabled(src.enabled);
    setWazuhUrl(String(cfg.url ?? ''));
    setWazuhUserEnv(String(cfg.user_env ?? 'SIEM_USER'));
    setWazuhPasswordEnv(String(cfg.password_env ?? 'SIEM_PASSWORD'));
    setWazuhIndex(String(cfg.index ?? 'wazuh-alerts-*'));
    setWazuhVerifyTls(cfg.verify_tls !== false);
    setWazuhTimeout(String(cfg.timeout ?? 15));

    setSplunkUrl(String(cfg.base_url ?? cfg.url ?? ''));
    setSplunkTokenEnv(String(cfg.token_env ?? 'SPLUNK_TOKEN'));
    setSplunkQuery(String(cfg.query ?? 'search index=*'));
    setSplunkEarliest(String(cfg.earliest_time ?? '-24h'));
    setSplunkLimit(String(cfg.limit ?? 500));
    setSplunkVerifySsl(cfg.verify_ssl !== false);

    setSyslogProtocol((cfg.protocol === 'tcp' ? 'tcp' : 'udp'));
    setSyslogHost(String(cfg.host ?? '127.0.0.1'));
    setSyslogPort(String(cfg.port ?? 5514));

    setWebhookSecretEnv(String(cfg.webhook_secret_env ?? 'THREATHUNT_WEBHOOK_TEST_SECRET'));
    setWebhookTokenEnv(String(cfg.webhook_token_env ?? ''));
    setWebhookEventType(String(cfg.event_type ?? 'webhook_event'));
  };

  const resetFormForKind = (kind: SourceKind) => {
    setEditingSource(null);
    setSelectedKind(kind);
    setName('');
    setEnabled(true);
  };

  const buildConfigPayload = (kind: SourceKind): Record<string, unknown> => {
    if (kind === 'wazuh') {
      return {
        ...(wazuhUrl.trim() ? { url: wazuhUrl.trim() } : {}),
        user_env: wazuhUserEnv.trim() || 'SIEM_USER',
        password_env: wazuhPasswordEnv.trim() || 'SIEM_PASSWORD',
        index: wazuhIndex.trim() || 'wazuh-alerts-*',
        verify_tls: wazuhVerifyTls,
        timeout: Number(wazuhTimeout) || 15,
      };
    }
    if (kind === 'splunk') {
      return {
        base_url: splunkUrl.trim(),
        token_env: splunkTokenEnv.trim() || 'SPLUNK_TOKEN',
        query: splunkQuery.trim() || 'search index=*',
        earliest_time: splunkEarliest.trim() || '-24h',
        limit: Number(splunkLimit) || 500,
        verify_ssl: splunkVerifySsl,
      };
    }
    if (kind === 'syslog') {
      return {
        protocol: syslogProtocol,
        host: syslogHost.trim() || '127.0.0.1',
        port: Number(syslogPort) || 5514,
      };
    }
    if (kind === 'webhook') {
      return {
        webhook_secret_env: webhookSecretEnv.trim(),
        ...(webhookTokenEnv.trim() ? { webhook_token_env: webhookTokenEnv.trim() } : {}),
        event_type: webhookEventType.trim() || 'webhook_event',
      };
    }
    return {};
  };

  const handleSubmitSource = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    setBusy(true);
    try {
      const config = buildConfigPayload(selectedKind);
      if (editingSource) {
        await api.updateSource(editingSource.id, { name: name.trim(), config, enabled });
        setMessage(`${name.trim()}: ${t('sources.updated')}`);
        setEditingSource(null);
      } else {
        await api.createSource({ name: name.trim(), type: selectedKind, config, enabled });
        setMessage(`${name.trim()}: ${t('sources.created')}`);
      }
      setName('');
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
      const res = await api.ingestFile(uploadFile, uploadSourceId || undefined, fieldMappingJson);
      setMessage(
        `${uploadFile.name} (${res.detected_format ?? 'auto'}): ${res.inserted} ${t('sources.inserted')}, ${res.duplicates} ${t('sources.duplicates')}`
      );
      setUploadFile(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const openRuns = async (src: SourceRecord) => {
    setRunsModalSource(src);
    try {
      const res = await api.getSourceRuns(src.id, 20);
      setRuns(res.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const statusBadge = (status: string): BadgeVariant => {
    if (status === 'healthy') return 'success';
    if (status === 'error') return 'critical';
    if (status === 'degraded') return 'medium';
    return 'default';
  };

  const activeGuide = getGuide(selectedKind);
  const ActiveIcon = activeGuide.icon;

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('sources.title')}</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">{t('sources.subtitle')}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()}>
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
          {t('common.retry')}
        </Button>
      </header>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}
      {message && <p className="rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300">{message}</p>}

      {/* Integration Selector Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {INTEGRATION_CATALOG.map((item) => {
          const Icon = item.icon;
          const isSelected = selectedKind === item.type;
          const configuredCount = sources.filter((s) => s.type === item.type).length;
          return (
            <button
              key={item.type}
              type="button"
              onClick={() => resetFormForKind(item.type)}
              className={`soc-card flex flex-col justify-between p-4 text-left transition-all ${
                isSelected ? 'ring-2 ring-konan-purple border-konan-purple' : 'hover:border-konan-purple/40'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <span className={`rounded-xl p-2.5 ${item.accentClass}`}>
                  <Icon className="h-5 w-5" />
                </span>
                {configuredCount > 0 && <Badge variant="info">{configuredCount}</Badge>}
              </div>
              <div className="mt-3">
                <p className="font-semibold text-sm text-[var(--text-primary)]">{t(item.titleKey)}</p>
                <p className="mt-1 text-xs text-[var(--text-muted)]">{t(item.taglineKey)}</p>
              </div>
            </button>
          );
        })}
      </div>

      {/* Main Two-Column Area: Integration Guide + Schema-Accurate Form / File Upload */}
      <div className="grid gap-6 lg:grid-cols-5">
        {/* Explanatory Guide Card */}
        <Card
          className="lg:col-span-2"
          title={t(activeGuide.titleKey)}
          subtitle={t('sources.guideSubtitle')}
          action={
            <Button size="sm" variant="ghost" onClick={() => setGuideKind(activeGuide.type)}>
              <HelpCircle className="mr-1 h-4 w-4 text-konan-purple" />
              {t('sources.fullGuide')}
            </Button>
          }
        >
          <div className="space-y-4 text-xs leading-relaxed">
            <div className="flex items-center gap-3 rounded-lg bg-[var(--surface-subtle)] p-3">
              <span className={`rounded-lg p-2 ${activeGuide.accentClass}`}>
                <ActiveIcon className="h-5 w-5" />
              </span>
              <p className="font-medium text-[var(--text-primary)]">{t(activeGuide.taglineKey)}</p>
            </div>
            <div>
              <p className="font-semibold text-[var(--text-primary)]">{t('sources.qWhatIsIt')}</p>
              <p className="mt-0.5 text-[var(--text-secondary)]">{t(activeGuide.whatIsItKey)}</p>
            </div>
            <div>
              <p className="font-semibold text-[var(--text-primary)]">{t('sources.qWhyConnect')}</p>
              <p className="mt-0.5 text-[var(--text-secondary)]">{t(activeGuide.whyConnectKey)}</p>
            </div>
            <div>
              <p className="font-semibold text-[var(--text-primary)]">{t('sources.qDataReceived')}</p>
              <p className="mt-0.5 text-[var(--text-secondary)]">{t(activeGuide.dataReceivedKey)}</p>
            </div>
            <div>
              <p className="font-semibold text-[var(--text-primary)]">{t('sources.qRequirements')}</p>
              <p className="mt-0.5 text-[var(--text-secondary)]">{t(activeGuide.requirementsSummaryKey)}</p>
            </div>
            <div className="rounded-lg border border-sky-200 bg-sky-50/70 p-3 dark:border-sky-900/60 dark:bg-sky-950/30">
              <p className="flex items-center gap-1.5 font-semibold text-sky-800 dark:text-sky-300">
                <Info className="h-3.5 w-3.5" /> {t('sources.envSecretNoticeTitle')}
              </p>
              <p className="mt-1 text-sky-700 dark:text-sky-300/90">{t('sources.envSecretNoticeBody')}</p>
            </div>
          </div>
        </Card>

        {/* Right Side: Connector Config Form OR File Ingestion */}
        <div className="lg:col-span-3 space-y-6">
          {selectedKind === 'file_import' ? (
            <Card title={t('sources.ingestTitle')} subtitle={t('sources.ingestSubtitle')}>
              <div className="space-y-4">
                <div>
                  <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                    {t('sources.file')} <span className="text-red-500">*</span>
                  </label>
                  <input
                    type="file"
                    onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                    className="block w-full text-sm text-[var(--text-muted)] file:mr-4 file:rounded-lg file:border-0 file:bg-konan-purple/10 file:px-4 file:py-2 file:text-xs file:font-semibold file:text-konan-purple hover:file:bg-konan-purple/20"
                  />
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">{t('sources.fileFormatsHint')}</p>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                    {t('sources.targetSourceOptional')}
                  </label>
                  <select
                    value={uploadSourceId}
                    onChange={(e) => setUploadSourceId(e.target.value)}
                    className="soc-select w-full"
                  >
                    <option value="">{t('sources.autoSource')}</option>
                    {sources.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.type})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                    {t('sources.fieldMappingLabel')}
                  </label>
                  <textarea
                    rows={2}
                    value={fieldMappingJson}
                    onChange={(e) => setFieldMappingJson(e.target.value)}
                    placeholder='{"source_ip": "client_ip", "destination_ip": "server_ip"}'
                    className="soc-input w-full font-mono text-xs"
                  />
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">{t('sources.fieldMappingHint')}</p>
                </div>

                <Button disabled={!uploadFile || busy} isLoading={busy} onClick={() => void handleUpload()}>
                  <Upload className="mr-1.5 h-4 w-4" />
                  {t('sources.ingestButton')}
                </Button>
              </div>
            </Card>
          ) : (
            <Card
              title={editingSource ? `${t('sources.editTitle')}: ${editingSource.name}` : `${t('sources.addTitle')} (${selectedKind})`}
              subtitle={t(activeGuide.whereToGetKey)}
              action={
                editingSource && (
                  <Button size="sm" variant="ghost" onClick={() => resetFormForKind(selectedKind)}>
                    {t('sources.cancelEdit')}
                  </Button>
                )
              }
            >
              <form onSubmit={handleSubmitSource} className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="sm:col-span-2">
                    <span className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                      {t('sources.sourceName')} <span className="text-red-500">*</span>
                    </span>
                    <input
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={t('sources.namePlaceholder')}
                      className="soc-input w-full"
                    />
                  </label>
                  <label className="flex items-center gap-2 self-end rounded-lg border border-[var(--border-subtle)] px-3 py-2 text-xs font-medium">
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={(e) => setEnabled(e.target.checked)}
                      className="rounded text-konan-purple"
                    />
                    {t('sources.enabledLabel')}
                  </label>
                </div>

                {selectedKind === 'wazuh' && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t('sources.fields.wazuhUrl')} hint="e.g. https://wazuh-indexer:9200 (or SIEM_URL in .env)">
                      <input value={wazuhUrl} onChange={(e) => setWazuhUrl(e.target.value)} placeholder="https://192.168.1.10:9200" className="soc-input w-full" />
                    </Field>
                    <Field label={t('sources.fields.wazuhIndex')} hint="Default: wazuh-alerts-*">
                      <input value={wazuhIndex} onChange={(e) => setWazuhIndex(e.target.value)} placeholder="wazuh-alerts-*" className="soc-input w-full" />
                    </Field>
                    <Field label={t('sources.fields.userEnv')} hint={t('sources.envVarHint')} required>
                      <input required value={wazuhUserEnv} onChange={(e) => setWazuhUserEnv(e.target.value)} placeholder="SIEM_USER" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.passwordEnv')} hint={t('sources.envVarHint')} required>
                      <input required value={wazuhPasswordEnv} onChange={(e) => setWazuhPasswordEnv(e.target.value)} placeholder="SIEM_PASSWORD" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.timeout')} hint="Seconds (default 15)">
                      <input type="number" min={1} value={wazuhTimeout} onChange={(e) => setWazuhTimeout(e.target.value)} className="soc-input w-full" />
                    </Field>
                    <label className="flex items-center gap-2 self-end pb-2 text-xs font-medium">
                      <input type="checkbox" checked={wazuhVerifyTls} onChange={(e) => setWazuhVerifyTls(e.target.checked)} />
                      {t('sources.fields.verifyTls')}
                    </label>
                  </div>
                )}

                {selectedKind === 'splunk' && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t('sources.fields.splunkUrl')} hint="e.g. https://splunk.local:8089" required>
                      <input required value={splunkUrl} onChange={(e) => setSplunkUrl(e.target.value)} placeholder="https://splunk:8089" className="soc-input w-full" />
                    </Field>
                    <Field label={t('sources.fields.tokenEnv')} hint={t('sources.envVarHint')} required>
                      <input required value={splunkTokenEnv} onChange={(e) => setSplunkTokenEnv(e.target.value)} placeholder="SPLUNK_TOKEN" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.splunkQuery')} hint="SPL search query">
                      <input value={splunkQuery} onChange={(e) => setSplunkQuery(e.target.value)} placeholder="search index=*" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <div className="grid grid-cols-2 gap-2">
                      <Field label={t('sources.fields.earliestTime')} hint="-24h, -1h...">
                        <input value={splunkEarliest} onChange={(e) => setSplunkEarliest(e.target.value)} className="soc-input w-full" />
                      </Field>
                      <Field label={t('sources.fields.limit')} hint="1..10000">
                        <input type="number" min={1} max={10000} value={splunkLimit} onChange={(e) => setSplunkLimit(e.target.value)} className="soc-input w-full" />
                      </Field>
                    </div>
                    <label className="flex items-center gap-2 text-xs font-medium">
                      <input type="checkbox" checked={splunkVerifySsl} onChange={(e) => setSplunkVerifySsl(e.target.checked)} />
                      {t('sources.fields.verifyTls')}
                    </label>
                  </div>
                )}

                {selectedKind === 'syslog' && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field label={t('sources.fields.protocol')} required>
                      <select value={syslogProtocol} onChange={(e) => setSyslogProtocol(e.target.value as 'udp' | 'tcp')} className="soc-select w-full">
                        <option value="udp">UDP</option>
                        <option value="tcp">TCP</option>
                      </select>
                    </Field>
                    <Field label={t('sources.fields.bindHost')} hint="127.0.0.1 or 0.0.0.0" required>
                      <input required value={syslogHost} onChange={(e) => setSyslogHost(e.target.value)} className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.port')} hint="1..65535 (unprivileged >=1024)" required>
                      <input required type="number" min={1} max={65535} value={syslogPort} onChange={(e) => setSyslogPort(e.target.value)} className="soc-input w-full font-mono text-xs" />
                    </Field>
                  </div>
                )}

                {selectedKind === 'webhook' && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t('sources.fields.webhookSecretEnv')} hint={t('sources.fields.webhookSecretHint')} required>
                      <input required value={webhookSecretEnv} onChange={(e) => setWebhookSecretEnv(e.target.value)} placeholder="THREATHUNT_WEBHOOK_TEST_SECRET" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.webhookTokenEnv')} hint={t('sources.fields.webhookTokenHint')}>
                      <input value={webhookTokenEnv} onChange={(e) => setWebhookTokenEnv(e.target.value)} placeholder="WEBHOOK_BEARER_ENV" className="soc-input w-full font-mono text-xs" />
                    </Field>
                    <Field label={t('sources.fields.defaultEventType')} hint="Default: webhook_event">
                      <input value={webhookEventType} onChange={(e) => setWebhookEventType(e.target.value)} className="soc-input w-full" />
                    </Field>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-2">
                  <Button type="submit" disabled={busy || !name.trim()} isLoading={busy}>
                    {editingSource ? (
                      <>
                        <CheckCircle2 className="mr-1.5 h-4 w-4" />
                        {t('sources.saveButton')}
                      </>
                    ) : (
                      <>
                        <Plus className="mr-1.5 h-4 w-4" />
                        {t('sources.createButton')}
                      </>
                    )}
                  </Button>
                </div>
              </form>
            </Card>
          )}
        </div>
      </div>

      {/* Configured Sources List */}
      <Card title={`${t('sources.configured')} (${sources.length})`} subtitle={t('sources.configuredSubtitle')}>
        {sources.length ? (
          <div className="divide-y divide-[var(--border-subtle)]">
            {sources.map((s) => {
              const g = getGuide(s.type);
              const Icon = g.icon;
              const webhookPath = `/api/ingestion/webhooks/${s.id}`;
              return (
                <div key={s.id} className="flex flex-wrap items-center justify-between gap-4 py-3.5">
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <span className={`mt-0.5 rounded-lg p-2 ${g.accentClass}`}>
                      <Icon className="h-4 w-4" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">{s.name}</span>
                        <Badge>{s.type}</Badge>
                        <Badge variant={statusBadge(s.status)}>{s.status}</Badge>
                        {!s.enabled && <Badge>disabled</Badge>}
                      </div>
                      <p className="mt-1 font-mono text-xs text-[var(--text-muted)]">
                        ID: {s.id}
                        {s.last_success_at && ` · ${t('sources.lastSuccess')}: ${new Date(s.last_success_at).toLocaleString()}`}
                      </p>
                      {s.type === 'webhook' && (
                        <div className="mt-1 flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                          <code className="rounded bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[11px]">
                            POST {webhookPath}
                          </code>
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard?.writeText(webhookPath);
                              setMessage(`Copied ${webhookPath}`);
                            }}
                            className="text-konan-purple hover:underline inline-flex items-center gap-1"
                          >
                            <Copy className="h-3 w-3" /> {t('sources.copyEndpoint')}
                          </button>
                        </div>
                      )}
                      {s.last_error && <p className="mt-1 text-xs text-red-600 dark:text-red-400">{s.last_error}</p>}
                    </div>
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
                          setMessage(`${s.name}: ${t('sources.testOk')}`);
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
                    <Button size="sm" variant="ghost" onClick={() => void openRuns(s)} title={t('sources.runsHistory')}>
                      <History className="h-4 w-4" />
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => populateFormFromSource(s)} title={t('sources.editTitle')}>
                      <Edit3 className="h-4 w-4" />
                    </Button>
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
                      <Trash2 className="h-4 w-4 text-red-500" />
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
        )}
      </Card>

      {/* Recent File Imports */}
      <Card title={t('sources.recentImports')}>
        {imports.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-[var(--text-muted)]">
                <tr>
                  <th className="p-2">{t('sources.file')}</th>
                  <th className="p-2">{t('sources.format')}</th>
                  <th className="p-2">{t('sources.status')}</th>
                  <th className="p-2">{t('sources.events')}</th>
                </tr>
              </thead>
              <tbody>
                {imports.map((imp) => (
                  <tr key={imp.id} className="border-t border-[var(--border-subtle)]">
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
          <p className="py-4 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
        )}
      </Card>

      {/* Full Integration Guide Modal */}
      <Modal
        open={guideKind !== null}
        onClose={() => setGuideKind(null)}
        title={guideKind ? t(getGuide(guideKind).titleKey) : ''}
        subtitle={guideKind ? t(getGuide(guideKind).taglineKey) : ''}
      >
        {guideKind && (
          <div className="space-y-4 text-sm">
            <div>
              <h3 className="font-semibold">{t('sources.qWhatIsIt')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).whatIsItKey)}</p>
            </div>
            <div>
              <h3 className="font-semibold">{t('sources.qWhyConnect')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).whyConnectKey)}</p>
            </div>
            <div>
              <h3 className="font-semibold">{t('sources.qDataReceived')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).dataReceivedKey)}</p>
            </div>
            <div>
              <h3 className="font-semibold">{t('sources.qRequirements')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).requirementsSummaryKey)}</p>
            </div>
            <div>
              <h3 className="font-semibold">{t('sources.qWhereToGet')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).whereToGetKey)}</p>
            </div>
            <div>
              <h3 className="font-semibold">{t('sources.qHowToTest')}</h3>
              <p className="mt-1 text-[var(--text-secondary)]">{t(getGuide(guideKind).howToTestKey)}</p>
            </div>
          </div>
        )}
      </Modal>

      {/* Collection Runs Modal */}
      <Modal
        open={runsModalSource !== null}
        onClose={() => setRunsModalSource(null)}
        title={`${t('sources.runsHistory')} · ${runsModalSource?.name ?? ''}`}
        subtitle={runsModalSource?.id}
      >
        {runs.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[var(--text-muted)]">
                <tr>
                  <th className="p-2">Started</th>
                  <th className="p-2">Status</th>
                  <th className="p-2">Fetched</th>
                  <th className="p-2">New</th>
                  <th className="p-2">Dup</th>
                  <th className="p-2">Error</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id} className="border-t border-[var(--border-subtle)]">
                    <td className="p-2 font-mono">{new Date(r.started_at).toLocaleString()}</td>
                    <td className="p-2">
                      <Badge variant={r.status === 'success' ? 'success' : r.status === 'failed' ? 'critical' : 'medium'}>
                        {r.status}
                      </Badge>
                    </td>
                    <td className="p-2">{r.events_fetched}</td>
                    <td className="p-2">{r.events_new}</td>
                    <td className="p-2">{r.events_duplicate}</td>
                    <td className="p-2 text-red-500">{r.error ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="py-6 text-center text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
        )}
      </Modal>
    </section>
  );
}

function Field({
  label,
  hint,
  required,
  children,
}: {
  label: string;
  hint?: string;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
        {label} {required && <span className="text-red-500">*</span>}
      </span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-[var(--text-muted)]">{hint}</span>}
    </label>
  );
}
