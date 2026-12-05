import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { MonitoringStatus, SettingsResponse } from '@/types';
import { useTheme } from '@/hooks/useTheme';
import { changeLanguage } from '@/i18n';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';

const NUMERIC_KEYS = [
  'port_scan_threshold',
  'host_scan_threshold',
  'connection_burst_threshold',
  'failed_conn_ratio',
  'beacon_min_events',
  'beacon_max_cv',
  'dns_min_unique_subdomains',
  'dns_min_entropy',
];

export function Settings() {
  const { t, i18n } = useTranslation();
  const { theme, toggleTheme } = useTheme();
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [monitoring, setMonitoring] = useState<MonitoringStatus | null>(null);
  const [thresholds, setThresholds] = useState<Record<string, string>>({});
  const [retentionDays, setRetentionDays] = useState('30');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const [s, m] = await Promise.all([api.getSettings(), api.getMonitoringStatus()]);
      setSettings(s);
      setMonitoring(m);
      const init: Record<string, string> = {};
      for (const k of NUMERIC_KEYS) {
        if (s.detection.effective[k] !== undefined) {
          init[k] = String(s.detection.effective[k]);
        }
      }
      setThresholds(init);
      if (s.limits.retention_days) setRetentionDays(String(s.limits.retention_days));
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const tId = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(tId);
  }, [load]);

  const saveDetection = async () => {
    setError('');
    setNotice('');
    try {
      const payload: Record<string, number> = {};
      for (const [k, v] of Object.entries(thresholds)) {
        payload[k] = Number(v);
      }
      await api.saveDetectionSettings(payload);
      setNotice(t('settings.saved'));
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const row = (name: string, ok: boolean, note?: string) => (
    <div className="flex items-start justify-between gap-4 border-b border-gray-100 py-3 last:border-0 dark:border-gray-800">
      <span>
        <span className="block font-medium">{name}</span>
        <span className="text-xs text-gray-500">{note}</span>
      </span>
      <span className={`text-xs font-semibold ${ok ? 'text-green-600' : 'text-gray-500'}`}>
        {ok ? t('settings.available') : t('settings.unavailable')}
      </span>
    </div>
  );

  return (
    <section className="max-w-4xl space-y-6">
      <header>
        <h1 className="text-2xl font-bold">{t('settings.title')}</h1>
        <p className="mt-1 text-sm text-gray-500">{t('settings.subtitle')}</p>
      </header>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}
      {notice && <p className="rounded-lg bg-konan-lime/10 p-3 text-sm text-green-700 dark:text-konan-lime">{notice}</p>}

      <div className="glass-card space-y-4 p-5">
        <h2 className="font-semibold">{t('settings.preferences')}</h2>
        <div className="flex items-center justify-between">
          <span>{t('settings.theme')}</span>
          <Button variant="outline" onClick={toggleTheme}>
            {theme === 'dark' ? t('settings.dark') : t('settings.light')}
          </Button>
        </div>
        <div className="flex items-center justify-between">
          <span>{t('settings.language')}</span>
          <select
            value={i18n.language.slice(0, 2)}
            onChange={(e) => changeLanguage(e.target.value)}
            className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 dark:border-gray-700"
          >
            <option value="en">English</option>
            <option value="fr">Français</option>
          </select>
        </div>
      </div>

      <div className="glass-card p-5">
        <h2 className="mb-3 font-semibold">{t('settings.integrations')}</h2>
        {settings ? (
          <>
            {row('Zeek', settings.zeek.installed, settings.zeek.path ?? '')}
            {row('Wazuh', settings.wazuh.configured, settings.wazuh.host ?? '')}
            {row('VirusTotal', settings.cti.virustotal_configured)}
            {row('ThreatFox', Boolean(settings.cti.threatfox_enabled))}
            {row('External LLM', Boolean(settings.llm?.enabled), settings.llm?.model ?? 'Deterministic offline mode')}
            <div className="pt-3 text-sm text-gray-500">
              MITRE ATT&amp;CK · {settings.mitre.techniques_loaded} {t('settings.techniquesLoaded')} · Local IOCs:{' '}
              {settings.cti.local_iocs_count ?? 0}
              <br />
              {t('settings.pcapLimit')}: {settings.limits.max_pcap_mb} MB
            </div>
          </>
        ) : (
          <p className="text-sm text-gray-500">{error || t('common.loading')}</p>
        )}
      </div>

      <div className="glass-card space-y-4 p-5">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-semibold">{t('settings.monitoringTitle')}</h2>
            <p className="text-xs text-gray-500">{t('settings.monitoringSubtitle')}</p>
          </div>
          {monitoring && (
            <Badge variant={monitoring.running ? 'success' : 'default'}>
              {monitoring.running ? 'Running' : 'Stopped'}
            </Badge>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => void api.startMonitoring().then(setMonitoring).catch((e) => setError(e.message))}
          >
            {t('settings.startMonitoring')}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void api.stopMonitoring().then(setMonitoring).catch((e) => setError(e.message))}
          >
            {t('settings.stopMonitoring')}
          </Button>
          <Button
            size="sm"
            onClick={async () => {
              try {
                const res = await api.tickMonitoring();
                setNotice(`Monitoring tick: ${String(res.events_scanned ?? 0)} events scanned, ${String(res.alerts_detected ?? 0)} alerts.`);
                await load();
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              }
            }}
          >
            {t('settings.runTick')}
          </Button>
        </div>
      </div>

      <div className="glass-card space-y-4 p-5">
        <h2 className="font-semibold">{t('settings.detectionTitle')}</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {NUMERIC_KEYS.map((key) => (
            <label key={key} className="block text-xs">
              <span className="mb-1 block font-mono text-gray-500">{key}</span>
              <input
                type="number"
                step="any"
                value={thresholds[key] ?? ''}
                onChange={(e) => setThresholds((prev) => ({ ...prev, [key]: e.target.value }))}
                className="w-full rounded-lg border border-gray-200 bg-transparent px-3 py-1.5 text-sm dark:border-gray-700"
              />
            </label>
          ))}
        </div>
        <div className="flex gap-2">
          <Button size="sm" onClick={() => void saveDetection()}>
            {t('settings.saveDetection')}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void api.resetDetectionSettings().then(() => load())}
          >
            {t('settings.resetDetection')}
          </Button>
        </div>
      </div>

      <div className="glass-card flex flex-wrap items-end gap-3 p-5">
        <label className="text-xs">
          <span className="mb-1 block text-gray-500">{t('settings.retentionDays')}</span>
          <input
            type="number"
            min={1}
            value={retentionDays}
            onChange={(e) => setRetentionDays(e.target.value)}
            className="w-32 rounded-lg border border-gray-200 bg-transparent px-3 py-1.5 text-sm dark:border-gray-700"
          />
        </label>
        <Button
          size="sm"
          variant="outline"
          onClick={async () => {
            try {
              const res = await api.cleanupStorage(Number(retentionDays) || 30);
              setNotice(`Cleanup: ${res.events_deleted} events deleted.`);
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            }
          }}
        >
          {t('settings.runCleanup')}
        </Button>
      </div>
    </section>
  );
}
