import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { SettingsResponse } from '@/types';
import { useTheme } from '@/hooks/useTheme';
import { changeLanguage } from '@/i18n';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';

const THRESHOLD_INFO: { key: string; labelKey: string; descKey: string }[] = [
  { key: 'port_scan_threshold', labelKey: 'settings.thresholds.portScan', descKey: 'settings.thresholds.portScanDesc' },
  { key: 'host_scan_threshold', labelKey: 'settings.thresholds.hostScan', descKey: 'settings.thresholds.hostScanDesc' },
  { key: 'connection_burst_threshold', labelKey: 'settings.thresholds.burst', descKey: 'settings.thresholds.burstDesc' },
  { key: 'failed_conn_ratio', labelKey: 'settings.thresholds.failedRatio', descKey: 'settings.thresholds.failedRatioDesc' },
  { key: 'beacon_min_events', labelKey: 'settings.thresholds.beaconEvents', descKey: 'settings.thresholds.beaconEventsDesc' },
  { key: 'beacon_max_cv', labelKey: 'settings.thresholds.beaconCv', descKey: 'settings.thresholds.beaconCvDesc' },
  { key: 'dns_min_unique_subdomains', labelKey: 'settings.thresholds.dnsSubdomains', descKey: 'settings.thresholds.dnsSubdomainsDesc' },
  { key: 'dns_min_entropy', labelKey: 'settings.thresholds.dnsEntropy', descKey: 'settings.thresholds.dnsEntropyDesc' },
];

export function Settings() {
  const { t, i18n } = useTranslation();
  const { theme, toggleTheme } = useTheme();
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [thresholds, setThresholds] = useState<Record<string, string>>({});
  const [retentionDays, setRetentionDays] = useState('30');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const s = await api.getSettings();
      setSettings(s);
      const init: Record<string, string> = {};
      for (const item of THRESHOLD_INFO) {
        if (s.detection.effective[item.key] !== undefined) {
          init[item.key] = String(s.detection.effective[item.key]);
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
    const tId = window.setTimeout(() => {
      void load();
    }, 0);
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
    <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] py-3 last:border-0">
      <span>
        <span className="block font-medium text-[var(--text-primary)]">{name}</span>
        {note && <span className="text-xs text-[var(--text-muted)]">{note}</span>}
      </span>
      <span className={`text-xs font-semibold ${ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-[var(--text-muted)]'}`}>
        {ok ? t('settings.available') : t('settings.unavailable')}
      </span>
    </div>
  );

  return (
    <section className="max-w-4xl space-y-6">
      <header>
        <h1 className="text-2xl font-bold text-[var(--text-primary)]">{t('settings.title')}</h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">{t('settings.subtitle')}</p>
      </header>

      {error && <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">{error}</p>}
      {notice && <p className="rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300">{notice}</p>}

      <Card title={t('settings.preferences')} subtitle={t('settings.preferencesSub')}>
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-sm">{t('settings.theme')}</span>
            <Button variant="outline" size="sm" onClick={toggleTheme}>
              {theme === 'dark' ? t('settings.dark') : t('settings.light')}
            </Button>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-sm">{t('settings.language')}</span>
            <select
              value={i18n.language.slice(0, 2)}
              onChange={(e) => changeLanguage(e.target.value)}
              className="soc-select"
            >
              <option value="en">English</option>
              <option value="fr">Français</option>
            </select>
          </div>
        </div>
      </Card>

      <Card
        title={t('settings.integrations')}
        subtitle={t('settings.integrationsSub')}
        action={
          <Link to="/monitoring" className="inline-flex items-center gap-1 text-xs font-medium text-konan-purple hover:underline">
            {t('nav.monitoring')} <ArrowRight className="h-3 w-3" />
          </Link>
        }
      >
        {settings ? (
          <>
            {row('Zeek Network Analyzer', settings.zeek.installed, settings.zeek.path ?? t('settings.zeekNote'))}
            {row('Wazuh SIEM Indexer', settings.wazuh.configured, settings.wazuh.host ?? t('settings.wazuhNote'))}
            {row('VirusTotal CTI', settings.cti.virustotal_configured, t('settings.vtNote'))}
            {row('ThreatFox CTI', Boolean(settings.cti.threatfox_enabled), t('settings.tfNote'))}
            {row('External LLM Assistant', Boolean(settings.llm?.enabled), settings.llm?.model ?? t('settings.llmNote'))}
            <div className="pt-3 text-xs text-[var(--text-muted)]">
              MITRE ATT&amp;CK: {settings.mitre.techniques_loaded} {t('settings.techniquesLoaded')} · Local IOCs:{' '}
              {settings.cti.local_iocs_count ?? 0} · {t('settings.pcapLimit')}: {settings.limits.max_pcap_mb} MB
            </div>
          </>
        ) : (
          <p className="text-sm text-[var(--text-muted)]">{error || t('common.loading')}</p>
        )}
      </Card>

      <Card title={t('settings.detectionTitle')} subtitle={t('settings.detectionSub')}>
        <div className="grid gap-4 sm:grid-cols-2">
          {THRESHOLD_INFO.map((item) => (
            <label key={item.key} className="block rounded-lg border border-[var(--border-subtle)] p-3">
              <span className="block text-xs font-semibold text-[var(--text-primary)]">{t(item.labelKey)}</span>
              <span className="mt-0.5 block text-[11px] text-[var(--text-muted)]">{t(item.descKey)}</span>
              <input
                type="number"
                step="any"
                value={thresholds[item.key] ?? ''}
                onChange={(e) => setThresholds((prev) => ({ ...prev, [item.key]: e.target.value }))}
                className="soc-input mt-2 w-full"
              />
            </label>
          ))}
        </div>
        <div className="mt-4 flex gap-2">
          <Button size="sm" onClick={() => void saveDetection()}>
            {t('settings.saveDetection')}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void api.resetDetectionSettings().then(() => load())}>
            {t('settings.resetDetection')}
          </Button>
        </div>
      </Card>

      <Card title={t('settings.retentionTitle')} subtitle={t('settings.retentionSub')}>
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-xs">
            <span className="mb-1 block text-[var(--text-muted)]">{t('settings.retentionDays')}</span>
            <input
              type="number"
              min={1}
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
              className="soc-input w-32"
            />
          </label>
          <Button
            size="sm"
            variant="outline"
            onClick={async () => {
              try {
                const res = await api.cleanupStorage(Number(retentionDays) || 30);
                setNotice(`Cleanup: ${res.events_deleted} events, ${res.runs_deleted} runs removed.`);
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              }
            }}
          >
            {t('settings.runCleanup')}
          </Button>
        </div>
      </Card>
    </section>
  );
}
