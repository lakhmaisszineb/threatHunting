import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Crosshair, FileUp, RefreshCw, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import { Button } from '@/components/ui/Button';
import { PcapUploader } from '@/components/investigations/PcapUploader';
import { AlertImporter } from '@/components/investigations/AlertImporter';

export function NewInvestigation() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [file, setFile] = useState<File | null>(null);
  const [alertsFile, setAlertsFile] = useState<File | null>(null);
  const [alerts, setAlerts] = useState<Record<string, unknown>[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [skipped, setSkipped] = useState(0);
  const [sourceType, setSourceType] = useState<'wazuh' | 'import'>('import');

  // Mode B On-Demand Stored Telemetry
  const [huntIp, setHuntIp] = useState('');
  const [huntSourceType, setHuntSourceType] = useState('');
  const [huntBehavior, setHuntBehavior] = useState('');
  const [huntStart, setHuntStart] = useState('');
  const [huntEnd, setHuntEnd] = useState('');

  const importFile = async (f: File) => {
    setAlertsFile(f);
    setError('');
    setBusy(true);
    try {
      const result = await api.importAlertFile(f);
      setAlerts(result.alerts);
      setSkipped(result.skipped);
    } catch (e) {
      setAlerts([]);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const start = async (action: () => Promise<{ id: string }>) => {
    setError('');
    setBusy(true);
    try {
      const result = await action();
      navigate(`/investigations/${result.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };

  return (
    <section className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold">{t('new.title')}</h1>
        <p className="mt-1 text-sm text-gray-500">{t('new.subtitle')}</p>
      </header>

      <div className="grid gap-6 lg:grid-cols-3">
        <article className="glass-card space-y-5 p-6">
          <div className="flex items-center gap-3">
            <span className="rounded-xl bg-konan-purple/10 p-3 text-konan-purple">
              <FileUp />
            </span>
            <div>
              <h2 className="font-semibold">{t('new.pcapTitle')}</h2>
              <p className="text-sm text-gray-500">{t('new.pcapDescription')}</p>
            </div>
          </div>
          <PcapUploader file={file} onChange={setFile} />
          <Button className="w-full" disabled={!file || busy} isLoading={busy} onClick={() => file && start(() => api.uploadPcap(file))}>
            {t('new.startPcap')}
          </Button>
        </article>

        <article className="glass-card space-y-5 p-6">
          <div className="flex items-center gap-3">
            <span className="rounded-xl bg-konan-orange/10 p-3 text-konan-orange">
              <ShieldCheck />
            </span>
            <div>
              <h2 className="font-semibold">{t('new.alertTitle')}</h2>
              <p className="text-sm text-gray-500">{t('new.alertDescription')}</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                setError('');
                try {
                  const result = await api.getWazuhAlerts(50);
                  setAlerts(result.alerts);
                  setAlertsFile(null);
                  setSourceType('wazuh');
                  setSkipped(0);
                } catch (e) {
                  setError(e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(false);
                }
              }}
            >
              <RefreshCw className="mr-2 h-4 w-4" />
              {t('new.loadWazuh')}
            </Button>
            <span className="self-center text-xs text-gray-500">{t('new.orImport')}</span>
          </div>
          <AlertImporter
            file={alertsFile}
            count={alerts.length}
            skipped={skipped}
            onFile={(f) => {
              setSourceType('import');
              void importFile(f);
            }}
          />
          <Button
            className="w-full"
            disabled={!alerts.length || busy}
            isLoading={busy}
            onClick={() => start(() => api.startAlertInvestigation(alerts, sourceType))}
          >
            {t('new.startAlerts')}
          </Button>
        </article>

        <article className="glass-card space-y-4 p-6">
          <div className="flex items-center gap-3">
            <span className="rounded-xl bg-konan-lime/15 p-3 text-green-700 dark:text-konan-lime">
              <Crosshair />
            </span>
            <div>
              <h2 className="font-semibold">{t('new.storedHuntTitle')}</h2>
              <p className="text-sm text-gray-500">{t('new.storedHuntDescription')}</p>
            </div>
          </div>
          <div className="space-y-3">
            <input
              value={huntIp}
              onChange={(e) => setHuntIp(e.target.value)}
              placeholder={t('events.filterIp')}
              className="w-full rounded-lg border border-gray-200 bg-transparent px-3 py-2 text-sm dark:border-gray-700"
            />
            <select
              value={huntSourceType}
              onChange={(e) => setHuntSourceType(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
            >
              <option value="">{t('events.allSources')}</option>
              {['zeek', 'suricata', 'wazuh', 'firewall', 'syslog', 'webhook', 'splunk'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <select
              value={huntBehavior}
              onChange={(e) => setHuntBehavior(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm dark:border-gray-700 dark:bg-[#231E30]"
            >
              <option value="">{t('new.allBehaviors')}</option>
              <option value="port_scanning">port_scanning</option>
              <option value="beaconing">beaconing</option>
              <option value="dns_anomaly">dns_anomaly</option>
              <option value="suspicious_outbound">suspicious_outbound</option>
            </select>
            <div className="grid grid-cols-2 gap-2">
              <input
                type="datetime-local"
                value={huntStart}
                onChange={(e) => setHuntStart(e.target.value)}
                className="rounded-lg border border-gray-200 bg-transparent px-2 py-2 text-xs dark:border-gray-700"
              />
              <input
                type="datetime-local"
                value={huntEnd}
                onChange={(e) => setHuntEnd(e.target.value)}
                className="rounded-lg border border-gray-200 bg-transparent px-2 py-2 text-xs dark:border-gray-700"
              />
            </div>
          </div>
          <Button
            className="w-full"
            disabled={busy}
            isLoading={busy}
            onClick={() =>
              start(() =>
                api.startStoredHunt({
                  ip: huntIp || undefined,
                  source_type: huntSourceType || undefined,
                  behavior: huntBehavior || undefined,
                  start: huntStart ? new Date(huntStart).toISOString() : undefined,
                  end: huntEnd ? new Date(huntEnd).toISOString() : undefined,
                })
              )
            }
          >
            {t('new.startStoredHunt')}
          </Button>
        </article>
      </div>

      {error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{error}</p>}
    </section>
  );
}
