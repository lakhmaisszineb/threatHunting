import { useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Download, AlertTriangle, CircleCheck, FileJson } from 'lucide-react';
import { useInvestigationPolling } from '@/hooks/useInvestigationPolling';
import { AgentWorkflowVisualizer } from '@/components/agents/AgentWorkflowVisualizer';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { api } from '@/services/api';

export function InvestigationDetail() {
  const { id } = useParams();
  const { t } = useTranslation();
  const { data, error, isLoading } = useInvestigationPolling(id ?? null);

  if (isLoading && !data) return <p className="py-16 text-center text-gray-500">{t('common.loading')}</p>;
  if (error && !data) return <p role="alert" className="text-konan-red">{error}</p>;
  if (!data) return null;

  const report = data.report;
  const summary = typeof report?.summary === 'string' ? report.summary : report?.conclusion ?? t('detail.waiting');
  const alertRows = report?.alerts ?? [];
  const confirmed = report?.confirmed_findings ?? [];
  const suspicious = report?.suspicious_observations ?? [];
  const unverified = report?.unverified_hypotheses ?? [];
  const missing = report?.missing_evidence ?? [];
  const nextSteps = report?.recommended_next_steps ?? report?.recommendations ?? [];

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-xs text-gray-500">{data.id}</p>
          <h1 className="mt-1 text-2xl font-bold">{data.source.file || data.source.entity || t('detail.title')}</h1>
          <p className="mt-1 text-sm text-gray-500">
            {data.mode} · {new Date(data.created_at).toLocaleString()}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Badge variant={data.status === 'completed' ? 'success' : data.status === 'failed' ? 'critical' : 'default'}>
            {t(`investigations.status.${data.status}`)}
          </Badge>
          {data.status === 'completed' && (
            <>
              <Button variant="outline" size="sm" onClick={() => api.downloadReport(data.id).catch((e) => window.alert(e.message))}>
                <Download className="mr-2 h-4 w-4" />
                {t('common.download_pdf')}
              </Button>
              <Button variant="outline" size="sm" onClick={() => api.downloadReportJson(data.id).catch((e) => window.alert(e.message))}>
                <FileJson className="mr-2 h-4 w-4" />
                JSON
              </Button>
            </>
          )}
        </div>
      </header>

      <AgentWorkflowVisualizer steps={data.steps} />

      {data.error && <p role="alert" className="rounded-lg bg-konan-red/10 p-3 text-sm text-konan-red">{data.error}</p>}

      <div className="grid gap-5 lg:grid-cols-3">
        <article className="glass-card p-5 lg:col-span-2">
          <h2 className="mb-3 font-semibold">{t('detail.summary')}</h2>
          <p className="whitespace-pre-wrap text-sm leading-6 text-gray-600 dark:text-gray-300">{summary}</p>
          {report?.conclusion && (
            <p className="mt-3 text-sm font-medium text-gray-700 dark:text-gray-200">{report.conclusion}</p>
          )}
          {report?.llm_analyst_note && (
            <div className="mt-4 rounded-lg bg-konan-purple/10 p-3 text-sm">
              <strong>{t('detail.llmNote')}</strong>
              <p className="mt-1 whitespace-pre-wrap">{report.llm_analyst_note}</p>
            </div>
          )}
          {report?.limitations?.length ? (
            <div className="mt-4 rounded-lg bg-konan-yellow/10 p-3 text-sm">
              <strong>{t('detail.limitations')}</strong>
              <ul className="mt-2 list-disc pl-5">
                {report.limitations.map((v, i) => (
                  <li key={i}>{v}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </article>

        <article className="glass-card p-5">
          <h2 className="mb-3 font-semibold">{t('detail.assessment')}</h2>
          <div className="flex items-center gap-2">
            {data.highest_severity === 'none' ? (
              <CircleCheck className="h-5 w-5 text-konan-lime" />
            ) : (
              <AlertTriangle className="h-5 w-5 text-konan-orange" />
            )}
            <Badge variant={data.highest_severity === 'none' ? 'default' : data.highest_severity}>
              {t(`investigations.severity.${data.highest_severity}`)}
            </Badge>
          </div>
          <p className="mt-3 text-sm text-gray-500">
            {t('detail.confidence')}: {data.confidence ?? '—'}
          </p>
          <p className="mt-1 text-sm text-gray-500">
            {t('detail.alertCount')}: {data.alert_count}
          </p>
          <p className="mt-1 text-sm text-gray-500">
            {t('detail.confirmedCount')}: {confirmed.length} · {t('detail.suspiciousCount')}: {suspicious.length}
          </p>
        </article>
      </div>

      {report && (
        <div className="grid gap-5 lg:grid-cols-2">
          <article className="glass-card p-5">
            <h2 className="mb-3 font-semibold">{t('detail.unverifiedHypotheses')} ({unverified.length})</h2>
            {unverified.length ? (
              <ul className="space-y-2 text-sm">
                {unverified.map((h, i) => (
                  <li key={i} className="rounded-lg border border-gray-100 p-3 dark:border-gray-800">
                    <span className="font-mono text-xs text-konan-purple">{String(h.id ?? '')}</span>{' '}
                    <strong>{String(h.title ?? '')}</strong>
                    {h.source_ip ? <span className="ml-2 font-mono text-xs text-gray-500">({String(h.source_ip)})</span> : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-gray-500">{t('common.no_data')}</p>
            )}
          </article>

          <article className="glass-card p-5">
            <h2 className="mb-3 font-semibold">{t('detail.missingAndNext')}</h2>
            {missing.length > 0 && (
              <div className="mb-3">
                <p className="text-xs font-semibold uppercase text-konan-orange">{t('detail.missingEvidence')}</p>
                <ul className="mt-1 list-disc pl-5 text-sm text-gray-600 dark:text-gray-300">
                  {missing.map((m, i) => (
                    <li key={i}>{m}</li>
                  ))}
                </ul>
              </div>
            )}
            <p className="text-xs font-semibold uppercase text-konan-purple">{t('detail.nextSteps')}</p>
            {nextSteps.length ? (
              <ul className="mt-1 list-disc pl-5 text-sm text-gray-600 dark:text-gray-300">
                {nextSteps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-gray-500">{t('common.no_data')}</p>
            )}
          </article>
        </div>
      )}

      <article className="glass-card p-5">
        <h2 className="mb-4 font-semibold">{t('detail.behaviors')}</h2>
        {report?.suspicious_behaviors?.length ? (
          <div className="grid gap-3 md:grid-cols-2">
            {report.suspicious_behaviors.map((b, i) => (
              <div className="rounded-lg border border-gray-100 p-4 dark:border-gray-800" key={`${b.behavior}-${i}`}>
                <div className="flex justify-between gap-3">
                  <strong>{b.behavior}</strong>
                  <Badge variant={b.max_severity === 'none' ? 'default' : b.max_severity}>
                    {t(`investigations.severity.${b.max_severity}`)}
                  </Badge>
                </div>
                <p className="mt-2 text-sm text-gray-500">{b.criteria}</p>
                <p className="mt-2 text-xs">
                  {t('detail.confidence')}: {b.confidence}
                </p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-gray-500">{data.status === 'completed' ? t('detail.noneObserved') : t('detail.waiting')}</p>
        )}
      </article>

      <div className="grid gap-5 lg:grid-cols-2">
        <article className="glass-card p-5">
          <h2 className="mb-3 font-semibold">{t('detail.iocs')}</h2>
          {report?.ioc_findings?.length ? (
            report.ioc_findings.map((ioc, i) => (
              <div key={`${ioc.value}-${i}`} className="border-b border-gray-100 py-2 text-sm last:border-0 dark:border-gray-800">
                <span className="break-all font-mono">{ioc.value}</span>
                <span className="ml-2 text-gray-500">
                  {ioc.type} · {ioc.cti_status}
                  {ioc.cti?.verdict ? ` (${ioc.cti.verdict})` : ''}
                </span>
              </div>
            ))
          ) : (
            <p className="text-sm text-gray-500">{t('common.no_data')}</p>
          )}
        </article>

        <article className="glass-card p-5">
          <h2 className="mb-3 font-semibold">{t('detail.mitre')}</h2>
          {report?.mitre_mappings?.length ? (
            report.mitre_mappings.map((m, i) => (
              <div key={`${m.technique_id}-${i}`} className="border-b border-gray-100 py-2 text-sm last:border-0 dark:border-gray-800">
                <p>
                  <span className="font-mono text-konan-purple">{m.technique_id}</span> · {m.technique_name ?? '—'}{' '}
                  <span className="text-xs text-gray-500">({m.attack_data})</span>
                </p>
                {m.justification && <p className="mt-1 text-xs text-gray-500">{m.justification}</p>}
              </div>
            ))
          ) : (
            <p className="text-sm text-gray-500">{t('common.no_data')}</p>
          )}
        </article>
      </div>

      <article className="glass-card p-5">
        <h2 className="mb-3 font-semibold">{t('detail.evidence')}</h2>
        {alertRows.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-gray-500">
                <tr>
                  <th className="p-2">{t('detail.rule')}</th>
                  <th className="p-2">{t('detail.severity')}</th>
                  <th className="p-2">{t('detail.source')}</th>
                  <th className="p-2">{t('detail.destination')}</th>
                </tr>
              </thead>
              <tbody>
                {alertRows.map((a, i) => (
                  <tr key={i} className="border-t border-gray-100 dark:border-gray-800">
                    <td className="p-2">{String(a.rule ?? a.behavior ?? '—')}</td>
                    <td className="p-2">{String(a.severity ?? '—')}</td>
                    <td className="p-2 font-mono">{String(a.src_ip ?? '—')}</td>
                    <td className="p-2 font-mono">{String(a.dest_ip ?? a.dst_ip ?? '—')}</td>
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
