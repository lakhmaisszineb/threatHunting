import { useNavigate, useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, CheckCircle2, CircleCheck, Download, ExternalLink, FileJson, Trash2 } from 'lucide-react';
import { useInvestigationPolling } from '@/hooks/useInvestigationPolling';
import { AgentWorkflowVisualizer } from '@/components/agents/AgentWorkflowVisualizer';
import { Badge, type BadgeVariant } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { api } from '@/services/api';

function sevVariant(s: string): BadgeVariant {
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'default';
}

export function InvestigationDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { t } = useTranslation();
  const { data, error, isLoading } = useInvestigationPolling(id ?? null);

  if (isLoading && !data) return <p className="py-16 text-center text-[var(--text-muted)]">{t('common.loading')}</p>;
  if (error && !data) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!data) return null;

  const report = data.report;
  const summary = typeof report?.summary === 'string' ? report.summary : report?.conclusion ?? t('detail.waiting');
  const alertRows = report?.alerts ?? [];
  const confirmed = report?.confirmed_findings ?? [];
  const suspicious = report?.suspicious_observations ?? [];
  const unverified = report?.unverified_hypotheses ?? [];
  const missing = report?.missing_evidence ?? [];
  const nextSteps = report?.recommended_next_steps ?? report?.recommendations ?? [];
  const analyses = report?.network_analysis?.analyses ?? [];

  const handleDelete = async () => {
    if (!window.confirm(t('detail.confirmDelete'))) return;
    await api.deleteInvestigation(data.id);
    navigate('/investigations');
  };

  return (
    <section className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-xs text-[var(--text-muted)]">ID: {data.id}</p>
          <h1 className="mt-1 text-2xl font-bold text-[var(--text-primary)]">
            {data.source.file || data.source.entity || data.source.type || t('detail.title')}
          </h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            {data.mode} · {new Date(data.created_at).toLocaleString()}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={data.status === 'completed' ? 'success' : data.status === 'failed' ? 'critical' : 'info'}>
            {t(`investigations.status.${data.status}`)}
          </Badge>
          {data.status === 'completed' && (
            <>
              <Button variant="outline" size="sm" onClick={() => api.downloadReport(data.id).catch((e) => window.alert(e.message))}>
                <Download className="mr-1.5 h-4 w-4" />
                {t('common.download_pdf')}
              </Button>
              <Button variant="outline" size="sm" onClick={() => api.downloadReportJson(data.id).catch((e) => window.alert(e.message))}>
                <FileJson className="mr-1.5 h-4 w-4" />
                JSON
              </Button>
            </>
          )}
          <Button variant="ghost" size="sm" onClick={() => void handleDelete()} title={t('detail.delete')}>
            <Trash2 className="h-4 w-4 text-red-500" />
          </Button>
        </div>
      </header>

      <AgentWorkflowVisualizer steps={data.steps} report={report} error={data.error} />

      {data.error && (
        <p role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/50 dark:text-red-300">
          {data.error}
        </p>
      )}

      <div className="grid gap-5 lg:grid-cols-3">
        <Card title={t('detail.summary')} className="lg:col-span-2">
          <p className="whitespace-pre-wrap text-sm leading-6 text-[var(--text-secondary)]">{summary}</p>
          {report?.conclusion && (
            <p className="mt-3 rounded-lg bg-[var(--surface-subtle)] p-3 text-sm font-medium text-[var(--text-primary)]">
              {report.conclusion}
            </p>
          )}
          {report?.llm_analyst_note && (
            <div className="mt-4 rounded-lg border border-konan-purple/30 bg-konan-purple/10 p-3 text-sm">
              <strong className="text-konan-purple dark:text-konan-lavender">{t('detail.llmNote')}</strong>
              <p className="mt-1 whitespace-pre-wrap text-[var(--text-primary)]">{report.llm_analyst_note}</p>
            </div>
          )}
          {report?.limitations?.length ? (
            <div className="mt-4 rounded-lg border border-amber-200 bg-amber-50/70 p-3 text-sm dark:border-amber-900/60 dark:bg-amber-950/30">
              <strong className="text-amber-800 dark:text-amber-300">{t('detail.limitations')}</strong>
              <ul className="mt-1.5 list-disc pl-5 text-xs text-amber-900/90 dark:text-amber-200/90">
                {report.limitations.map((v, i) => (
                  <li key={i}>{v}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </Card>

        <Card title={t('detail.assessment')}>
          <div className="flex items-center gap-2">
            {data.highest_severity === 'none' ? (
              <CircleCheck className="h-5 w-5 text-emerald-500" />
            ) : (
              <AlertTriangle className="h-5 w-5 text-orange-500" />
            )}
            <Badge variant={data.highest_severity === 'none' ? 'default' : sevVariant(data.highest_severity)}>
              {t(`investigations.severity.${data.highest_severity}`)}
            </Badge>
          </div>
          <dl className="mt-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <dt className="text-[var(--text-muted)]">{t('detail.confidence')}</dt>
              <dd className="font-semibold capitalize">{data.confidence ?? '—'}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[var(--text-muted)]">{t('detail.alertCount')}</dt>
              <dd className="font-semibold">{data.alert_count}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[var(--text-muted)]">{t('detail.confirmedCount')}</dt>
              <dd className="font-semibold text-emerald-600 dark:text-emerald-400">{confirmed.length}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[var(--text-muted)]">{t('detail.suspiciousCount')}</dt>
              <dd className="font-semibold text-amber-600 dark:text-amber-400">{suspicious.length}</dd>
            </div>
          </dl>
        </Card>
      </div>

      {/* Confirmed Findings & Suspicious Observations */}
      {report && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title={`${t('detail.confirmedFindings')} (${confirmed.length})`}>
            {confirmed.length ? (
              <ul className="space-y-2 text-sm">
                {confirmed.map((item, i) => (
                  <li key={i} className="rounded-lg border border-emerald-200 bg-emerald-50/50 p-3 dark:border-emerald-900/50 dark:bg-emerald-950/20">
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-semibold">
                        <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                        {String(item.rule ?? item.behavior ?? '')}
                      </span>
                      <Badge variant={sevVariant(String(item.severity ?? 'medium'))}>{String(item.severity ?? '')}</Badge>
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-secondary)]">{String(item.description ?? '')}</p>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-[var(--text-muted)]">{t('detail.noneConfirmed')}</p>
            )}
          </Card>

          <Card title={`${t('detail.suspiciousObservations')} (${suspicious.length})`}>
            {suspicious.length ? (
              <ul className="space-y-2 text-sm">
                {suspicious.map((item, i) => (
                  <li key={i} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)]/50 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">{String(item.rule ?? item.behavior ?? '')}</span>
                      <Badge variant={sevVariant(String(item.severity ?? 'medium'))}>{String(item.severity ?? '')}</Badge>
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-secondary)]">{String(item.description ?? '')}</p>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
            )}
          </Card>
        </div>
      )}

      {/* Unverified Hypotheses + Missing Evidence & Recommended Next Steps */}
      {report && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title={`${t('detail.unverifiedHypotheses')} (${unverified.length})`}>
            {unverified.length ? (
              <ul className="space-y-2 text-sm">
                {unverified.map((h, i) => (
                  <li key={i} className="rounded-lg border border-[var(--border-subtle)] p-3">
                    <span className="font-mono text-xs text-konan-purple">{String(h.id ?? '')}</span>{' '}
                    <strong>{String(h.title ?? '')}</strong>
                    {h.source_ip ? <span className="ml-2 font-mono text-xs text-[var(--text-muted)]">({String(h.source_ip)})</span> : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
            )}
          </Card>

          <Card title={t('detail.missingAndNext')}>
            {missing.length > 0 && (
              <div className="mb-3">
                <p className="text-xs font-semibold uppercase text-orange-600 dark:text-orange-400">{t('detail.missingEvidence')}</p>
                <ul className="mt-1 list-disc pl-5 text-sm text-[var(--text-secondary)]">
                  {missing.map((m, i) => (
                    <li key={i}>{m}</li>
                  ))}
                </ul>
              </div>
            )}
            <p className="text-xs font-semibold uppercase text-konan-purple dark:text-konan-lavender">{t('detail.nextSteps')}</p>
            {nextSteps.length ? (
              <ul className="mt-1 list-disc pl-5 text-sm text-[var(--text-secondary)]">
                {nextSteps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
            )}
          </Card>
        </div>
      )}

      {/* Network Analysis Evidence */}
      {analyses.length > 0 && (
        <Card title={t('detail.networkEvidence')}>
          <div className="grid gap-3 md:grid-cols-2">
            {analyses.map((a, i) => {
              const ev = (a.evidence as Record<string, unknown>) ?? {};
              return (
                <div key={i} className="rounded-lg border border-[var(--border-subtle)] p-3.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm text-[var(--text-primary)]">{String(a.alert_rule ?? '—')}</span>
                    <Badge variant={sevVariant(String(a.confidence ?? 'default'))}>{String(a.confidence ?? '—')}</Badge>
                  </div>
                  <p className="mt-1 text-[var(--text-secondary)]">{String(a.conclusion ?? '')}</p>
                  <p className="mt-2 font-mono text-[11px] text-[var(--text-muted)]">
                    IP: {String(a.source_ip ?? '—')} · conn: {String(ev.connection_count ?? 0)} · dns: {String(ev.dns_event_count ?? 0)} · http: {String(ev.http_event_count ?? 0)} · ssl: {String(ev.ssl_event_count ?? 0)}
                  </p>
                </div>
              );
            })}
          </div>
        </Card>
      )}

      {/* Suspicious Behaviors */}
      <Card title={t('detail.behaviors')}>
        {report?.suspicious_behaviors?.length ? (
          <div className="grid gap-3 md:grid-cols-2">
            {report.suspicious_behaviors.map((b, i) => (
              <div className="rounded-lg border border-[var(--border-subtle)] p-4" key={`${b.behavior}-${i}`}>
                <div className="flex justify-between gap-3">
                  <strong>{b.behavior}</strong>
                  <Badge variant={b.max_severity === 'none' ? 'default' : sevVariant(b.max_severity)}>
                    {t(`investigations.severity.${b.max_severity}`)}
                  </Badge>
                </div>
                <p className="mt-2 text-sm text-[var(--text-muted)]">{b.criteria}</p>
                <p className="mt-2 text-xs text-[var(--text-secondary)]">
                  {t('detail.confidence')}: {b.confidence}
                </p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-[var(--text-muted)]">{data.status === 'completed' ? t('detail.noneObserved') : t('detail.waiting')}</p>
        )}
      </Card>

      {/* IOCs + MITRE */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={t('detail.iocs')}>
          {report?.ioc_findings?.length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {report.ioc_findings.map((ioc, i) => (
                <div key={`${ioc.value}-${i}`} className="py-2 text-sm">
                  <span className="break-all font-mono">{ioc.value}</span>
                  <span className="ml-2 text-xs text-[var(--text-muted)]">
                    {ioc.type} · {ioc.cti_status}
                    {ioc.cti?.verdict ? ` (${ioc.cti.verdict})` : ''}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>

        <Card title={t('detail.mitre')}>
          {report?.mitre_mappings?.length ? (
            <div className="divide-y divide-[var(--border-subtle)]">
              {report.mitre_mappings.map((m, i) => (
                <div key={`${m.technique_id}-${i}`} className="py-2.5 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <p>
                      <span className="font-mono font-semibold text-konan-purple dark:text-konan-lavender">{m.technique_id}</span> · {m.technique_name ?? '—'}{' '}
                      <span className="text-xs text-[var(--text-muted)]">({m.attack_data})</span>
                    </p>
                    {m.url && (
                      <a href={m.url} target="_blank" rel="noreferrer" className="text-konan-purple hover:underline">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                  {m.tactic && <p className="mt-0.5 text-xs text-[var(--text-muted)]">{m.tactic}</p>}
                  {m.justification && <p className="mt-1 text-xs text-[var(--text-secondary)]">{m.justification}</p>}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
          )}
        </Card>
      </div>

      {/* Raw Alerts Evidence Table */}
      <Card title={t('detail.evidence')}>
        {alertRows.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-[var(--text-muted)]">
                <tr>
                  <th className="p-2">{t('detail.rule')}</th>
                  <th className="p-2">{t('detail.severity')}</th>
                  <th className="p-2">{t('detail.source')}</th>
                  <th className="p-2">{t('detail.destination')}</th>
                </tr>
              </thead>
              <tbody>
                {alertRows.map((a, i) => (
                  <tr key={i} className="border-t border-[var(--border-subtle)]">
                    <td className="p-2">{String(a.rule ?? a.behavior ?? '—')}</td>
                    <td className="p-2">
                      <Badge variant={sevVariant(String(a.severity ?? 'default'))}>{String(a.severity ?? '—')}</Badge>
                    </td>
                    <td className="p-2 font-mono text-xs">{String(a.src_ip ?? '—')}</td>
                    <td className="p-2 font-mono text-xs">{String(a.dest_ip ?? a.dst_ip ?? '—')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-[var(--text-muted)]">{t('common.no_data')}</p>
        )}
      </Card>
    </section>
  );
}
