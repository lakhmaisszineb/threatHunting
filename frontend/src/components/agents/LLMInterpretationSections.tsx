import { Card } from '@/components/ui/Card';

interface LLMItem {
  status: 'generated' | 'unavailable' | 'failed' | string;
  interpretation?: string;
  report?: string;
  reason?: string;
  limits?: string[];
  unverified_mentions?: string[];
  recommended_checks?: string[];
  knowledge?: Record<string, unknown>[];
}

const labels: Record<string, string> = {
  hypothesis_agent: 'Hypothèses',
  network_agent: 'Analyse réseau',
  ioc_cti_agent: 'IOC / CTI',
  mitre_agent: 'MITRE ATT&CK',
  supervisor: 'Rapport du Superviseur',
};

export function LLMInterpretationSections({ explanations }: { explanations?: Record<string, LLMItem> }) {
  if (!explanations || Object.keys(explanations).length === 0) return null;

  return (
    <Card title="Interprétations LLM & connaissances RAG">
      <p className="mb-2 text-xs text-[var(--text-muted)]">
        Texte généré à titre d’aide à l’analyse : ce n’est pas une preuve. Les verdicts, IOC et
        mappings du rapport déterministe font foi.
      </p>
      <div className="space-y-2">
        {Object.entries(explanations).map(([agent, item]) => {
          const text = item.report || item.interpretation;
          return (
            <details key={agent} className="rounded-lg border border-[var(--border-subtle)] px-3 py-2">
              <summary className="cursor-pointer text-sm font-semibold text-[var(--text-primary)]">
                {labels[agent] ?? agent}
                <span className={`ml-2 text-xs ${item.status === 'generated' ? 'text-emerald-600' : item.status === 'failed' ? 'text-red-600' : 'text-[var(--text-muted)]'}`}>
                  · {item.status === 'generated' ? 'généré' : item.status === 'failed' ? 'échec' : 'indisponible'}
                </span>
              </summary>
              <div className="mt-3 space-y-3 text-sm">
                {text ? (
                  <div>
                    <p className="text-xs font-semibold uppercase text-konan-purple">Interprétation LLM</p>
                    <p className="mt-1 whitespace-pre-wrap text-[var(--text-secondary)]">{text}</p>
                  </div>
                ) : (
                  <p className="text-xs text-[var(--text-muted)]">{item.reason ?? 'Aucune explication LLM disponible.'}</p>
                )}
                {(item.unverified_mentions?.length ?? 0) > 0 && (
                  <p className="rounded bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-950/30 dark:text-amber-300">
                    Cité par le LLM mais absent des données analysées : {item.unverified_mentions?.join(', ')}
                  </p>
                )}
                {(item.limits?.length ?? 0) > 0 && (
                  <div>
                    <p className="text-xs font-semibold uppercase text-amber-600">Limites</p>
                    <ul className="mt-1 list-disc pl-5 text-xs text-[var(--text-secondary)]">{item.limits?.map((x, i) => <li key={i}>{x}</li>)}</ul>
                  </div>
                )}
                {(item.recommended_checks?.length ?? 0) > 0 && (
                  <div>
                    <p className="text-xs font-semibold uppercase text-konan-purple">Vérifications recommandées</p>
                    <ul className="mt-1 list-disc pl-5 text-xs text-[var(--text-secondary)]">{item.recommended_checks?.map((x, i) => <li key={i}>{x}</li>)}</ul>
                  </div>
                )}
                {(item.knowledge?.length ?? 0) > 0 && (
                  <div>
                    <p className="text-xs font-semibold uppercase text-[var(--text-muted)]">Connaissances récupérées (RAG)</p>
                    <ul className="mt-1 space-y-1 text-xs text-[var(--text-secondary)]">
                      {item.knowledge?.map((doc, i) => (
                        <li key={i} className="rounded bg-[var(--surface-subtle)] p-2">
                          <span className="font-medium">{String(doc.title ?? doc.id ?? 'Document')}</span>
                          {doc.technique_id ? <span className="ml-2 font-mono text-konan-purple">{String(doc.technique_id)}</span> : null}
                          {doc.retrieval ? <span className="ml-2 text-[var(--text-muted)]">{String(doc.retrieval)}</span> : null}
                          {doc.url ? <span className="ml-2">{String(doc.url)}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </details>
          );
        })}
      </div>
    </Card>
  );
}
