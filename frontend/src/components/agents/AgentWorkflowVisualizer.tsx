import { Check, Circle, LoaderCircle, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { InvestigationReport, InvestigationStep } from '@/types';
import { Badge } from '@/components/ui/Badge';

const AGENT_DEFS = [
  { key: 'hypothesis_agent', labelKey: 'agents.hypothesis', descKey: 'agents.desc.hypothesis' },
  { key: 'network_agent', labelKey: 'agents.network', descKey: 'agents.desc.network' },
  { key: 'ioc_cti_agent', labelKey: 'agents.ioc', descKey: 'agents.desc.ioc' },
  { key: 'mitre_agent', labelKey: 'agents.mitre', descKey: 'agents.desc.mitre' },
  { key: 'supervisor', labelKey: 'agents.supervisor', descKey: 'agents.desc.supervisor' },
] as const;

const AGENT_KEYS = new Set<string>(AGENT_DEFS.map((a) => a.key));

interface Props {
  steps: InvestigationStep[];
  report?: InvestigationReport | null;
  error?: string | null;
}

export function AgentWorkflowVisualizer({ steps, report, error }: Props) {
  const { t } = useTranslation();
  const prepSteps = steps.filter((s) => !AGENT_KEYS.has(s.name));

  const getOutputSummary = (agentKey: string): string | null => {
    if (!report) return null;
    if (agentKey === 'hypothesis_agent') {
      return `${report.hypotheses?.length ?? 0} ${t('agents.out.hypotheses')}`;
    }
    if (agentKey === 'network_agent') {
      return `${report.network_analysis?.analyses?.length ?? 0} ${t('agents.out.analyses')}`;
    }
    if (agentKey === 'ioc_cti_agent') {
      const flagged = report.cti_summary?.flagged?.length ?? 0;
      return `${report.ioc_findings?.length ?? 0} IOC(s) · ${flagged} ${t('agents.out.flagged')}`;
    }
    if (agentKey === 'mitre_agent') {
      return `${report.mitre_mappings?.length ?? 0} ${t('agents.out.techniques')}`;
    }
    if (agentKey === 'supervisor') {
      return `${t('detail.confidence')}: ${report.confidence}`;
    }
    return null;
  };

  return (
    <section className="soc-card space-y-5 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[var(--text-primary)]">{t('agents.title')}</h2>
          <p className="text-xs text-[var(--text-muted)]">{t('agents.subtitle')}</p>
        </div>
        {prepSteps.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            {prepSteps.map((ps) => (
              <Badge
                key={ps.name}
                variant={ps.status === 'done' ? 'success' : ps.status === 'failed' ? 'critical' : ps.status === 'running' ? 'info' : 'default'}
              >
                {ps.name}: {t(`agents.status.${ps.status}`)}
              </Badge>
            ))}
          </div>
        )}
      </div>

      <ol className="grid gap-3 md:grid-cols-5">
        {AGENT_DEFS.map(({ key, labelKey, descKey }, i) => {
          const step = steps.find((s) => s.name === key);
          const status = step?.status ?? 'pending';
          const Icon = status === 'done' ? Check : status === 'running' ? LoaderCircle : status === 'failed' ? X : Circle;
          const output = status === 'done' ? getOutputSummary(key) : null;

          return (
            <li key={key} className="relative rounded-xl border border-[var(--border-subtle)] bg-[var(--surface-subtle)]/50 p-3.5">
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <span
                  className={`flex h-8 w-8 items-center justify-center rounded-full ${
                    status === 'done'
                      ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                      : status === 'running'
                        ? 'bg-konan-purple/15 text-konan-purple dark:text-konan-lavender'
                        : status === 'failed'
                          ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                          : 'bg-slate-200/70 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                  }`}
                >
                  <Icon className={`h-4 w-4 ${status === 'running' ? 'animate-spin' : ''}`} />
                </span>
                <Badge variant={status === 'done' ? 'success' : status === 'failed' ? 'critical' : status === 'running' ? 'info' : 'default'}>
                  {t(`agents.status.${status}`)}
                </Badge>
              </div>

              <p className="text-sm font-semibold text-[var(--text-primary)]">{t(labelKey)}</p>
              <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">{t(descKey)}</p>

              {output && (
                <p className="mt-2 rounded-md bg-[var(--surface-card)] px-2 py-1 text-[11px] font-medium text-konan-purple dark:text-konan-lavender">
                  {output}
                </p>
              )}

              {status === 'failed' && error && (
                <p className="mt-2 text-[11px] text-red-600 dark:text-red-400">{error}</p>
              )}

              {step?.finished_at && (
                <p className="mt-2 font-mono text-[10px] text-[var(--text-muted)]">
                  {new Date(step.finished_at).toLocaleTimeString()}
                </p>
              )}

              {i < AGENT_DEFS.length - 1 && (
                <span className="absolute -right-2 top-7 z-10 hidden h-px w-4 bg-[var(--border-strong)] md:block" />
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
