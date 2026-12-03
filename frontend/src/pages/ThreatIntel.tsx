import { useEffect, useState } from 'react';
import { ExternalLink, Globe2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';

export function ThreatIntel() {
  const { t } = useTranslation(); const [items, setItems] = useState<Record<string, unknown>[]>([]); const [error, setError] = useState('');
  useEffect(() => { api.getInvestigations({limit:200}).then(async result => { const reports=await Promise.all(result.items.filter(i=>i.status==='completed').map(i=>api.getInvestigation(i.id).catch(()=>null))); setItems(reports.flatMap(d=>d?.report?.ioc_findings ?? [])); }).catch(e=>setError(e.message)); }, []);
  return <section className="space-y-6"><header><h1 className="text-2xl font-bold">{t('intel.title')}</h1><p className="mt-1 text-sm text-gray-500">{t('intel.subtitle')}</p></header><div className="glass-card divide-y divide-gray-100 dark:divide-gray-800">{items.map((item,i)=><div key={`${String(item.value)}-${i}`} className="flex flex-wrap items-center gap-4 p-4"><span className="rounded-lg bg-konan-purple/10 p-2 text-konan-purple"><Globe2 className="h-5 w-5"/></span><div className="min-w-0 flex-1"><p className="break-all font-mono text-sm">{String(item.value ?? '')}</p><p className="mt-1 text-xs text-gray-500">{String(item.type ?? 'IOC')} · {String(item.cti_status ?? t('intel.notEnriched'))}</p></div><span className="text-sm text-gray-600 dark:text-gray-300">{item.cti && typeof item.cti==='object' ? String((item.cti as Record<string,unknown>).verdict ?? '') : t('intel.noVerdict')}</span></div>)}{!items.length && !error && <p className="p-10 text-center text-sm text-gray-500">{t('intel.empty')}</p>}</div>{error && <p role="alert" className="text-sm text-konan-red">{error}</p>}<a className="inline-flex items-center gap-2 text-sm text-konan-purple" href="https://attack.mitre.org/" target="_blank" rel="noreferrer">MITRE ATT&CK <ExternalLink className="h-4 w-4"/></a></section>;
}
