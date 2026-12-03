import { Check, Circle, LoaderCircle, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { InvestigationStep } from '@/types';

const agents=[['hypothesis_agent','agents.hypothesis'],['network_agent','agents.network'],['ioc_cti_agent','agents.ioc'],['mitre_agent','agents.mitre'],['supervisor','agents.supervisor']] as const;
export function AgentWorkflowVisualizer({steps}:{steps:InvestigationStep[]}){
  const {t}=useTranslation();
  return <section className="glass-card p-5"><h2 className="mb-5 font-semibold">{t('agents.title')}</h2><ol className="grid gap-3 md:grid-cols-5">{agents.map(([name,label],i)=>{const step=steps.find(s=>s.name===name);const status=step?.status??'pending';const Icon=status==='done'?Check:status==='running'?LoaderCircle:status==='failed'?X:Circle;return <li className="relative rounded-lg border border-gray-100 p-3 dark:border-gray-800" key={name}><div className={`mb-2 flex h-8 w-8 items-center justify-center rounded-full ${status==='done'?'bg-konan-lime/20 text-green-700':status==='running'?'bg-konan-purple/10 text-konan-purple':status==='failed'?'bg-konan-red/10 text-konan-red':'bg-gray-100 text-gray-400 dark:bg-gray-800'}`}><Icon className={`h-4 w-4 ${status==='running'?'animate-spin':''}`}/></div><p className="text-sm font-medium">{t(label)}</p><p className="mt-1 text-xs text-gray-500">{t(`agents.status.${status}`)}</p>{i<agents.length-1&&<span className="absolute -right-2 top-7 z-10 hidden h-px w-4 bg-gray-300 md:block"/>}</li>})}</ol></section>
}
