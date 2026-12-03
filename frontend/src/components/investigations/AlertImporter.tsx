import { FileUp } from 'lucide-react';
import { useTranslation } from 'react-i18next';

export function AlertImporter({file,count,skipped,onFile}:{file:File|null;count:number;skipped:number;onFile:(file:File)=>void}){
  const {t}=useTranslation();
  return <label className="flex min-h-40 cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-gray-200 p-5 text-center hover:border-konan-purple dark:border-gray-700"><input type="file" accept=".json,.ndjson,application/json" className="sr-only" onChange={e=>{const next=e.target.files?.[0];if(next)onFile(next)}}/><FileUp className="mb-3 h-7 w-7 text-gray-400"/><span className="text-sm font-medium">{file?.name??t('new.chooseAlerts')}</span><span className="mt-1 text-xs text-gray-500">{count?t('new.imported',{count,skipped}):t('new.acceptedFormats')}</span></label>;
}
