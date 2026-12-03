import { FileUp } from 'lucide-react';
import { useTranslation } from 'react-i18next';

export function PcapUploader({file,onChange,maxMb}:{file:File|null;onChange:(file:File|null)=>void;maxMb?:number}){
  const {t}=useTranslation();
  return <label className="flex min-h-40 cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-gray-200 p-5 text-center hover:border-konan-purple dark:border-gray-700"><input type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap" className="sr-only" onChange={e=>onChange(e.target.files?.[0]??null)}/><FileUp className="mb-3 h-7 w-7 text-gray-400"/><span className="text-sm font-medium">{file?.name??t('new.choosePcap')}</span><span className="mt-1 text-xs text-gray-500">{maxMb?t('new.maxMb',{size:maxMb}):t('new.maxSize')}</span></label>;
}
