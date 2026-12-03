import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/services/api';
import type { SettingsResponse } from '@/types';
import { useTheme } from '@/hooks/useTheme';
import { changeLanguage } from '@/i18n';
import { Button } from '@/components/ui/Button';

export function Settings() {
  const { t, i18n } = useTranslation(); const { theme, toggleTheme } = useTheme(); const [settings,setSettings]=useState<SettingsResponse|null>(null); const [error,setError]=useState('');
  useEffect(()=>{api.getSettings().then(setSettings).catch(e=>setError(e.message));},[]);
  const row=(name:string,ok:boolean,note?:string)=><div className="flex items-start justify-between gap-4 border-b border-gray-100 py-3 last:border-0 dark:border-gray-800"><span><span className="block font-medium">{name}</span><span className="text-xs text-gray-500">{note}</span></span><span className={`text-xs font-semibold ${ok?'text-green-600':'text-gray-500'}`}>{ok?t('settings.available'):t('settings.unavailable')}</span></div>;
  return <section className="max-w-3xl space-y-6"><header><h1 className="text-2xl font-bold">{t('settings.title')}</h1><p className="mt-1 text-sm text-gray-500">{t('settings.subtitle')}</p></header><div className="glass-card space-y-4 p-5"><h2 className="font-semibold">{t('settings.preferences')}</h2><div className="flex items-center justify-between"><span>{t('settings.theme')}</span><Button variant="outline" onClick={toggleTheme}>{theme==='dark'?t('settings.dark'):t('settings.light')}</Button></div><div className="flex items-center justify-between"><span>{t('settings.language')}</span><select value={i18n.language.slice(0,2)} onChange={e=>changeLanguage(e.target.value)} className="rounded-lg border border-gray-200 bg-transparent px-3 py-2 dark:border-gray-700"><option value="en">English</option><option value="fr">Français</option></select></div></div><div className="glass-card p-5"><h2 className="mb-3 font-semibold">{t('settings.integrations')}</h2>{settings ? <>{row('Zeek',settings.zeek.installed,settings.zeek.path??'')}{row('Wazuh',settings.wazuh.configured,settings.wazuh.host??'')}{row('VirusTotal',settings.cti.virustotal_configured)}<div className="pt-3 text-sm text-gray-500">MITRE ATT&CK · {settings.mitre.techniques_loaded} {t('settings.techniquesLoaded')}<br/>{t('settings.pcapLimit')}: {settings.limits.max_pcap_mb} MB</div></> : <p className="text-sm text-gray-500">{error||t('common.loading')}</p>}</div>{error&&<p role="alert" className="text-sm text-konan-red">{error}</p>}</section>;
}
