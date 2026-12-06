import type { LucideIcon } from 'lucide-react';
import { Database, FileUp, Radio, Shield, Webhook } from 'lucide-react';

export type SourceKind = 'wazuh' | 'splunk' | 'syslog' | 'webhook' | 'file_import';

export interface IntegrationGuide {
  type: SourceKind;
  icon: LucideIcon;
  accentClass: string;
  titleKey: string;
  taglineKey: string;
  whatIsItKey: string;
  whyConnectKey: string;
  dataReceivedKey: string;
  requirementsSummaryKey: string;
  whereToGetKey: string;
  howToTestKey: string;
  supportsCollect: boolean;
  defaultConfig: Record<string, unknown>;
}

export const INTEGRATION_CATALOG: IntegrationGuide[] = [
  {
    type: 'wazuh',
    icon: Shield,
    accentClass: 'bg-sky-500/10 text-sky-600 dark:text-sky-400',
    titleKey: 'sources.guide.wazuh.title',
    taglineKey: 'sources.guide.wazuh.tagline',
    whatIsItKey: 'sources.guide.wazuh.whatIsIt',
    whyConnectKey: 'sources.guide.wazuh.whyConnect',
    dataReceivedKey: 'sources.guide.wazuh.dataReceived',
    requirementsSummaryKey: 'sources.guide.wazuh.requirements',
    whereToGetKey: 'sources.guide.wazuh.whereToGet',
    howToTestKey: 'sources.guide.wazuh.howToTest',
    supportsCollect: true,
    defaultConfig: {
      url: '',
      user_env: 'SIEM_USER',
      password_env: 'SIEM_PASSWORD',
      index: 'wazuh-alerts-*',
      verify_tls: true,
      timeout: 15,
    },
  },
  {
    type: 'splunk',
    icon: Database,
    accentClass: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
    titleKey: 'sources.guide.splunk.title',
    taglineKey: 'sources.guide.splunk.tagline',
    whatIsItKey: 'sources.guide.splunk.whatIsIt',
    whyConnectKey: 'sources.guide.splunk.whyConnect',
    dataReceivedKey: 'sources.guide.splunk.dataReceived',
    requirementsSummaryKey: 'sources.guide.splunk.requirements',
    whereToGetKey: 'sources.guide.splunk.whereToGet',
    howToTestKey: 'sources.guide.splunk.howToTest',
    supportsCollect: true,
    defaultConfig: {
      base_url: '',
      token_env: 'SPLUNK_TOKEN',
      query: 'search index=*',
      earliest_time: '-24h',
      limit: 500,
      verify_ssl: true,
      timeout: 30,
    },
  },
  {
    type: 'syslog',
    icon: Radio,
    accentClass: 'bg-konan-purple/10 text-konan-purple dark:text-konan-lavender',
    titleKey: 'sources.guide.syslog.title',
    taglineKey: 'sources.guide.syslog.tagline',
    whatIsItKey: 'sources.guide.syslog.whatIsIt',
    whyConnectKey: 'sources.guide.syslog.whyConnect',
    dataReceivedKey: 'sources.guide.syslog.dataReceived',
    requirementsSummaryKey: 'sources.guide.syslog.requirements',
    whereToGetKey: 'sources.guide.syslog.whereToGet',
    howToTestKey: 'sources.guide.syslog.howToTest',
    supportsCollect: false,
    defaultConfig: {
      protocol: 'udp',
      host: '127.0.0.1',
      port: 5514,
    },
  },
  {
    type: 'webhook',
    icon: Webhook,
    accentClass: 'bg-orange-500/10 text-orange-600 dark:text-orange-400',
    titleKey: 'sources.guide.webhook.title',
    taglineKey: 'sources.guide.webhook.tagline',
    whatIsItKey: 'sources.guide.webhook.whatIsIt',
    whyConnectKey: 'sources.guide.webhook.whyConnect',
    dataReceivedKey: 'sources.guide.webhook.dataReceived',
    requirementsSummaryKey: 'sources.guide.webhook.requirements',
    whereToGetKey: 'sources.guide.webhook.whereToGet',
    howToTestKey: 'sources.guide.webhook.howToTest',
    supportsCollect: false,
    defaultConfig: {
      webhook_secret_env: 'THREATHUNT_WEBHOOK_TEST_SECRET',
      webhook_token_env: '',
      event_type: 'webhook_event',
    },
  },
  {
    type: 'file_import',
    icon: FileUp,
    accentClass: 'bg-amber-500/10 text-amber-600 dark:text-amber-400',
    titleKey: 'sources.guide.file_import.title',
    taglineKey: 'sources.guide.file_import.tagline',
    whatIsItKey: 'sources.guide.file_import.whatIsIt',
    whyConnectKey: 'sources.guide.file_import.whyConnect',
    dataReceivedKey: 'sources.guide.file_import.dataReceived',
    requirementsSummaryKey: 'sources.guide.file_import.requirements',
    whereToGetKey: 'sources.guide.file_import.whereToGet',
    howToTestKey: 'sources.guide.file_import.howToTest',
    supportsCollect: false,
    defaultConfig: {},
  },
];

export function getGuide(type: string): IntegrationGuide {
  return INTEGRATION_CATALOG.find((g) => g.type === type) ?? INTEGRATION_CATALOG[4];
}
