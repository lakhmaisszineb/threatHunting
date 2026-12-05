import type {
  AlertImportResponse,
  AlertRecord,
  AlertStatus,
  FileImportRecord,
  InvestigationDetail,
  InvestigationRecord,
  LocalIOCEntry,
  MonitoringStatus,
  NormalizedEventRecord,
  SettingsResponse,
  SourceRecord,
  StatsResponse,
  WazuhStatus,
} from '@/types';

const BASE_URL = '/api';

async function fetchApi<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${BASE_URL}${endpoint}`, {
    ...options,
    headers: { Accept: 'application/json', ...options?.headers },
  });
  if (!response.ok) {
    const body = await response.json().catch(async () => ({ detail: await response.text().catch(() => '') }));
    const detail = body?.detail;
    throw new Error(typeof detail === 'string' ? detail : detail?.message ?? `API error (${response.status})`);
  }
  if (response.status === 204) return {} as T;
  return response.json() as Promise<T>;
}

function query(params?: Record<string, string | number | boolean | undefined>) {
  const values = Object.entries(params ?? {})
    .filter(([, value]) => value !== undefined && value !== '')
    .map(([key, value]) => [key, String(value)]);
  const search = new URLSearchParams(values).toString();
  return search ? `?${search}` : '';
}

export const api = {
  getStats: () => fetchApi<StatsResponse>('/stats'),
  getSettings: () => fetchApi<SettingsResponse>('/settings'),
  getWazuhStatus: () => fetchApi<WazuhStatus>('/wazuh/status'),
  getWazuhAlerts: (limit = 50) => fetchApi<{ alerts: Record<string, unknown>[] }>(`/wazuh/alerts?limit=${limit}`),

  getAlerts: (params?: { severity?: string; behavior?: string; status?: string; limit?: number; offset?: number }) =>
    fetchApi<{ total: number; items: AlertRecord[] }>(`/alerts${query(params)}`),
  updateAlertStatus: (id: string, status: AlertStatus) =>
    fetchApi<Record<string, unknown>>(`/alerts/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    }),

  getInvestigations: (params?: { mode?: string; status?: string; severity?: string; q?: string; limit?: number; offset?: number }) =>
    fetchApi<{ total: number; items: InvestigationRecord[] }>(`/investigations${query(params)}`),
  getInvestigation: (id: string) => fetchApi<InvestigationDetail>(`/investigations/${id}`),
  deleteInvestigation: (id: string) => fetchApi<void>(`/investigations/${id}`, { method: 'DELETE' }),

  importAlertFile: (file: File) => {
    const form = new FormData();
    form.append('alerts_file', file);
    return fetchApi<AlertImportResponse>('/alerts/import', { method: 'POST', body: form });
  },
  startAlertInvestigation: (alerts: Record<string, unknown>[], sourceType: 'wazuh' | 'import' = 'import') =>
    fetchApi<{ id: string; status: string }>('/investigations/alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alerts, source_type: sourceType }),
    }),
  uploadPcap: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    return fetchApi<{ id: string; status: string }>('/investigations/pcap', { method: 'POST', body: form });
  },
  startStoredHunt: (body: { source_id?: string; source_type?: string; ip?: string; behavior?: string; start?: string; end?: string; limit?: number }) =>
    fetchApi<{ id: string; status: string }>('/investigations/hunt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),

  downloadReport: async (id: string) => {
    const response = await fetch(`${BASE_URL}/investigations/${id}/report.pdf`);
    if (!response.ok) throw new Error(`Report download failed (${response.status})`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `investigation-${id}.pdf`;
    anchor.click();
    URL.revokeObjectURL(url);
  },
  downloadReportJson: async (id: string) => {
    const response = await fetch(`${BASE_URL}/investigations/${id}/report.json`);
    if (!response.ok) throw new Error(`JSON download failed (${response.status})`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `investigation-${id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  },

  saveDetectionSettings: (values: Record<string, unknown>) =>
    fetchApi<{ effective: Record<string, unknown> }>('/settings/detection', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ values }),
    }),
  resetDetectionSettings: () =>
    fetchApi<{ effective: Record<string, unknown> }>('/settings/detection', { method: 'DELETE' }),

  // Data Sources & Ingestion
  getSources: () => fetchApi<{ total: number; items: SourceRecord[] }>('/sources'),
  createSource: (body: { name: string; type: string; config: Record<string, unknown>; enabled: boolean }) =>
    fetchApi<SourceRecord>('/sources', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  updateSource: (id: string, body: { name?: string; config?: Record<string, unknown>; enabled?: boolean }) =>
    fetchApi<SourceRecord>(`/sources/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  deleteSource: (id: string) => fetchApi<void>(`/sources/${id}`, { method: 'DELETE' }),
  testSource: (id: string) => fetchApi<Record<string, unknown>>(`/sources/${id}/test`, { method: 'POST' }),
  collectSource: (id: string, body?: Record<string, unknown>) =>
    fetchApi<Record<string, unknown>>(`/sources/${id}/collect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    }),
  ingestFile: (file: File, sourceId?: string) => {
    const form = new FormData();
    form.append('file', file);
    if (sourceId) form.append('source_id', sourceId);
    return fetchApi<{
      source_id: string;
      import_id: string | null;
      detected_format: string | null;
      fetched: number;
      inserted: number;
      duplicates: number;
      errors: number;
    }>('/ingestion/files', { method: 'POST', body: form });
  },
  getImports: (limit = 20) => fetchApi<{ total: number; items: FileImportRecord[] }>(`/imports?limit=${limit}`),

  // Event Explorer
  getEvents: (params?: {
    source_id?: string;
    source_type?: string;
    event_type?: string;
    severity?: string;
    ip?: string;
    hostname?: string;
    text?: string;
    start?: string;
    end?: string;
    limit?: number;
    offset?: number;
  }) => fetchApi<{ total: number; limit: number; offset: number; items: NormalizedEventRecord[] }>(`/events${query(params)}`),

  // Threat Intel & Local Feeds
  getObservedIocs: () => fetchApi<{ total: number; items: Record<string, unknown>[] }>('/intel/iocs'),
  getLocalIocs: () => fetchApi<{ total: number; items: LocalIOCEntry[] }>('/intel/local-feeds'),
  addLocalIoc: (body: { type: string; value: string; verdict: string; description: string }) =>
    fetchApi<LocalIOCEntry>('/intel/local-feeds', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  deleteLocalIoc: (id: string) => fetchApi<void>(`/intel/local-feeds/${id}`, { method: 'DELETE' }),

  // Continuous Monitoring & Retention
  getMonitoringStatus: () => fetchApi<MonitoringStatus>('/monitoring/status'),
  startMonitoring: () => fetchApi<MonitoringStatus>('/monitoring/start', { method: 'POST' }),
  stopMonitoring: () => fetchApi<MonitoringStatus>('/monitoring/stop', { method: 'POST' }),
  tickMonitoring: () => fetchApi<Record<string, unknown>>('/monitoring/tick', { method: 'POST' }),
  cleanupStorage: (retentionDays: number) =>
    fetchApi<{ events_deleted: number; runs_deleted: number }>('/storage/cleanup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retention_days: retentionDays }),
    }),
};
