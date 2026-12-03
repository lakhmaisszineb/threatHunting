import type { AlertImportResponse, InvestigationDetail, InvestigationRecord, StatsResponse, SettingsResponse, WazuhStatus } from '@/types';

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

function query(params?: Record<string, string | number | undefined>) {
  const values = Object.entries(params ?? {}).filter(([, value]) => value !== undefined).map(([key, value]) => [key, String(value)]);
  const search = new URLSearchParams(values).toString();
  return search ? `?${search}` : '';
}

export const api = {
  getStats: () => fetchApi<StatsResponse>('/stats'),
  getSettings: () => fetchApi<SettingsResponse>('/settings'),
  getWazuhStatus: () => fetchApi<WazuhStatus>('/wazuh/status'),
  getWazuhAlerts: (limit = 50) => fetchApi<{ alerts: Record<string, unknown>[] }>(`/wazuh/alerts?limit=${limit}`),
  getAlerts: () => fetchApi<{ total: number; items: Record<string, unknown>[] }>('/alerts'),
  getInvestigations: (params?: { mode?: string; status?: string; severity?: string; q?: string; limit?: number; offset?: number }) =>
    fetchApi<{ total: number; items: InvestigationRecord[] }>(`/investigations${query(params)}`),
  getInvestigation: (id: string) => fetchApi<InvestigationDetail>(`/investigations/${id}`),
  deleteInvestigation: (id: string) => fetchApi<void>(`/investigations/${id}`, { method: 'DELETE' }),
  importAlertFile: (file: File) => {
    const form = new FormData(); form.append('alerts_file', file);
    return fetchApi<AlertImportResponse>('/alerts/import', { method: 'POST', body: form });
  },
  startAlertInvestigation: (alerts: Record<string, unknown>[], sourceType: 'wazuh' | 'import' = 'import') =>
    fetchApi<{ id: string; status: string }>('/investigations/alerts', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alerts, source_type: sourceType }),
    }),
  uploadPcap: (file: File) => {
    const form = new FormData(); form.append('file', file);
    return fetchApi<{ id: string; status: string }>('/investigations/pcap', { method: 'POST', body: form });
  },
  downloadReport: async (id: string) => {
    const response = await fetch(`${BASE_URL}/investigations/${id}/report.pdf`);
    if (!response.ok) throw new Error(`Report download failed (${response.status})`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = `investigation-${id}.pdf`; anchor.click();
    URL.revokeObjectURL(url);
  },
  saveDetectionSettings: (values: Record<string, unknown>) => fetchApi('/settings/detection', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values }),
  }),
  resetDetectionSettings: () => fetchApi('/settings/detection', { method: 'DELETE' }),
};
