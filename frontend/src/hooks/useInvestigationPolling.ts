import { useState, useEffect, useCallback } from 'react';
import { api } from '../services/api';
import type { InvestigationDetail } from '../types';

export function useInvestigationPolling(id: string | null, intervalMs = 3000) {
  const [data, setData] = useState<InvestigationDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const fetchDetail = useCallback(async () => {
    if (!id) return;
    try {
      const result = await api.getInvestigation(id);
      setData(result);
      setError(null);
      setIsLoading(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch');
      setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    if (!id) return;
    const initial = window.setTimeout(fetchDetail, 0);
    return () => window.clearTimeout(initial);
  }, [id, fetchDetail]);

  useEffect(() => {
    if (!id || !data || data.status === 'completed' || data.status === 'failed') return;
    const timer = window.setTimeout(fetchDetail, intervalMs);
    return () => window.clearTimeout(timer);
  }, [id, data, intervalMs, fetchDetail]);

  return { data, error, isLoading, refetch: fetchDetail };
}
