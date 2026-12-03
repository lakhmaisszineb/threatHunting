export type InvestigationMode = "proactive_hunting" | "alert_triggered";
export type InvestigationStatus = "queued" | "running" | "completed" | "failed";
export type Severity = "low" | "medium" | "high" | "critical" | "none";
export type Confidence = "low" | "medium" | "high" | "unknown";

export interface InvestigationRecord {
  id: string;
  mode: InvestigationMode;
  status: InvestigationStatus;
  source: { type: string; file?: string; alert_count?: number };
  highest_severity: Severity;
  behaviors: string[];
  created_at: string;
  updated_at: string;
  current_step: string | null;
  steps: InvestigationStep[];
  alert_count: number;
  confidence: Confidence | null;
  error: string | null;
}

export interface InvestigationStep {
  name: string;
  status: 'pending' | 'running' | 'done' | 'failed';
  started_at: string | null;
  finished_at: string | null;
}

export interface InvestigationDetail extends InvestigationRecord { report?: InvestigationReport | null }

export interface InvestigationReport {
  meta: {
    generated_at: string;
    version: string;
    type: string;
    mode: InvestigationMode;
    source: Record<string, unknown>;
  };
  summary: string | Record<string, unknown>;
  highest_severity: Severity;
  observed_facts: Record<string, unknown>[];
  suspicious_behaviors: {
    behavior: string;
    alert_count: number;
    max_severity: Severity;
    confidence: Confidence;
    rules: string[];
    source_ips: string[];
    criteria: string;
  }[];
  alerts: Record<string, unknown>[];
  hypotheses: { hypothesis: string; confidence: Confidence }[];
  network_analysis: { analyses: Record<string, unknown>[] };
  ioc_findings: {
    value: string;
    type: string;
    cti_status: string;
    cti?: { verdict: string; details?: string };
  }[];
  cti_summary: {
    statuses: Record<string, number>;
    flagged: { value: string; type: string; verdict: string }[];
  };
  mitre_mappings: {
    technique_id: string;
    technique_name: string;
    attack_data: "verified" | "unverified";
  }[];
  consistency_checks: { code: string; level: string; message: string }[];
  conclusion: string;
  confidence: Confidence;
  limitations: string[];
  recommendations: string[];
}

export interface AlertImportResponse { alerts: Record<string, unknown>[]; skipped: number }
export interface WazuhStatus { configured: boolean; reachable: boolean | null; error: { kind: string; message: string } | null }

export interface StatsResponse {
  total_investigations: number;
  by_status: Record<string, number>;
  by_mode: Record<string, number>;
  total_alerts: number;
  severity_distribution: Record<string, number>;
  behavior_distribution: Record<string, number>;
  investigations_per_day: { date: string; count: number }[];
  recent: InvestigationRecord[];
}

export interface SettingsResponse {
  zeek: { installed: boolean; path: string | null };
  mitre: { techniques_loaded: number };
  cti: { virustotal_configured: boolean; max_lookups: number };
  wazuh: { configured: boolean; host: string | null; index: string; tls_verification: boolean };
  limits: { max_pcap_mb: number };
  detection: { overrides: Record<string, unknown>; effective: Record<string, unknown> };
}
