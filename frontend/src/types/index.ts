export type InvestigationMode = "proactive_hunting" | "alert_triggered" | "continuous_monitoring";
export type InvestigationStatus = "queued" | "running" | "completed" | "failed";
export type Severity = "low" | "medium" | "high" | "critical" | "none";
export type Confidence = "low" | "medium" | "high" | "unknown";
export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface InvestigationRecord {
  id: string;
  mode: InvestigationMode;
  status: InvestigationStatus;
  source: { type: string; file?: string; alert_count?: number; entity?: string; event_count?: number };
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

export interface InvestigationDetail extends InvestigationRecord {
  report?: InvestigationReport | null;
  evidence?: Record<string, unknown>[];
}

export interface InvestigationReport {
  meta: {
    generated_at: string;
    version: string;
    type: string;
    mode: InvestigationMode;
    source: Record<string, unknown>;
    llm_assisted?: boolean;
  };
  summary: string | Record<string, unknown>;
  llm_analyst_note?: string | null;
  highest_severity: Severity;
  observed_facts: Record<string, unknown>[];
  confirmed_findings?: Record<string, unknown>[];
  suspicious_observations?: Record<string, unknown>[];
  unverified_hypotheses?: Record<string, unknown>[];
  missing_evidence?: string[];
  recommended_next_steps?: string[];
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
  hypotheses: { id?: string; title?: string; hypothesis?: string; description?: string; confidence?: Confidence }[];
  network_analysis: { analyses: Record<string, unknown>[] };
  ioc_findings: {
    value: string;
    type: string;
    cti_status: string;
    cti_sources?: string[];
    cti?: { verdict: string; details?: string; owner?: string };
  }[];
  cti_summary: {
    statuses: Record<string, number>;
    flagged: { value: string; type: string; verdict: string }[];
  };
  mitre_mappings: {
    technique_id: string;
    technique_name: string | null;
    tactic?: string | null;
    description?: string | null;
    url?: string | null;
    justification?: string;
    confidence?: Confidence;
    attack_data: "verified" | "stix_unavailable" | "unverified";
  }[];
  consistency_checks: { code: string; level: string; message: string }[];
  conclusion: string;
  confidence: Confidence;
  limitations: string[];
  recommendations: string[];
}

export interface AlertImportResponse { alerts: Record<string, unknown>[]; skipped: number }
export interface WazuhStatus { configured: boolean; reachable: boolean | null; error: { kind: string; message: string } | null }

export interface MonitoringStatus {
  running: boolean;
  interval_seconds: number;
  min_trigger_score: number;
  min_correlated_alerts: number;
  last_tick_at: string | null;
  last_summary: Record<string, unknown> | null;
}

export interface StatsResponse {
  total_investigations: number;
  by_status: Record<string, number>;
  by_mode: Record<string, number>;
  total_alerts: number;
  open_alerts?: number;
  total_events?: number;
  total_sources?: number;
  healthy_sources?: number;
  monitoring_running?: boolean;
  severity_distribution: Record<string, number>;
  behavior_distribution: Record<string, number>;
  investigations_per_day: { date: string; count: number }[];
  recent: InvestigationRecord[];
}

export interface SettingsResponse {
  zeek: { installed: boolean; path: string | null };
  mitre: { techniques_loaded: number };
  cti: {
    virustotal_configured: boolean;
    threatfox_enabled?: boolean;
    local_iocs_count?: number;
    max_lookups: number;
  };
  llm?: { enabled: boolean; model: string | null };
  wazuh: { configured: boolean; host: string | null; index: string; tls_verification: boolean };
  monitoring?: MonitoringStatus;
  limits: { max_pcap_mb: number; retention_days?: number };
  detection: { overrides: Record<string, unknown>; effective: Record<string, unknown> };
}

export interface SourceRecord {
  id: string;
  name: string;
  type: string;
  config: Record<string, unknown>;
  enabled: boolean;
  status: string;
  last_error: string | null;
  last_success_at: string | null;
  checkpoint: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface NormalizedEventRecord {
  id: string;
  fingerprint: string;
  source_id: string | null;
  import_id: string | null;
  source_type: string;
  event_type: string;
  timestamp: string | null;
  ingested_at: string;
  severity: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  hostname: string | null;
  username: string | null;
  description: string | null;
  raw_event: unknown;
  normalized_fields: Record<string, unknown>;
}

export interface AlertRecord {
  id: string;
  status: AlertStatus;
  rule?: string;
  behavior?: string;
  severity: string;
  confidence?: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  description?: string;
  investigation_id: string;
  investigation_mode?: string;
  investigated_at: string;
  recommended_steps?: string[];
  evidence?: Record<string, unknown>;
}

export interface LocalIOCEntry {
  id: string;
  type: "ip" | "domain" | "url" | "hash" | "unknown";
  value: string;
  verdict: "malicious" | "suspicious" | "benign";
  source: string;
  description?: string;
  created_at?: string;
}

export interface FileImportRecord {
  id: string;
  filename: string;
  size_bytes: number;
  detected_format: string | null;
  status: string;
  events_total: number;
  events_new: number;
  error: string | null;
  created_at: string;
}
