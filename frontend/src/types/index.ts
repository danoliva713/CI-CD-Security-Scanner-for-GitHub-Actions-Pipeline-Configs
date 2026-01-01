export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface Scan {
  id: number;
  repo_path: string;
  status: ScanStatus;
  created_at: string;
  completed_at: string | null;
  error_message: string | null;
  files_scanned: number;
  summary: ScanSummary;
}

export interface Finding {
  id: number;
  scan_id: number;
  rule_id: string;
  rule_title: string;
  severity: Severity;
  file_path: string;
  line_number: number | null;
  line_end: number | null;
  description: string;
  why_matters?: string;
  how_to_fix?: string;
  code_excerpt?: string;
  references?: string;
}

export interface ScanCreateRequest {
  repo_path: string;
  file_types?: string[];
  strictness?: 'baseline' | 'strict';
}
