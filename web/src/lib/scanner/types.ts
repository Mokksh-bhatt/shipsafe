export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type CheckCategory =
  | "headers"
  | "leaks"
  | "exposure"
  | "supabase"
  | "webhooks";

export type PlanTier = "free" | "pro" | "agency";

export interface Finding {
  id: string;
  category: CheckCategory;
  severity: Severity;
  title: string;
  summary: string;
  evidence: string;
  remediation: string;
  agentFixPrompt: string;
  fileHints: string[];
}

export interface DiscoveredSupabase {
  url: string;
  anonKey: string;
  source: string;
}

export interface ScanOptions {
  tier?: PlanTier;
  checks?: CheckCategory[];
  supabaseUrl?: string;
  supabaseAnonKey?: string;
  includeRemediationPrompts?: boolean;
  timeoutMs?: number;
}

export interface ScanResult {
  targetUrl: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: string;
  findings: Finding[];
  totalFindings: number;
  lockedCount: number;
  checksRun: CheckCategory[];
  meta: {
    httpStatus: number;
    finalUrl: string;
    bundlesScanned: number;
    supabaseDetected: boolean;
    tierApplied: PlanTier;
  };
}
