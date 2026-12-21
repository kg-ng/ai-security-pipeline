export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  source: "dependency-audit" | "secret-scan" | "code-pattern-scan"
    | "agent-text-scan"
    | "agent-config-scan"
    | "install-script-scan"
    | "workflow-scan";
  title: string;
  description: string;
  severity: Severity;
  location?: string;
}

export interface TriagedFinding extends Finding {
  priority: number; // 1 (fix now) – 5 (backlog)
  recommendation: string;
}

export interface ScanResult {
  findings: Finding[];
  scannedAt: string;
}
