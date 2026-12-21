import type { TriagedFinding } from "./types.js";

const SEVERITY_EMOJI: Record<TriagedFinding["severity"], string> = {
  critical: "🔴",
  high: "🟠",
  medium: "🟡",
  low: "🔵",
  info: "⚪",
};

/** Finding fields can come from scanned file names or LLM output; keep them inside one table cell. */
function cell(text: string): string {
  return neutralize(text).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/**
 * Makes untrusted text inert in a PR comment: no pings, links, images, HTML or headings.
 * A zero-width space after "@" stops mentions; markup characters become entities.
 */
function neutralize(text: string): string {
  return text
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/@/g, "@\u200B")
    .replace(/!\[/g, "!&#91;")
    .replace(/\[/g, "&#91;")
    .replace(/\]/g, "&#93;")
    .replace(/`/g, "&#96;")
    .replace(/\b(https?|ftp):\/\//gi, "$1&#58;//")
    .replace(/\bwww\./gi, "www&#46;")
    .replace(/(^|\s)#/g, "$1&#35;");
}

/** Renders triaged findings as a Markdown report suitable for a PR comment or CI artifact. */
export function renderMarkdownReport(findings: TriagedFinding[], scannedAt: string): string {
  if (findings.length === 0) {
    return `## 🛡️ AI Security Pipeline Report\n\nNo findings — scan completed at ${scannedAt}.`;
  }

  const sorted = [...findings].sort((a, b) => a.priority - b.priority);
  const rows = sorted
    .map(
      (f) =>
        `| ${SEVERITY_EMOJI[f.severity]} ${f.severity} | ${f.priority} | ${cell(f.title)} | ${cell(f.recommendation)} | ${cell(f.location ?? "-")} |`,
    )
    .join("\n");

  const criticalCount = findings.filter((f) => f.severity === "critical").length;

  return [
    "## 🛡️ AI Security Pipeline Report",
    "",
    `Scanned at ${scannedAt} — ${findings.length} finding(s), ${criticalCount} critical.`,
    "",
    "| Severity | Priority | Finding | Recommendation | Location |",
    "| --- | --- | --- | --- | --- |",
    rows,
  ].join("\n");
}
