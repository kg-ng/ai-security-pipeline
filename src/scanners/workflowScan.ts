import { join } from "node:path";
import type { Finding, Severity } from "../types.js";
import { INLINE_IGNORE_MARKER, listProjectFiles, readTextFile, type ScanOptions } from "./files.js";

// Built from parts so this file never holds the whole expression text.
const EXPR = new RegExp(["\\$\\{\\{\\s*(?:", "github\\.event\\.", "|github\\.head_ref", "|inputs\\.", ")"].join(""));
const HEAD_REF = /github\.event\.pull_request\.head|github\.head_ref/;
const KEY = /^(\s*)(-\s+)?([A-Za-z_-]+):(?:\s+(.*))?$/;
const SHA = /^[0-9a-f]{40}$/i;

const RECOMMENDATIONS: Record<string, string> = {
  "run-injection": "Pass the value through an env variable and read it as a shell variable instead of expanding it in the script.",
  "ai-input-injection": "Do not pass attacker-controlled text to an AI action; pass only trusted, reviewed inputs.",
  "pull-request-target-checkout": "Do not check out pull request code under pull_request_target, or run it without secrets and write permissions.",
  "unpinned-action": "Pin each action to a full 40-character commit SHA.",
  "missing-permissions": "Add a top-level permissions key with the least access the workflow needs (for example contents: read).",
};

function isWorkflow(rel: string): boolean {
  return /^\.github\/workflows\/[^/]+\.ya?ml$/.test(rel);
}

function isAiAction(uses: string): boolean {
  const action = uses.split("@")[0].toLowerCase();
  return /claude|copilot|openai|gemini/.test(action) || action.split(/[^a-z0-9]+/).includes("ai");
}

interface Hits {
  count: number;
  first: number;
}

/**
 * Scans GitHub Actions workflows (line based, no YAML parser) for script
 * injection, risky pull_request_target use, unpinned actions and missing
 * permissions. File content is never quoted in findings.
 */
export async function runWorkflowScan(cwd: string, options: ScanOptions = {}): Promise<Finding[]> {
  const files = (options.files ?? (await listProjectFiles(cwd))).filter(isWorkflow);
  const findings: Finding[] = [];

  for (const rel of files) {
    const text = await readTextFile(join(cwd, rel));
    if (text === null) continue;

    const lines = text.split(/\r?\n/);
    const suppressed = (lineNo: number): boolean =>
      lines[lineNo - 1].includes(INLINE_IGNORE_MARKER) || (lineNo > 1 && lines[lineNo - 2].includes(INLINE_IGNORE_MARKER));

    const add = (rule: string, title: string, severity: Severity, detail: string, line?: number): void => {
      findings.push({
        id: `workflow-${rel}-${rule}`,
        source: "workflow-scan",
        ruleId: `workflow/${rule}`,
        title,
        description: `Rule ${rule}: ${detail} in ${rel}.`,
        severity,
        location: line ? `${rel}:${line}` : rel,
        file: rel,
        ...(line ? { line } : {}),
        recommendation: RECOMMENDATIONS[rule],
      });
    };
    const hit = (h: Hits | null, line: number): Hits | null => {
      if (suppressed(line)) return h;
      return h ? { count: h.count + 1, first: h.first } : { count: 1, first: line };
    };
    const detail = (h: Hits): string => `${h.count} occurrence(s), first at line ${h.first}`;

    let runInjection: Hits | null = null;
    let aiInjection: Hits | null = null;
    let unpinned: Hits | null = null;
    let targetLine = 0;
    let headRef: number | null = null;
    let hasCheckout = false;
    let seenJobs = false;

    let runBlock: number | null = null;
    let aiStep: number | null = null;
    let withBlock: number | null = null;
    // Per-step state: a head ref counts only inside a `with:` block of a checkout step.
    let anyWith: number | null = null;
    let stepIndent = -1;
    let stepCheckout = false;
    let stepRef: number | null = null;
    const flushStep = (): void => {
      if (stepCheckout && stepRef !== null && headRef === null) headRef = stepRef;
      stepCheckout = false;
      stepRef = null;
    };

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (trimmed === "" || trimmed.startsWith("#")) continue;
      const lineNo = i + 1;
      const indent = raw.length - raw.trimStart().length;

      if (runBlock !== null && indent <= runBlock) runBlock = null;
      if (withBlock !== null && indent <= withBlock) withBlock = null;
      if (anyWith !== null && indent <= anyWith) anyWith = null;
      if (aiStep !== null && indent < aiStep) {
        aiStep = null;
        withBlock = null;
      }

      if (runBlock !== null) {
        if (EXPR.test(raw)) runInjection = hit(runInjection, lineNo);
        continue;
      }
      if (withBlock !== null && EXPR.test(raw)) aiInjection = hit(aiInjection, lineNo);

      if (indent === 0 && /^jobs\s*:/.test(raw)) seenJobs = true;
      if (!seenJobs && targetLine === 0 && /\bpull_request_target\b/.test(raw) && !suppressed(lineNo)) targetLine = lineNo;

      const m = KEY.exec(raw);
      if (!m) continue;
      const key = m[3];
      const value = (m[4] ?? "").trim();
      const keyCol = m[1].length + (m[2]?.length ?? 0);

      if (m[2] && (stepIndent < 0 || indent <= stepIndent)) {
        flushStep();
        stepIndent = indent;
      }
      if (key === "with" && value === "") anyWith = keyCol;

      if (key === "run") {
        if (EXPR.test(value)) runInjection = hit(runInjection, lineNo);
        if (value === "" || /^[|>]/.test(value)) runBlock = keyCol;
      } else if (key === "uses") {
        const uses = value.replace(/\s+#.*$/, "").replace(/^["']|["']$/g, "");
        if (/^actions\/checkout(?:@|$)/.test(uses)) {
          hasCheckout = true;
          stepCheckout = true;
        }
        if (uses !== "" && !uses.startsWith("./") && !uses.startsWith("docker://")) {
          const at = uses.lastIndexOf("@");
          if (at < 0 || !SHA.test(uses.slice(at + 1))) unpinned = hit(unpinned, lineNo);
        }
        if (isAiAction(uses)) aiStep = keyCol;
      } else if (key === "with" && aiStep !== null && value === "") {
        withBlock = keyCol;
      } else if (key === "ref" && HEAD_REF.test(value) && anyWith !== null && stepRef === null && !suppressed(lineNo)) {
        stepRef = lineNo;
      }
    }
    flushStep();

    if (runInjection) add("run-injection", "Untrusted expression used in a run step", "high", detail(runInjection), runInjection.first);
    if (aiInjection) add("ai-input-injection", "Untrusted expression passed to an AI action input", "high", detail(aiInjection), aiInjection.first);
    if (targetLine > 0 && hasCheckout && headRef !== null) {
      add("pull-request-target-checkout", "pull_request_target checks out untrusted pull request code", "critical", `trigger at line ${targetLine}, checkout ref at line ${headRef}`, headRef);
    }
    if (unpinned) add("unpinned-action", "Action not pinned to a full commit SHA", "low", detail(unpinned), unpinned.first);
    if (!/^permissions\s*:/m.test(text)) {
      add("missing-permissions", "Workflow has no top-level permissions", "medium", "no top-level permissions key");
    }
  }

  return findings;
}
