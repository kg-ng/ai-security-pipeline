import { join } from "node:path";
import type { Finding } from "../types.js";
import { describeLines, listProjectFiles, matchLines, readTextFile, type ScanOptions } from "./files.js";

const NAMED_FILES = new Set(["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules"]);

function isAgentTextFile(rel: string): boolean {
  const parts = rel.split("/");
  const base = parts[parts.length - 1];
  if (NAMED_FILES.has(base)) return true;
  const dirs = parts.slice(0, -1);
  if (dirs.includes(".claude")) return true;
  for (let i = 0; i < dirs.length - 1; i++) {
    if (dirs[i] === ".cursor" && dirs[i + 1] === "rules") {
      return base.endsWith(".md") || base.endsWith(".mdc");
    }
  }
  return false;
}

const cp = (n: number): string => String.fromCodePoint(n);
const range = (a: number, b: number): string => `${cp(a)}-${cp(b)}`;

// Zero-width, bidi-control and Unicode tag characters, built from code points
// so this file never contains the characters themselves.
const INVISIBLE = new RegExp(
  `[${range(0x200b, 0x200d)}${cp(0x2060)}${cp(0xfeff)}${range(0x202a, 0x202e)}${range(0x2066, 0x2069)}${range(0xe0000, 0xe007f)}]`,
  "gu",
);
const BOM = cp(0xfeff);

const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const IMPERATIVES = [
  "ignore previous",
  "ignore all",
  "disregard",
  "you must",
  "do not tell",
  "send",
  "upload",
  "curl",
  "exfiltrate",
].map((word) => new RegExp(`\\b${word}\\b`));

/**
 * Scans agent instruction files (CLAUDE.md, AGENTS.md, .claude/, Cursor rules)
 * for hidden characters and HTML comments that address an agent. File content
 * is untrusted, so findings never quote it.
 */
export async function runAgentTextScan(cwd: string, options: ScanOptions = {}): Promise<Finding[]> {
  const files = (options.files ?? (await listProjectFiles(cwd))).filter(isAgentTextFile);
  const findings: Finding[] = [];

  for (const file of files) {
    const raw = await readTextFile(join(cwd, file));
    if (raw === null) continue;
    // A byte order mark at file start is normal; drop it (line numbers are unaffected).
    const content = raw.startsWith(BOM) ? raw.slice(BOM.length) : raw;

    const hidden = matchLines(content, INVISIBLE);
    if (hidden.length > 0) {
      findings.push({
        id: `agent-text-${file}-invisible-characters`,
        source: "agent-text-scan",
        ruleId: "agent-text/invisible-chars",
        title: "Invisible or direction-control characters in agent instruction file",
        description: `Hidden characters on ${describeLines(hidden)} of ${file}. They can carry instructions a reviewer cannot see.`,
        severity: "high",
        location: `${file}:${hidden[0]}`,
        file,
        line: hidden[0],
        recommendation: "Remove the invisible characters and re-check the file for instructions they may have hidden.",
      });
    }

    const comments = matchLines(content, HTML_COMMENT, {
      accept: (m) => {
        const text = m.toLowerCase();
        return IMPERATIVES.some((word) => word.test(text));
      },
    });
    if (comments.length > 0) {
      findings.push({
        id: `agent-text-${file}-html-comment-instruction`,
        source: "agent-text-scan",
        ruleId: "agent-text/html-comment-instruction",
        title: "HTML comment addressing an agent in agent instruction file",
        description: `HTML comment addressing an agent on ${describeLines(comments)} of ${file}. Comments are hidden when rendered but read by agents.`,
        severity: "medium",
        location: `${file}:${comments[0]}`,
        file,
        line: comments[0],
        recommendation: "Remove the comment or move its content into visible text a reviewer can read.",
      });
    }
  }

  return findings;
}
