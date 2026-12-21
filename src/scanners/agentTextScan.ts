import type { Finding } from "../types.js";
import { readSmallFile, relPosix, walkMatching } from "./walk.js";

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
const FEFF = 0xfeff;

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

function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

/**
 * Scans agent instruction files (CLAUDE.md, AGENTS.md, .claude/, Cursor rules)
 * for hidden characters and HTML comments that address an agent. File content
 * is untrusted, so findings never quote it.
 */
export async function runAgentTextScan(cwd: string): Promise<Finding[]> {
  const files = await walkMatching(cwd, isAgentTextFile);
  const findings: Finding[] = [];

  for (const file of files) {
    const content = await readSmallFile(file);
    if (content === null) continue;
    const rel = relPosix(cwd, file);

    let count = 0;
    let firstIndex = -1;
    for (const m of content.matchAll(INVISIBLE)) {
      if (m.index === 0 && m[0].codePointAt(0) === FEFF) continue; // byte order mark
      count++;
      if (firstIndex < 0) firstIndex = m.index;
    }
    if (count > 0) {
      findings.push({
        id: `agent-text-${rel}-invisible-characters`,
        source: "agent-text-scan",
        title: "Invisible or direction-control characters in agent instruction file",
        description: `Rule invisible-characters: ${count} occurrence(s) in ${rel}, first at line ${lineOf(content, firstIndex)}. Hidden characters can carry instructions a reviewer cannot see.`,
        severity: "high",
        location: rel,
      });
    }

    let commentCount = 0;
    let firstComment = -1;
    for (const m of content.matchAll(HTML_COMMENT)) {
      const text = m[1].toLowerCase();
      if (IMPERATIVES.some((word) => word.test(text))) {
        commentCount++;
        if (firstComment < 0) firstComment = m.index ?? 0;
      }
    }
    if (commentCount > 0) {
      findings.push({
        id: `agent-text-${rel}-html-comment-instruction`,
        source: "agent-text-scan",
        title: "HTML comment addressing an agent in agent instruction file",
        description: `Rule html-comment-instruction: ${commentCount} comment(s) in ${rel}, first at line ${lineOf(content, firstComment)}. Comments are hidden when rendered but read by agents.`,
        severity: "medium",
        location: rel,
      });
    }
  }

  return findings;
}
