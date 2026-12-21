import type { Finding, Severity } from "../types.js";
import { readSmallFile, relPosix, walkMatching } from "./walk.js";

const LIFECYCLE_SCRIPTS = ["preinstall", "install", "postinstall", "prepare", "prepublish"];
const DEP_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"];
const RISKY_SCRIPT = /\b(?:curl|wget|base64|eval)\b|\|\s*(?:sh|bash)\b/;
const REMOTE_SPEC = /^(?:github:|git\+|git:\/\/|https?:\/\/)/i;
const SHORTHAND_SPEC = /^[A-Za-z0-9][\w.-]*\/[\w.-]+(?:#.*)?$/;

const ADVICE = "Install scripts run on the machine at install time. Install with `npm ci --ignore-scripts`.";

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** 1-based line of the first quoted occurrence of a key, or undefined. */
function lineOf(text: string, key: string): number | undefined {
  const at = text.indexOf(JSON.stringify(key));
  return at < 0 ? undefined : text.slice(0, at).split("\n").length;
}

/**
 * Scans package.json files for install-time scripts and dependencies fetched
 * from a git or URL source. Script text and specs are never quoted in findings.
 */
export async function runInstallScriptScan(cwd: string): Promise<Finding[]> {
  const files = await walkMatching(cwd, (rel) => rel === "package.json" || rel.endsWith("/package.json"));
  const findings: Finding[] = [];

  for (const file of files) {
    const text = await readSmallFile(file);
    if (text === null) continue;
    const rel = relPosix(cwd, file);

    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      continue;
    }
    if (!isObject(data)) continue;

    const add = (rule: string, title: string, severity: Severity, detail: string, line?: number): void => {
      findings.push({
        id: `install-script-${rel}-${rule}`,
        source: "install-script-scan",
        title,
        description: `Rule ${rule}: ${detail} in ${rel}${line ? ` at line ${line}` : ""}. ${ADVICE}`,
        severity,
        location: rel,
      });
    };

    if (isObject(data.scripts)) {
      for (const name of LIFECYCLE_SCRIPTS) {
        const script = data.scripts[name];
        if (typeof script !== "string") continue;
        const risky = RISKY_SCRIPT.test(script);
        add(
          `lifecycle-${name}`,
          risky ? "Install-time script fetches or runs remote or encoded code" : "Install-time script defined",
          risky ? "high" : "medium",
          `${name} script`,
          lineOf(text, name),
        );
      }
    }

    let remoteCount = 0;
    let firstLine: number | undefined;
    for (const section of DEP_SECTIONS) {
      const deps = data[section];
      if (!isObject(deps)) continue;
      for (const [depName, spec] of Object.entries(deps)) {
        if (typeof spec !== "string") continue;
        if (REMOTE_SPEC.test(spec) || SHORTHAND_SPEC.test(spec)) {
          remoteCount++;
          const line = lineOf(text, depName);
          if (line !== undefined && (firstLine === undefined || line < firstLine)) firstLine = line;
        }
      }
    }
    if (remoteCount > 0) {
      add("remote-dependency", "Dependency installed from a git or URL source", "medium", `${remoteCount} dependency spec(s)`, firstLine);
    }
  }

  return findings;
}
