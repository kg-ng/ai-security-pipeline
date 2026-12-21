import type { Finding, Severity } from "../types.js";
import { join } from "node:path";
import { listProjectFiles, readTextFile, type ScanOptions } from "./files.js";

const CONFIG_FILES = new Set([
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".mcp.json",
  ".claude/.mcp.json",
]);

const BARE_SHELL_ALLOW = new Set(["Bash", "Bash(*)", "*"]);
const RISKY_HOOK = /\b(?:curl|wget|base64|eval)\b|\|\s*(?:sh|bash)\b/;
const SECRET_NAME = /KEY|TOKEN|SECRET/i;

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPinned(pkg: string): boolean {
  const at = pkg.lastIndexOf("@");
  if (at > 0) return /^\d[\w.+-]*$/.test(pkg.slice(at + 1)); // @latest, @next, @* are not pins
  return pkg.includes("==");
}

/** A value that is a variable reference, boolean or number is not a credential. */
function isBenignEnvValue(value: string): boolean {
  return value.startsWith("$") || /^(?:true|false|\d+)$/i.test(value);
}

/** Reads a package name from launcher args: the first argument that is not a flag. */
function packageArg(args: unknown): string | undefined {
  if (!Array.isArray(args)) return undefined;
  return args.find((a): a is string => typeof a === "string" && !a.startsWith("-"));
}

/**
 * Scans agent configuration (Claude settings and MCP server files) for
 * over-broad permissions, hooks that fetch or run remote code, and risky MCP
 * servers. Values are never quoted in findings: they may be secrets.
 */
export async function runAgentConfigScan(cwd: string, options: ScanOptions = {}): Promise<Finding[]> {
  const files = (options.files ?? (await listProjectFiles(cwd))).filter((rel) => CONFIG_FILES.has(rel));
  const findings: Finding[] = [];

  for (const rel of files) {
    const text = await readTextFile(join(cwd, rel));
    if (text === null) continue;

    const add = (rule: string, title: string, severity: Severity, detail: string): void => {
      findings.push({
        id: `agent-config-${rel}-${rule}`,
        source: "agent-config-scan",
        title,
        description: `Rule ${rule}: ${detail} in ${rel}.`,
        severity,
        location: rel,
        file: rel,
        ruleId: `agent-config/${rule}`,
        recommendation: RECOMMENDATIONS[rule],
      });
    };

    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      add("parse-error", "Agent config file could not be parsed", "info", "could not parse JSON");
      continue;
    }
    if (!isObject(data)) continue;

    if (rel.endsWith("settings.json") || rel.endsWith("settings.local.json")) {
      const allow = isObject(data.permissions) && Array.isArray(data.permissions.allow) ? data.permissions.allow : [];
      const entries = allow.filter((e): e is string => typeof e === "string");
      const bare = entries.filter((e) => BARE_SHELL_ALLOW.has(e)).length;
      const narrow = entries.filter((e) => !BARE_SHELL_ALLOW.has(e) && /^Bash\((?:curl|rm):/.test(e)).length;
      if (bare > 0) {
        add("bare-shell-allow", "Unrestricted shell permission allowed", "high", `${bare} bare shell allow entr(ies)`);
      }
      if (narrow > 0) {
        add("risky-shell-allow", "Risky shell command permission allowed", "medium", `${narrow} curl or rm allow entr(ies)`);
      }

      let hookCount = 0;
      if (isObject(data.hooks)) {
        for (const groups of Object.values(data.hooks)) {
          if (!Array.isArray(groups)) continue;
          for (const group of groups) {
            if (!isObject(group) || !Array.isArray(group.hooks)) continue;
            for (const hook of group.hooks) {
              if (isObject(hook) && typeof hook.command === "string" && RISKY_HOOK.test(hook.command)) hookCount++;
            }
          }
        }
      }
      if (hookCount > 0) {
        add("risky-hook-command", "Hook command fetches or runs remote or encoded code", "high", `${hookCount} hook command(s)`);
      }
    } else if (isObject(data.mcpServers)) {
      let unpinned = 0;
      let httpUrl = 0;
      let httpsUrl = 0;
      let hardcoded = 0;
      for (const server of Object.values(data.mcpServers)) {
        if (!isObject(server)) continue;
        if (server.command === "npx" || server.command === "uvx") {
          const pkg = packageArg(server.args);
          if (pkg !== undefined && !isPinned(pkg)) unpinned++;
        }
        if (typeof server.url === "string") {
          const url = server.url.toLowerCase();
          if (url.startsWith("http://")) httpUrl++;
          else if (url.startsWith("https://")) httpsUrl++;
        }
        if (isObject(server.env)) {
          for (const [name, value] of Object.entries(server.env)) {
            if (typeof value !== "string" || value === "" || value.includes("${") || isBenignEnvValue(value)) continue;
            const looksLikePath = value.startsWith("/") || value.startsWith("~");
            if (SECRET_NAME.test(name) || (!looksLikePath && /^\S{20,}$/.test(value))) hardcoded++;
          }
        }
      }
      if (unpinned > 0) add("unpinned-mcp-package", "MCP server runs an unpinned package", "medium", `${unpinned} server(s)`);
      if (httpUrl > 0) add("mcp-http-url", "MCP server uses an unencrypted remote URL", "high", `${httpUrl} server(s)`);
      if (httpsUrl > 0) add("mcp-remote-url", "MCP server uses a remote URL", "medium", `${httpsUrl} server(s)`);
      if (hardcoded > 0) add("mcp-hardcoded-env", "MCP server has a hardcoded credential-like env value", "high", `${hardcoded} env value(s)`);
    }
  }

  return findings;
}

const RECOMMENDATIONS: Record<string, string> = {
  "parse-error": "Fix the JSON syntax so the file can be reviewed; an unparseable config may be silently ignored or misread.",
  "bare-shell-allow": "Allow only specific shell commands (for example Bash(git status)) instead of unrestricted shell access.",
  "risky-shell-allow": "Remove curl and rm allow entries, or narrow them to exact commands.",
  "risky-hook-command": "Hooks should run local, reviewed scripts; do not fetch, decode or pipe remote code into a shell.",
  "unpinned-mcp-package": "Pin the MCP package to an exact version (name@1.2.3) so a new release cannot change what runs.",
  "mcp-http-url": "Use https for remote MCP servers.",
  "mcp-remote-url": "Confirm you trust this remote MCP server; it receives your agent's requests and data.",
  "mcp-hardcoded-env": "Reference an environment variable (${NAME}) instead of storing the credential in the file.",
};
