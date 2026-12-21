import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runSecretScan } from "../scanners/secretScan.js";

const FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP";
const FAKE_GITHUB_TOKEN = "ghp_" + "a".repeat(40);

let dir: string;

afterEach(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
});

describe("runSecretScan", () => {
  it("flags an AWS access key committed to source", async () => {
    dir = await mkdtemp(join(tmpdir(), "ai-sec-"));
    // Built at runtime so this source file does not itself match the AWS key pattern.
    await writeFile(join(dir, "config.ts"), `const key = "${FAKE_AWS_KEY}";\n`);

    const findings = await runSecretScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("critical");
    expect(findings[0].title).toContain("AWS Access Key");
  });

  it("flags a token committed inside a test file", async () => {
    dir = await mkdtemp(join(tmpdir(), "ai-sec-"));
    await writeFile(join(dir, "leak.test.ts"), `const t = "${FAKE_GITHUB_TOKEN}";\n`);

    const findings = await runSecretScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].title).toContain("GitHub Token");
    expect(findings[0].location).toBe("leak.test.ts");
  });

  // Fixtures are split literals built at run time so this file does not match its own scan.
  const cases: Array<[string, string]> = [
    ["Anthropic API Key", "sk-" + "ant-" + "api03-" + "A".repeat(90)],
    ["OpenAI API Key", "sk-" + "proj-" + "a1_".repeat(20)],
    ["OpenAI API Key", "sk-" + "a1".repeat(24)],
    ["Google API Key", "AI" + "za" + "B".repeat(35)],
    ["Stripe Live Key", "sk" + "_live_" + "c".repeat(24)],
    ["npm Token", "npm" + "_" + "d".repeat(36)],
    ["PyPI Token", "pypi-" + "AgEIcHlwaS5vcmc" + "e".repeat(60)],
    ["Slack Webhook", "https://hooks." + "slack.com/services/" + "T0123ABCD/B0123ABCD/" + "f".repeat(24)],
    ["JWT Bearer String", "ey" + "J" + "a".repeat(12) + ".ey" + "J" + "b".repeat(12) + "." + "c".repeat(12)],
  ];

  it.each(cases)("flags a %s", async (name, secret) => {
    dir = await mkdtemp(join(tmpdir(), "ai-sec-"));
    await writeFile(join(dir, "leak.txt"), `value ${secret}\n`);

    const findings = await runSecretScan(dir);

    expect(findings.map((f) => f.title).join(" ")).toContain(name);
    for (const f of findings) {
      expect(f.description).not.toContain(secret);
      expect(f.title).not.toContain(secret);
    }
  });

  it("does not flag short or unrelated sk- strings", async () => {
    dir = await mkdtemp(join(tmpdir(), "ai-sec-"));
    await writeFile(join(dir, "ok.txt"), "sk-learn task-force sk-short\n");

    expect(await runSecretScan(dir)).toHaveLength(0);
  });

  it("returns no findings for clean source", async () => {
    dir = await mkdtemp(join(tmpdir(), "ai-sec-"));
    await writeFile(join(dir, "index.ts"), 'export const greeting = "hello world";\n');

    const findings = await runSecretScan(dir);

    expect(findings).toHaveLength(0);
  });
});
