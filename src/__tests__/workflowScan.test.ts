import { mkdir, mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runWorkflowScan } from "../scanners/workflowScan.js";

let dir: string;

afterEach(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
});

async function setup(files: Record<string, string>): Promise<void> {
  dir = await mkdtemp(join(tmpdir(), "ai-sec-workflow-"));
  for (const [name, body] of Object.entries(files)) {
    const full = join(dir, name);
    await mkdir(join(full, ".."), { recursive: true });
    await writeFile(full, body);
  }
}

// Expressions are built from parts so this file never holds one whole.
const expr = (inner: string): string => ["$", "{{ ", inner, " }}"].join("");
const SHA = "a".repeat(40);
const WF = ".github/workflows/ci.yml";

const head = ["name: ci", "on: pull_request", "permissions:", "  contents: read", "jobs:", "  a:", "    runs-on: ubuntu-latest", "    steps:"];

describe("runWorkflowScan", () => {
  it("flags an untrusted expression in a single-line run as high", async () => {
    await setup({ [WF]: [...head, "      - run: echo " + expr("github.event.pull_request.title")].join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("high");
    expect(findings[0].source).toBe("workflow-scan");
    expect(findings[0].location).toBe(`${WF}:9`);
    expect(findings[0].file).toBe(WF);
    expect(findings[0].line).toBe(9);
    expect(findings[0].ruleId).toBe("workflow/run-injection");
    expect(findings[0].recommendation).toBeTruthy();
    expect(findings[0].description).toContain("first at line 9");
    expect(findings[0].description).not.toContain("echo");
  });

  it("flags an untrusted expression inside a run block as high", async () => {
    const lines = [...head, "      - run: |", "          echo " + expr("inputs.name"), "      - name: after"];
    await setup({ [WF]: lines.join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("high");
    expect(findings[0].description).toContain("first at line 10");
  });

  it("flags an untrusted expression in an AI action input as high", async () => {
    const lines = [
      ...head,
      "      - uses: anthropics/claude-code-action@" + SHA,
      "        with:",
      "          prompt: " + expr("github.event.issue.body"),
    ];
    await setup({ [WF]: lines.join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("high");
    expect(findings[0].id).toContain("ai-input-injection");
  });

  it("flags pull_request_target with a head checkout as critical", async () => {
    const lines = [
      "on:",
      "  pull_request_target:",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@" + SHA,
      "        with:",
      "          ref: " + expr("github.event.pull_request.head.sha"),
    ];
    await setup({ [WF]: lines.join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("critical");
    expect(findings[0].description).toContain("trigger at line 2, checkout ref at line 10");
  });

  it("does not flag a head ref in a non-checkout step", async () => {
    const lines = [
      "on:",
      "  pull_request_target:",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@" + SHA,
      "      - uses: actions/cache@" + SHA,
      "        with:",
      "          ref: " + expr("github.event.pull_request.head.sha"),
    ];
    await setup({ [WF]: lines.join("\n") });

    expect(await runWorkflowScan(dir)).toEqual([]);
  });

  it("flags unpinned actions once per file as low and skips local and docker uses", async () => {
    const lines = [
      ...head,
      "      - uses: actions/checkout@v4",
      "      - uses: actions/setup-node@v4",
      "      - uses: ./local-action",
      "      - uses: docker://alpine:3",
      "      - uses: actions/cache@" + SHA,
    ];
    await setup({ [WF]: lines.join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("low");
    expect(findings[0].description).toContain("2 occurrence(s)");
  });

  it("flags a missing top-level permissions key as medium", async () => {
    await setup({ [WF]: ["name: ci", "on: push", "jobs:", "  a:", "    steps:", "      - run: echo hi"].join("\n") });

    const findings = await runWorkflowScan(dir);

    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("medium");
  });

  it("honours the inline ignore marker on the line above", async () => {
    const marker = ["ai-security", "-ignore"].join("");
    const lines = [...head, "      # " + marker, "      - run: echo " + expr("github.event.pull_request.title")];
    await setup({ [WF]: lines.join("\n") });

    expect(await runWorkflowScan(dir)).toEqual([]);
  });

  it("uses the supplied file list instead of walking", async () => {
    await setup({ [WF]: ["name: ci", "on: push", "jobs: {}"].join("\n") });

    expect(await runWorkflowScan(dir, { files: [] })).toEqual([]);
  });

  it("ignores yml files outside .github/workflows", async () => {
    await setup({ "other/ci.yml": "      - run: echo " + expr("github.event.pull_request.title") });

    expect(await runWorkflowScan(dir)).toEqual([]);
  });

  it("reports nothing for a clean workflow that passes input through env", async () => {
    const lines = [
      ...head,
      "      - uses: actions/checkout@" + SHA,
      "      - name: safe",
      "        env:",
      "          TITLE: " + expr("github.event.pull_request.title"),
      '        run: echo "$TITLE"',
    ];
    await setup({ [WF]: lines.join("\n") });

    expect(await runWorkflowScan(dir)).toEqual([]);
  });
});
