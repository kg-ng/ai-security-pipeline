# Proposed hardening for `.github/workflows/security-scan.yml`

This is a proposal for the owner to apply by hand. Agents do not edit `.github/`.

## SHAs: looked up 2026-12-21

These were looked up read-only on 2026-12-21 as the current tips of the major tags. Tags
move, so re-check each one when you apply this. A pin is a full commit SHA, with the tag
kept as a trailing comment (for example `actions/checkout@<SHA> # v4`). For an annotated
tag, follow the tag object to its commit SHA.

| Action | Tag | Full commit SHA |
| --- | --- | --- |
| actions/checkout | v4 | `11d5960a326750d5838078e36cf38b85af677262` |
| actions/setup-node | v4 | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| actions/github-script | v7 | `f28e40c7f34bde8b3046d885e986cb6290c5673b` |
| kg-ng/ai-security-pipeline (scanner checkout ref) | main | `b0c11b58e81728d3e89a2d5e6a32a65cde7fa69b` (commit on main at lookup time; the owner chooses the commit to pin) |

`actions/download-artifact` and `actions/upload-artifact` are not looked up here; pin them
after the owner approves them.

## Diff

```diff
-permissions:
-  contents: read
-  pull-requests: write
+permissions: {}

 jobs:
   scan:
     runs-on: ubuntu-latest
+    timeout-minutes: 15
+    permissions:
+      contents: read
     steps:
-      - uses: actions/checkout@v4
+      - uses: actions/checkout@<SHA> # v4
+        with:
+          persist-credentials: false

       - name: Checkout ai-security-pipeline
-        uses: actions/checkout@v4
+        uses: actions/checkout@<SHA> # v4
         with:
           repository: kg-ng/ai-security-pipeline
           path: .ai-security-pipeline
-          ref: main
+          ref: <full scanner commit SHA>
+          persist-credentials: false

-      - uses: actions/setup-node@v4
+      - uses: actions/setup-node@<SHA> # v4
         with:
           node-version: 20
```

The PR comment step needs `pull-requests: write`. Move it to a second job so the job that
runs `npm ci` and the scanner on untrusted code has only `contents: read`:

```diff
+  comment:
+    needs: scan
+    if: github.event_name == 'pull_request'
+    runs-on: ubuntu-latest
+    timeout-minutes: 5
+    permissions:
+      pull-requests: write
+    steps:
+      - uses: actions/download-artifact@<SHA> # pin after verifying
+        with:
+          name: report
+      - uses: actions/github-script@<SHA> # v7
+        with:
+          script: |
+            const fs = require('fs');
+            const report = fs.readFileSync('report.md', 'utf8');
+            await github.rest.issues.createComment({
+              issue_number: context.issue.number,
+              owner: context.repo.owner,
+              repo: context.repo.repo,
+              body: report,
+            });
```

The `scan` job then uploads `report.md` with `actions/upload-artifact` (also pinned) and
keeps the final "Fail if scan reported blocking findings" step. Both artifact actions are
extra packages in the supply chain, so the owner should approve them under the
dependency-trust rule before adding them. A simpler option is to keep one job and accept
`pull-requests: write` there, with the other items above.

Also note: a `pull_request` run from a fork gets a read-only token, so the comment step
cannot post there. Do not switch to `pull_request_target` to work around that.
