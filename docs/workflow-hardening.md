# Proposed hardening for `.github/workflows/security-scan.yml`

This is a proposal for the owner to apply by hand. Agents do not edit `.github/`.
It was re-checked against `origin/main` (b0c11b5) on 2026-12-21.

## Already done on main

- Every action is pinned to a full commit SHA with the tag as a comment: `actions/checkout`
  (v7.0.1), `actions/setup-node` (v7.1.0), `actions/upload-artifact` (v7.0.2) and
  `actions/github-script` (v9.0.0). The SHAs in an earlier draft of this file (v4, v7) were
  stale and are dropped.
- Both checkouts use `persist-credentials: false`.
- The scan job has `timeout-minutes: 20`.
- Inputs reach the shell through `env`, not interpolation.
- The PR comment step skips fork PRs and only runs for `pull_request`.
- The scanner is installed with `npm ci --ignore-scripts`.

## Still open

1. **Default scanner ref is a branch.** `pipeline-ref` defaults to `main`, so a caller that
   forgets the input runs whatever lands on `main`. Remove the default (make it required) or
   default to a pinned commit SHA the owner chooses. The README tells callers to pin both
   `uses:` and `pipeline-ref` to the same full SHA.
2. **Workflow-level token is broad.** `pull-requests: write` is granted to the job that runs
   `npm ci`, the build and the scanner on the caller's code. Proposed shape:

```diff
-permissions:
-  contents: read
-  pull-requests: write
+permissions: {}

 jobs:
   scan:
+    permissions:
+      contents: read
```

3. **Optional: split the comment into a second job** so only that job holds
   `pull-requests: write`. The `scan` job uploads the report (already done); a `comment` job
   with `needs: scan`, `if: github.event_name == 'pull_request'`, `timeout-minutes: 5` and
   `permissions: pull-requests: write` downloads it and runs the existing github-script step.
   `actions/download-artifact` is one more action in the supply chain: pin it to a full SHA
   and have the owner approve it under the dependency-trust rule first. A simpler option is
   to keep one job and accept item 2 only.

A `pull_request` run from a fork gets a read-only token, so the comment step cannot post
there (the job summary carries the report). Do not switch to `pull_request_target` to work
around that.
