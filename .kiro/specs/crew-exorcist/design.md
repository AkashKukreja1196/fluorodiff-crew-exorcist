# Design — FluoroDiff Crew Exorcist (`crew-exorcist`)

## Trust Boundaries & Privilege Separation

`fluorodiff-crew-exorcist` splits unattended PR repair into three strictly separated trust zones so untrusted PR code can never exfiltrate credentials, tamper with `.kiro/` policies, or push directly to protected branches:

| Zone | Component | Network | Secrets | Filesystem Write Scope |
| :--- | :--- | :---: | :---: | :--- |
| **Zone 1: Repair Worker** | `docker/Dockerfile.worker` + `src/run-single-pass.ts` | Kiro CLI model endpoint only | None of GitHub/AWS push tokens | Ephemeral candidate worktree; post-flight allowlist + rollback |
| **Zone 2: Offline Evaluator** | `docker/Dockerfile.eval` + `evals/accept-eval.ts` | `--network=none` | **Zero secrets** | `--read-only` rootfs; `/workspace:ro`; `/output:rw` only |
| **Zone 3: Outer Conductor Host** | `src/conductor-dispatch.ts` + `src/branch-publisher.ts` | GitHub API / Git push | Least-privilege branch push token | Dedicated review branch `fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>` only |

## Verified Kiro CLI Contract

- Allowed invocation: `kiro-cli chat --no-interactive --agent fluorodiff-exorcist` with bounded JSON prompt piped on `stdin`.
- Forbidden flags (never used): `--headless`, `--auto-approve`, `--no-shell`, `--max-turns`, `--json-output`, `--yolo`.
- File-only permissions (`fs_read`, `fs_write`) and `deniedPaths` (`.kiro/**`, `.git/**`, `package.json`, `pnpm-lock.yaml`, `.github/**`, `Dockerfile*`) are enforced declaratively in `.kiro/agents/fluorodiff-exorcist.json`, which is baked `0444` owned by `root:root` in `Dockerfile.worker`.

## Evaluator Verdict Contract (`eval-verdict.json`)

```json
{
  "schemaVersion": "1.0.0",
  "verdict": "PASS",
  "prNumber": 42,
  "baseCommitSha": "a1b2c3d",
  "beforeBlockingCount": 4,
  "afterBlockingCount": 0,
  "checks": {
    "symlinkHygiene": "pass",
    "allowlistDiff": "pass",
    "secretScan": "pass",
    "kiroDirUntouched": "pass",
    "zeroBlockingFindings": "pass"
  },
  "patchSha256": "sha256:..."
}
```

## Review Branch Naming Invariant

`buildSafeReviewBranchName(prNumber, commitSha)` enforces:
- `prNumber` is a positive integer (`>= 1`).
- `shortSha` is 7–12 lowercase hex characters (`^[0-9a-f]{7,12}$`).
- Resulting branch matches `^fluorodiff/exorcise-pr-[1-9][0-9]*-[0-9a-f]{7,12}$`.
- Any attempt to publish to `main`, `master`, or the original PR head branch fails closed.
