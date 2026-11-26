# FluoroDiff Crew Exorcist (`fluorodiff-crew-exorcist`)

> **Companion Kiro Crew Conductor Mode App for [FluoroDiff](../fluorodiff)** — Unattended, fail-closed PR patrol that detects hidden AI defects on green-CI TypeScript/JavaScript pull requests, executes a single-pass zero-shell repair via `fluorodiff-exorcist`, verifies the patch inside a secret-free `--network=none --read-only` Docker evaluator, and publishes passing repairs strictly to a dedicated review branch (`fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>`).

## Why a Separate Companion Repository?

`fluorodiff-crew-exorcist` is designed as a standalone Kiro Crew application (MIT licensed, 100% Kiro native harness) so teams can deploy unattended Conductor Mode PR patrol with strict privilege separation:

1. **Zero non-Kiro harnesses:** Runs exclusively on Kiro Crew + `kiro-cli` (`harness: kiro`).
2. **Single-pass isolation:** At most `1` repair attempt per commit SHA; no recursive retry loops.
3. **Zero-shell repair container (`docker/Dockerfile.worker`):** Runs `fluorodiff-exorcist` with file-only tools (`fs_read`, `fs_write`) and baked read-only (`0444`) agent manifest.
4. **Secret-free offline evaluator (`docker/Dockerfile.eval`):** Runs `/opt/crew/evals/accept-eval.ts` via `tsx` inside `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges` with zero secret environment variables.
5. **Least-privilege host publisher (`src/branch-publisher.ts`):** Only runs on the outer Conductor host after `eval-verdict.json` reports `verdict: "PASS"` and its `patchSha256` matches the candidate patch. Never pushes to `main`, `master`, or the author's PR head branch — only `fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>`.

## Architecture

```text
GitHub PR (green CI + TS/JS diff)
  │
  ▼
[1. Conductor Patrol — crew/crew.yaml + src/conductor-dispatch.ts]
  ├─ Filters green CI PRs with TS/JS changes
  ├─ Enforces max 1 repair pass per commit SHA
  │
  ▼
[2. Isolated Single-Pass Worker — docker/Dockerfile.worker + src/run-single-pass.ts]
  ├─ Preflight repo-wide lstat symlink check + in-memory SHA-256 snapshot
  ├─ Invokes: kiro-cli chat --no-interactive --agent fluorodiff-exorcist (stdin prompt)
  ├─ Post-flight allowlist diff check + secret-pattern scan (atomic rollback on violation)
  │
  ▼
[3. Secret-Free Offline Evaluator — docker/Dockerfile.eval + evals/accept-eval.ts]
  ├─ docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
  ├─ Zero secret env vars; /workspace mounted :ro; baked 0444 /opt/crew/evals/accept-eval.ts
  ├─ Checks: symlinkHygiene, kiroDirUntouched, allowlistDiff, secretScan, zeroBlockingFindings
  ├─ Emits /output/eval-verdict.json with canonical patchSha256
  │
  ▼
[4. Host-Side Least-Privilege Publisher — src/branch-publisher.ts]
  ├─ Verifies verdict === "PASS" AND patchSha256 match
  ├─ Pushes ONLY to fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>
  └─ Opens draft stacked PR targeting the original PR head branch (never main)
```

## Repository Structure

```text
fluorodiff-crew-exorcist/
├── LICENSE                             # MIT License
├── .gitignore                          # Explicitly never ignores .kiro/
├── README.md
├── .kiro/
│   ├── specs/crew-exorcist/            # EARS requirements, design, and tasks
│   ├── steering/crew-safety-boundaries.md
│   ├── agents/fluorodiff-exorcist.json # File-only, zero-shell repair agent manifest
│   └── workflows/crew-pr-patrol.yaml   # Executable Kiro CLI headless workflow DAG
├── crew/
│   ├── crew.yaml                       # Kiro Crew Conductor Mode patrol config
│   └── policies/approval-rules.json    # Branch protection & human-merge policy
├── docker/
│   ├── Dockerfile.worker               # Pinned node:22.14.0-alpine isolated repair container
│   └── Dockerfile.eval                 # Pinned node:22.14.0-alpine + tsx offline evaluator
├── evals/
│   ├── accept-eval.ts                  # Immutable secret-free deterministic evaluator
│   └── package.json
├── src/
│   ├── types.ts                        # Zod schemas for patrol, reports, verdicts, publishing
│   ├── security.ts                     # Symlink hygiene, protected globs, allowlist, secret scan
│   ├── run-single-pass.ts              # Isolated single-pass repair runner
│   ├── conductor-dispatch.ts           # PR patrol orchestrator + hardened docker eval builder
│   ├── branch-publisher.ts             # Host-side publisher strictly to exorcise review branch
│   └── index.ts
└── test/
    ├── security.test.ts
    ├── accept-eval.test.ts
    └── conductor-and-publisher.test.ts
```

## Quick Start

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm build
```

## Running the Offline Evaluator Container

```bash
docker build -f docker/Dockerfile.eval -t fluorodiff-crew-eval:1.0.0 .

docker run --rm \
  --network=none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=128 \
  --memory=512m \
  --cpus=1 \
  -v "${CANDIDATE_WORKTREE}:/workspace:ro" \
  -v "${REPORT_BEFORE_JSON}:/input/report-before.json:ro" \
  -v "${EVAL_OUT_DIR}:/output:rw" \
  fluorodiff-crew-eval:1.0.0
```

## License

MIT — see [LICENSE](./LICENSE).
