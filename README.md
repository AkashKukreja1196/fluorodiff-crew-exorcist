# FluoroDiff Crew Exorcist (`fluorodiff-crew-exorcist`)

> **Companion Kiro Crew Conductor Mode App for [FluoroDiff](https://github.com/AkashKukreja1196/fluorodiff)** — Built for the **Kiroween 2026 Best Kiro Crew App ($1,000)** bonus prize.  
> Unattended, fail-closed PR patrol that detects hidden AI defects on green-CI TypeScript/JavaScript pull requests, executes a single-pass zero-shell repair via `fluorodiff-exorcist`, verifies patches using a deterministic TypeScript Compiler API AST/lexer offline evaluator, and publishes passing repairs strictly to an isolated review branch (`fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>`).

- **Primary FluoroDiff Monorepo:** [AkashKukreja1196/fluorodiff](https://github.com/AkashKukreja1196/fluorodiff)
- **Live Deployed Web Workbench:** [https://akashkukreja1196.github.io/fluorodiff/](https://akashkukreja1196.github.io/fluorodiff/)
- **1-Click Judge Demo (Real Green-CI PR #1):** [https://akashkukreja1196.github.io/fluorodiff/?pr=https://github.com/AkashKukreja1196/fluorodiff-demo-target/pull/1](https://akashkukreja1196.github.io/fluorodiff/?pr=https://github.com/AkashKukreja1196/fluorodiff-demo-target/pull/1)
- **Live Green-CI Demo Target PR:** [AkashKukreja1196/fluorodiff-demo-target#1](https://github.com/AkashKukreja1196/fluorodiff-demo-target/pull/1)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

---

## Why a Dedicated Companion Kiro Crew Repository?

`fluorodiff-crew-exorcist` isolates unattended PR remediation into a standalone, MIT-licensed Kiro Crew application (`harness: kiro`) with defense-in-depth privilege separation:

1. **100% Native Kiro Harness:** Runs on Kiro Crew (`kirocrew 0.13.1`) + `kiro-cli 3.5.0` with workspace-discovered `.kiro/agents/fluorodiff-exorcist.json` and `.kiro/steering/crew-safety-boundaries.md`.
2. **Single-Pass Isolation:** At most `1` repair attempt per commit SHA; zero recursive retry loops.
3. **Zero-Shell Repair Agent (`docker/Dockerfile.worker`):** `fluorodiff-exorcist` is restricted to `fs_read` and `fs_write` (no shell tools) with `0444` read-only agent/steering definitions baked into Kiro CLI auto-discovery paths and protected paths (`.kiro/**`, `.git/**`, lockfiles, CI, Dockerfiles) denied.
4. **TypeScript Compiler API AST Offline Evaluator (`evals/accept-eval.ts` + `docker/Dockerfile.eval`):** Uses `ts.createSourceFile` and `ts.createScanner` (zero fragile regex shortcuts) plus `git diff HEAD` secret scanning to verify symlink hygiene, `.kiro/` immutability, allowlisted diff paths, zero leaked secrets, and zero remaining blocking AST defects — packaged for secret-free `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges` execution.
5. **Least-Privilege Host Publisher (`src/branch-publisher.ts`):** Runs only on the outer Conductor host after `eval-verdict.json` reports `verdict: "PASS"` and its canonical `patchSha256` matches the candidate patch. Never pushes to `main`, `master`, or the author's PR head branch — strictly `fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>`.

---

## Architecture

```text
GitHub PR (green CI + TS/JS diff — e.g. AkashKukreja1196/fluorodiff-demo-target#1)
  │
  ▼
[1. Conductor Patrol — crew/crew.yaml + src/conductor-dispatch.ts]
  ├─ Filters green-CI PRs with TypeScript/JavaScript changes
  ├─ Enforces max 1 repair pass per commit SHA
  │
  ▼
[2. Isolated Single-Pass Worker — docker/Dockerfile.worker + src/run-single-pass.ts]
  ├─ Preflight repo-wide lstat symlink check + in-memory SHA-256 snapshot
  ├─ Invokes: kiro-cli chat --no-interactive --agent fluorodiff-exorcist (stdin prompt)
  ├─ Post-flight allowlist diff check + secret-pattern scan (atomic rollback on violation)
  │
  ▼
[3. Deterministic TS-AST Offline Evaluator — docker/Dockerfile.eval + evals/accept-eval.ts]
  ├─ ts.createSourceFile + ts.createScanner AST/lexer analysis + git diff HEAD secret scan
  ├─ Hardened container flags: --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
  ├─ Checks: symlinkHygiene, kiroDirUntouched, allowlistDiff, secretScan, zeroBlockingFindings
  ├─ Emits eval-verdict.json with canonical patchSha256
  │
  ▼
[4. Host-Side Least-Privilege Publisher — src/branch-publisher.ts]
  ├─ Verifies verdict === "PASS" AND patchSha256 match
  ├─ Pushes ONLY to fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>
  └─ Prepares stacked review branch targeting the PR head branch (never main)
```

---

## Verified Quick Start & Commands

**Prerequisites:** Node.js `>= 22`, `pnpm >= 10`, and `git`.

### 1. Install, Typecheck, Build & Run All Tests (`24/24` Passing)

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

> Verified test suite: **24/24 passing** across 4 test files (`security.test.ts`, `accept-eval.test.ts`, `conductor-and-publisher.test.ts`, `cli.test.ts`).

### 2. Run the `fluorodiff-crew` CLI (`patrol` & `eval`)

```bash
# Inspect CLI options
node dist/cli.js --help

# Run deterministic TS Compiler API AST offline evaluator on this repo (PASS)
node dist/cli.js eval --repo .

# Run deterministic TS-AST evaluator against the real green-CI demo target repo
# (deterministically flags hidden FD-L4-01 swallowed catch in stripeHandler.ts:33)
node dist/cli.js eval --repo /path/to/fluorodiff-demo-target

# Run Conductor Mode single-pass patrol in dry-run mode (prints hardened Docker eval invocation)
node dist/cli.js patrol --repo . --pr 42 --dry-run
```

### 3. Verify Live Kiro CLI & Kiro Crew Integration

```bash
# Confirm Kiro Crew standalone readiness & Kiro CLI sign-in
kirocrew doctor

# Confirm workspace discovery & schema validity of the file-only repair agent
kiro-cli agent list
kiro-cli agent validate --path .kiro/agents/fluorodiff-exorcist.json
```

---

## Hardened Container Specs (`docker/`)

Both container definitions are pinned to `node:22.14.0-alpine` with `--frozen-lockfile --prod`, baked `0444` read-only agent/steering files, and hardened offline flags. On hosts with Docker/OrbStack or CI runners enabled:

```bash
# Build the immutable secret-free evaluator image
docker build -f docker/Dockerfile.eval -t fluorodiff-crew-eval:1.0.0 .

# Execute the offline evaluator with zero network, read-only rootfs, and zero secrets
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

*(Note: When running without a local Docker daemon, `node dist/cli.js eval` and `node dist/cli.js patrol --dry-run` execute the exact same TypeScript Compiler API AST evaluator natively in-process while emitting the verified hardened Docker command.)*

---

## Repository Structure

```text
fluorodiff-crew-exorcist/
├── LICENSE                               # MIT License
├── .gitignore                            # .kiro/ is explicitly tracked in git
├── README.md
├── .kiro/
│   ├── specs/crew-exorcist/              # EARS requirements, design, and tasks
│   ├── steering/crew-safety-boundaries.md
│   ├── agents/fluorodiff-exorcist.json   # File-only, zero-shell repair agent manifest
│   └── workflows/crew-pr-patrol.yaml     # Declarative Kiro PR patrol workflow spec
├── crew/
│   ├── crew.yaml                         # Kiro Crew Conductor Mode patrol config
│   └── policies/approval-rules.json      # Branch protection & human-merge policy
├── docker/
│   ├── Dockerfile.worker                 # Pinned node:22.14.0-alpine isolated repair container
│   └── Dockerfile.eval                   # Pinned node:22.14.0-alpine + tsx offline evaluator
├── evals/
│   ├── accept-eval.ts                    # TS Compiler API AST/lexer + git diff secret evaluator
│   └── package.json
├── src/
│   ├── cli.ts                            # Runnable fluorodiff-crew CLI (patrol + eval)
│   ├── types.ts                          # Zod schemas for patrol, reports, verdicts, publishing
│   ├── security.ts                       # Symlink hygiene, protected globs, allowlist, secret scan
│   ├── run-single-pass.ts                # Isolated single-pass repair runner
│   ├── conductor-dispatch.ts             # PR patrol orchestrator + hardened docker eval builder
│   ├── branch-publisher.ts               # Host-side publisher strictly to exorcise review branch
│   └── index.ts
└── test/
    ├── accept-eval.test.ts
    ├── cli.test.ts
    ├── conductor-and-publisher.test.ts
    └── security.test.ts
```

---

## License

MIT — see [LICENSE](./LICENSE).
