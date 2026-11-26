# Requirements — FluoroDiff Crew Exorcist (`crew-exorcist`)

## Overview

`fluorodiff-crew-exorcist` is an unattended Kiro Crew Conductor Mode application that patrols green-CI TypeScript/JavaScript pull requests for FluoroDiff Layer 1–4 defects, performs a single-pass isolated zero-shell repair, validates candidate patches offline without secrets, and publishes passing repairs strictly to a dedicated review branch.

## EARS Requirements

### REQ-CREW-01: Green-CI PR Patrol Filtering
- **WHEN** a GitHub `pull_request` (`opened`, `synchronize`) event arrives or the scheduled 15-minute Conductor patrol executes,
- **THE SYSTEM SHALL** select only open pull requests whose CI check suite conclusion is `"success"` and whose changed file list includes at least one TypeScript or JavaScript source file (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`).

### REQ-CREW-02: Single-Pass Commit Isolation
- **WHEN** the Conductor dispatches a repair for a pull request commit SHA,
- **THE SYSTEM SHALL** execute at most one (`1`) repair pass per `(prNumber, headSha)` pair and **SHALL NOT** enter recursive retry loops.

### REQ-CREW-03: Zero-Shell Isolated Repair Containment
- **WHILE** the `fluorodiff-exorcist` repair agent executes inside `Dockerfile.worker`,
- **THE SYSTEM SHALL** invoke `kiro-cli chat --no-interactive --agent fluorodiff-exorcist` using only the baked read-only (`0444`) file-only agent manifest (`fs_read`, `fs_write` only; zero shell/network/AWS tools) and **SHALL** roll back atomically if any post-flight file diff touches a path outside the `report-before.json` finding allowlist or matches a secret pattern.

### REQ-CREW-04: Secret-Free Offline Acceptance Evaluation
- **WHEN** evaluating a candidate repair patch,
- **THE SYSTEM SHALL** execute `/opt/crew/evals/accept-eval.ts` inside `Dockerfile.eval` with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`, zero secret environment variables, `/workspace` mounted read-only, and emit `/output/eval-verdict.json` containing `schemaVersion`, `verdict`, `checks`, and `patchSha256`.

### REQ-CREW-05: Fail-Closed Evaluator Checks
- **WHEN** `/opt/crew/evals/accept-eval.ts` runs,
- **THE SYSTEM SHALL** verify all five checks — `symlinkHygiene`, `kiroDirUntouched`, `allowlistDiff`, `secretScan`, and `zeroBlockingFindings` — and **SHALL** exit `0` only when all five pass (`verdict === "PASS"`); otherwise it **SHALL** emit `verdict === "FAIL"` and exit `1`.

### REQ-CREW-06: Least-Privilege Host Branch Publishing
- **WHEN** `eval-verdict.json` has `verdict === "PASS"` and its `patchSha256` matches the verified candidate patch on the outer Conductor host,
- **THE SYSTEM SHALL** push strictly to `fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>` and prepare a draft stacked PR targeting the original PR head branch; it **SHALL NEVER** push to `main`, `master`, or the author's PR head branch.

### REQ-CREW-07: Human Escalation on Failure
- **IF** `accept-eval.ts` emits `verdict === "FAIL"` (for example, a Layer 1 scope violation requiring human MCP Elicitation Form Mode waiver, or unresolved blocking findings),
- **THE SYSTEM SHALL** publish zero branches and instead emit a concise PR escalation comment summarizing the failing checks and remaining Layer 1–4 fluorescence for human review.
