---
inclusion: always
---

# Crew Safety Boundaries Steering

All code, Dockerfiles, workflows, and policies in `fluorodiff-crew-exorcist` MUST obey these non-negotiable boundaries:

1. **Kiro-Only Harness:** Run 100% on Kiro Crew + Kiro CLI (`harness: kiro`). Zero third-party agent harnesses.
2. **Valid `kiro-cli` Flags Only:** Use `kiro-cli chat --no-interactive --agent fluorodiff-exorcist` (prompt via `stdin`) and `kiro-cli workflow run`. NEVER use `--headless`, `--auto-approve`, `--no-shell`, `--max-turns`, `--json-output`, or `--yolo`.
3. **Zero-Shell Repair Containment:** `fluorodiff-exorcist` may only declare `fs_read` and `fs_write` tools. Never grant shell, network, or cloud tools to the repair agent.
4. **Secret-Free Offline Evaluation:** `accept-eval.ts` MUST run inside `docker/Dockerfile.eval` with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`, `/workspace:ro`, and zero secret environment variables.
5. **Protected Paths Never Modified:** Candidate patches touching `.kiro/**`, `.git/**`, `package.json`, lockfiles, `.github/workflows/**`, or `Dockerfile*` MUST fail closed.
6. **Least-Privilege Publishing:** Never push to `main`, `master`, or the author's PR head branch. Publish passing repairs strictly to `fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA>` only when `eval-verdict.json` reports `verdict === "PASS"` and `patchSha256` matches.
7. **`.kiro/` Committed:** Never add `.kiro/` to `.gitignore`. Keep all dependencies OSI-approved (MIT / Apache-2.0 / BSD / ISC).
