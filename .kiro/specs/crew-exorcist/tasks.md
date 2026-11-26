# Tasks — FluoroDiff Crew Exorcist (`crew-exorcist`)

- [x] **T1:** Initialize MIT `LICENSE`, `.gitignore` (never ignoring `.kiro/`), `package.json`, `tsconfig.json`, and `vitest.config.ts`.
- [x] **T2:** Author root `.kiro/` specs, safety steering, `fluorodiff-exorcist` file-only agent manifest, and `crew-pr-patrol.yaml` workflow.
- [x] **T3:** Author `crew/crew.yaml` Conductor Mode patrol config and `crew/policies/approval-rules.json`.
- [x] **T4:** Implement shared security primitives (`src/security.ts`) and Zod schemas (`src/types.ts`).
- [x] **T5:** Implement single-pass isolated repair runner (`src/run-single-pass.ts`), Conductor PR patrol orchestrator (`src/conductor-dispatch.ts`), and host-side branch publisher (`src/branch-publisher.ts`).
- [x] **T6:** Implement secret-free offline evaluator (`evals/accept-eval.ts`) and pinned containers (`docker/Dockerfile.worker`, `docker/Dockerfile.eval`).
- [x] **T7:** Verify with `pnpm install`, `pnpm typecheck`, `pnpm test`, and `pnpm build`.
