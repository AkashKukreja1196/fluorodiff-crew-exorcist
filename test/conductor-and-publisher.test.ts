import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildOfflineEvalDockerCommand,
  dispatchPrPatrol,
  isEligibleForPatrol,
} from '../src/conductor-dispatch.js';
import { publishVerifiedReviewBranch } from '../src/branch-publisher.js';
import {
  FORBIDDEN_KIRO_FLAGS,
  runSinglePassRepair,
  VERIFIED_KIRO_REPAIR_ARGS,
} from '../src/run-single-pass.js';
import { computePatchSha256 } from '../src/security.js';
import type { EvalVerdict, PrPatrolTarget, ReportBefore } from '../src/types.js';

const tempDirs: string[] = [];

function createTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fd-crew-orch-'));
  tempDirs.push(dir);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'src', 'app.ts'),
    'export function f() { try { return 1; } catch {} }\n',
    'utf8',
  );
  fs.writeFileSync(path.join(dir, 'src', 'other.ts'), 'export const y = 2;\n', 'utf8');

  spawnSync('git', ['init', '-b', 'main'], { cwd: dir });
  spawnSync('git', ['config', 'user.email', 'test@fluorodiff.dev'], { cwd: dir });
  spawnSync('git', ['config', 'user.name', 'FluoroDiff Test'], { cwd: dir });
  spawnSync('git', ['add', '-A'], { cwd: dir });
  spawnSync('git', ['commit', '-m', 'init'], { cwd: dir });
  return dir;
}

const sampleReport: ReportBefore = {
  schemaVersion: '1.0.0',
  prNumber: 42,
  baseCommitSha: 'a1b2c3d',
  summary: { totalBlocking: 1, totalWaived: 0 },
  findings: [
    {
      id: 'f-1',
      layer: 'L4',
      glyph: '⊘',
      ruleId: 'FD-L4-01',
      severity: 'high',
      file: 'src/app.ts',
      line: 1,
      endLine: 1,
      title: 'Swallowed Catch Block',
      message: 'Empty catch block hides runtime failures.',
      remediation: 'Rethrow or log error explicitly.',
      waived: false,
    },
  ],
};

const samplePr: PrPatrolTarget = {
  prNumber: 42,
  headRef: 'feat/orders-api',
  headSha: 'a1b2c3d4e5f6',
  baseRef: 'main',
  checkSuiteConclusion: 'success',
  changedFiles: ['src/app.ts'],
  isDraft: false,
};

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Conductor patrol, single-pass runner & branch publisher', () => {
  it('filters PRs strictly for green CI + non-draft + TS/JS diffs', () => {
    expect(isEligibleForPatrol(samplePr).eligible).toBe(true);
    expect(
      isEligibleForPatrol({ ...samplePr, checkSuiteConclusion: 'failure' }).eligible,
    ).toBe(false);
    expect(
      isEligibleForPatrol({ ...samplePr, changedFiles: ['README.md'] }).eligible,
    ).toBe(false);
    expect(isEligibleForPatrol({ ...samplePr, isDraft: true }).eligible).toBe(false);
  });

  it('builds hardened --network=none --read-only zero-secret Docker command', () => {
    const cmd = buildOfflineEvalDockerCommand({
      candidateWorktreePath: '/tmp/wt',
      reportBeforeJsonPath: '/tmp/report-before.json',
      evalOutputDirPath: '/tmp/out',
    });
    expect(cmd.command).toBe('docker');
    expect(cmd.args).toContain('--network=none');
    expect(cmd.args).toContain('--read-only');
    expect(cmd.args).toContain('--cap-drop=ALL');
    expect(cmd.args).toContain('--security-opt=no-new-privileges');
    expect(cmd.args).not.toContain('-e');
    expect(cmd.args).not.toContain('--env');
    expect(cmd.args).toContain('/tmp/wt:/workspace:ro');
  });

  it('uses only verified kiro-cli flags and never forbidden flags', () => {
    expect(VERIFIED_KIRO_REPAIR_ARGS).toEqual([
      'chat',
      '--no-interactive',
      '--agent',
      'fluorodiff-exorcist',
    ]);
    for (const flag of FORBIDDEN_KIRO_FLAGS) {
      expect(VERIFIED_KIRO_REPAIR_ARGS).not.toContain(flag);
    }
  });

  it('rolls back atomically if repair agent touches a file outside allowlist', () => {
    const repo = createTempRepo();
    const res = runSinglePassRepair({
      repoRoot: repo,
      report: sampleReport,
      executor: ({ repoRoot }) => {
        fs.writeFileSync(path.join(repoRoot, 'src', 'other.ts'), 'export const y = 999;\n');
        return { status: 0, stdout: 'edited', stderr: '' };
      },
    });
    expect(res.status).toBe('rolled-back');
    expect(res.exitCode).toBe(11);
    expect(fs.readFileSync(path.join(repo, 'src', 'other.ts'), 'utf8')).toBe(
      'export const y = 2;\n',
    );
  });

  it('publishes strictly to fluorodiff/exorcise-pr-<PR_NUM>-<SHORT_SHA> on PASS and refuses FAIL or main', () => {
    const patch = '--- a/src/app.ts\n+++ b/src/app.ts\n+export const ok = 1;\n';
    const passVerdict: EvalVerdict = {
      schemaVersion: '1.0.0',
      verdict: 'PASS',
      prNumber: 42,
      baseCommitSha: 'a1b2c3d',
      beforeBlockingCount: 1,
      afterBlockingCount: 0,
      checks: {
        symlinkHygiene: 'pass',
        allowlistDiff: 'pass',
        secretScan: 'pass',
        kiroDirUntouched: 'pass',
        zeroBlockingFindings: 'pass',
      },
      patchSha256: computePatchSha256(patch),
      failureReasons: [],
    };

    const okPub = publishVerifiedReviewBranch({
      repoRoot: '/tmp/unused',
      verdict: passVerdict,
      originalPrHeadRef: 'feat/orders-api',
      candidatePatchDiff: patch,
      dryRun: true,
    });
    expect(okPub.published).toBe(true);
    expect(okPub.reviewBranch).toBe('fluorodiff/exorcise-pr-42-a1b2c3d');
    expect(okPub.targetBaseBranch).toBe('feat/orders-api');

    // Refuses targeting main
    const mainRefusal = publishVerifiedReviewBranch({
      repoRoot: '/tmp/unused',
      verdict: passVerdict,
      originalPrHeadRef: 'main',
      candidatePatchDiff: patch,
      dryRun: true,
    });
    expect(mainRefusal.published).toBe(false);

    // Refuses checksum mismatch
    const shaRefusal = publishVerifiedReviewBranch({
      repoRoot: '/tmp/unused',
      verdict: passVerdict,
      originalPrHeadRef: 'feat/orders-api',
      candidatePatchDiff: `${patch}+tampered\n`,
      dryRun: true,
    });
    expect(shaRefusal.published).toBe(false);

    // Refuses FAIL verdict
    const failRefusal = publishVerifiedReviewBranch({
      repoRoot: '/tmp/unused',
      verdict: {
        ...passVerdict,
        verdict: 'FAIL',
        checks: { ...passVerdict.checks, secretScan: 'fail' },
      },
      originalPrHeadRef: 'feat/orders-api',
      candidatePatchDiff: patch,
      dryRun: true,
    });
    expect(failRefusal.published).toBe(false);
  });

  it('enforces single-pass-per-SHA deduplication in dispatchPrPatrol', () => {
    const repo = createTempRepo();
    const processed = new Set<string>();

    const first = dispatchPrPatrol({
      pr: samplePr,
      repoRoot: repo,
      reportBefore: sampleReport,
      processedShas: processed,
      dryRunPublish: true,
      repairExecutor: ({ repoRoot }) => {
        fs.writeFileSync(
          path.join(repoRoot, 'src', 'app.ts'),
          'export function f() { try { return 1; } catch (e) { throw e; } }\n',
        );
        return { status: 0, stdout: 'fixed', stderr: '' };
      },
      runOfflineEval: ({ patchDiff }) => ({
        schemaVersion: '1.0.0',
        verdict: 'PASS',
        prNumber: 42,
        baseCommitSha: 'a1b2c3d',
        beforeBlockingCount: 1,
        afterBlockingCount: 0,
        checks: {
          symlinkHygiene: 'pass',
          allowlistDiff: 'pass',
          secretScan: 'pass',
          kiroDirUntouched: 'pass',
          zeroBlockingFindings: 'pass',
        },
        patchSha256: computePatchSha256(patchDiff),
        failureReasons: [],
      }),
    });

    expect(first.action).toBe('published-review-branch');
    expect(first.publishResult?.reviewBranch).toBe('fluorodiff/exorcise-pr-42-a1b2c3d');

    const second = dispatchPrPatrol({
      pr: samplePr,
      repoRoot: repo,
      reportBefore: sampleReport,
      processedShas: processed,
      dryRunPublish: true,
      runOfflineEval: () => {
        throw new Error('Should not re-run for same commit SHA');
      },
    });
    expect(second.action).toBe('skipped');
  });
});
