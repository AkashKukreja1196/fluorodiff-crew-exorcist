import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildSafeReviewBranchName,
  computePatchSha256,
  REVIEW_BRANCH_REGEX,
} from './security.js';
import {
  EvalVerdictSchema,
  type EvalVerdict,
  type PublishRequest,
  type PublishResult,
} from './types.js';

const FORBIDDEN_TARGET_BRANCHES = new Set(['main', 'master', 'HEAD']);

export interface GitCommandRunner {
  (repoRoot: string, args: string[]): { status: number; stdout: string; stderr: string };
}

export function defaultGitRunner(
  repoRoot: string,
  args: string[],
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync('git', args, {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
  };
}

export function buildDraftStackedPrBody(
  verdict: EvalVerdict,
  reviewBranch: string,
  originalPrHeadRef: string,
): { title: string; body: string } {
  const title = `[FluoroDiff Exorcist] Draft repair for PR #${verdict.prNumber} (${verdict.baseCommitSha.slice(0, 7)})`;
  const body = [
    `## FluoroDiff Crew Exorcist — Verified Single-Pass Repair`,
    '',
    `- **Review Branch:** \`${reviewBranch}\``,
    `- **Target Base Branch:** \`${originalPrHeadRef}\` (stacked draft PR — never targets \`main\`)`,
    `- **Blocking Findings:** ${verdict.beforeBlockingCount} → ${verdict.afterBlockingCount}`,
    `- **Offline Eval Verdict:** \`${verdict.verdict}\` (\`--network=none --read-only\`, zero secrets)`,
    `- **Verified Patch Checksum:** \`${verdict.patchSha256}\``,
    '',
    '### Offline Evaluator Checks',
    `- Symlink Hygiene: \`${verdict.checks.symlinkHygiene}\``,
    `- \`.kiro/\` Untouched: \`${verdict.checks.kiroDirUntouched}\``,
    `- Allowlist Diff: \`${verdict.checks.allowlistDiff}\``,
    `- Secret Scan: \`${verdict.checks.secretScan}\``,
    `- Zero Blocking Findings: \`${verdict.checks.zeroBlockingFindings}\``,
    '',
    '> Human review and merge are required. Auto-merge is disabled by `crew/policies/approval-rules.json`.',
  ].join('\n');

  return { title, body };
}

export function publishVerifiedReviewBranch(
  request: PublishRequest,
  gitRunner: GitCommandRunner = defaultGitRunner,
): PublishResult {
  const verdict = EvalVerdictSchema.parse(request.verdict);
  const reviewBranch = buildSafeReviewBranchName(
    verdict.prNumber,
    verdict.baseCommitSha,
  );
  const { title, body } = buildDraftStackedPrBody(
    verdict,
    reviewBranch,
    request.originalPrHeadRef,
  );

  // Gate 1: Verdict MUST be PASS and all 5 checks MUST pass
  const allChecksPassed = Object.values(verdict.checks).every(
    (status) => status === 'pass',
  );
  if (verdict.verdict !== 'PASS' || !allChecksPassed) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: 'REFUSED_PUBLISH: eval-verdict.json is not PASS.',
    };
  }

  // Gate 2: patchSha256 MUST match the verified candidate patch on the host
  const computedSha = computePatchSha256(request.candidatePatchDiff);
  if (computedSha !== verdict.patchSha256) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `REFUSED_PUBLISH: patchSha256 mismatch (expected ${verdict.patchSha256}, computed ${computedSha}).`,
    };
  }

  // Gate 3: Strict branch protection — never publish to main/master or original PR head
  if (
    !REVIEW_BRANCH_REGEX.test(reviewBranch) ||
    FORBIDDEN_TARGET_BRANCHES.has(reviewBranch) ||
    reviewBranch === request.originalPrHeadRef
  ) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `REFUSED_PUBLISH: forbidden target branch ${reviewBranch}.`,
    };
  }

  // Gate 4: Target base for stacked PR must never be main/master
  if (FORBIDDEN_TARGET_BRANCHES.has(request.originalPrHeadRef)) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `REFUSED_PUBLISH: stacked PR cannot target protected branch ${request.originalPrHeadRef}.`,
    };
  }

  if (request.dryRun) {
    return {
      published: true,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
    };
  }

  const checkout = gitRunner(request.repoRoot, ['checkout', '-B', reviewBranch]);
  if (checkout.status !== 0) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `GIT_CHECKOUT_FAILED: ${checkout.stderr.trim()}`,
    };
  }

  const add = gitRunner(request.repoRoot, ['add', '-A']);
  if (add.status !== 0) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `GIT_ADD_FAILED: ${add.stderr.trim()}`,
    };
  }

  const commit = gitRunner(request.repoRoot, [
    'commit',
    '-m',
    `chore(fluorodiff): exorcise PR #${verdict.prNumber} (${verdict.baseCommitSha.slice(0, 7)})`,
  ]);
  if (commit.status !== 0) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `GIT_COMMIT_FAILED: ${commit.stderr.trim()}`,
    };
  }

  const push = gitRunner(request.repoRoot, [
    'push',
    'origin',
    `HEAD:refs/heads/${reviewBranch}`,
  ]);
  if (push.status !== 0) {
    return {
      published: false,
      reviewBranch,
      targetBaseBranch: request.originalPrHeadRef,
      patchSha256: verdict.patchSha256,
      draftPrTitle: title,
      draftPrBody: body,
      reason: `GIT_PUSH_FAILED: ${push.stderr.trim()}`,
    };
  }

  return {
    published: true,
    reviewBranch,
    targetBaseBranch: request.originalPrHeadRef,
    patchSha256: verdict.patchSha256,
    draftPrTitle: title,
    draftPrBody: body,
  };
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  const argv = process.argv.slice(2);
  let workspace = process.cwd();
  let verdictPath = '.fluorodiff-work/eval-out/eval-verdict.json';
  let originalPrHeadRef = '';
  let dryRun = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--workspace' && next) {
      workspace = path.resolve(next);
      i++;
    } else if (arg === '--verdict' && next) {
      verdictPath = path.resolve(next);
      i++;
    } else if (arg === '--pr-head' && next) {
      originalPrHeadRef = next;
      i++;
    } else if (arg === '--dry-run') {
      dryRun = true;
    }
  }

  const verdict = EvalVerdictSchema.parse(
    JSON.parse(fs.readFileSync(verdictPath, 'utf8')) as unknown,
  );
  const diffRes = defaultGitRunner(workspace, ['diff', 'HEAD', '--no-ext-diff', '--unified=3']);
  const result = publishVerifiedReviewBranch({
    repoRoot: workspace,
    verdict,
    originalPrHeadRef: originalPrHeadRef || `pr-${verdict.prNumber}-head`,
    candidatePatchDiff: diffRes.stdout,
    dryRun,
  });

  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exit(result.published ? 0 : 1);
}
