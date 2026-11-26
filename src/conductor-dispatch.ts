import { publishVerifiedReviewBranch } from './branch-publisher.js';
import { runSinglePassRepair, type RepairAgentExecutor } from './run-single-pass.js';
import {
  EvalVerdictSchema,
  PrPatrolTargetSchema,
  type EvalVerdict,
  type PrPatrolTarget,
  type PublishResult,
  type ReportBefore,
} from './types.js';

const TS_JS_EXTENSION_REGEX = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;

export function isEligibleForPatrol(pr: PrPatrolTarget): {
  eligible: boolean;
  reason?: string;
} {
  const parsed = PrPatrolTargetSchema.parse(pr);

  if (parsed.isDraft) {
    return { eligible: false, reason: 'Skipping draft PR.' };
  }
  if (parsed.checkSuiteConclusion !== 'success') {
    return {
      eligible: false,
      reason: `CI check suite conclusion is '${parsed.checkSuiteConclusion}' (requires 'success').`,
    };
  }
  const hasTsJsFiles = parsed.changedFiles.some((file) =>
    TS_JS_EXTENSION_REGEX.test(file),
  );
  if (!hasTsJsFiles) {
    return {
      eligible: false,
      reason: 'PR has no TypeScript/JavaScript source changes.',
    };
  }

  return { eligible: true };
}

export interface OfflineEvalDockerParams {
  candidateWorktreePath: string;
  reportBeforeJsonPath: string;
  evalOutputDirPath: string;
  evalImage?: string;
}

/**
 * Builds the exact hardened, secret-free Docker invocation for evals/accept-eval.ts.
 * Zero `-e` secret flags are ever emitted.
 */
export function buildOfflineEvalDockerCommand(
  params: OfflineEvalDockerParams,
): { command: 'docker'; args: string[] } {
  const image = params.evalImage ?? 'fluorodiff-crew-eval:1.0.0';
  return {
    command: 'docker',
    args: [
      'run',
      '--rm',
      '--network=none',
      '--read-only',
      '--tmpfs',
      '/tmp:rw,noexec,nosuid,size=64m',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
      '--pids-limit=128',
      '--memory=512m',
      '--cpus=1',
      '-v',
      `${params.candidateWorktreePath}:/workspace:ro`,
      '-v',
      `${params.reportBeforeJsonPath}:/input/report-before.json:ro`,
      '-v',
      `${params.evalOutputDirPath}:/output:rw`,
      image,
    ],
  };
}

export function formatHumanEscalationComment(
  pr: PrPatrolTarget,
  verdict: EvalVerdict,
): string {
  const failedChecks = Object.entries(verdict.checks)
    .filter(([, status]) => status === 'fail')
    .map(([name]) => `\`${name}\``);

  return [
    `### FluoroDiff Crew Exorcist — Human Review Required (PR #${pr.prNumber})`,
    '',
    `Unattended single-pass repair for commit \`${pr.headSha.slice(0, 7)}\` did **not** pass offline acceptance evaluation. Zero branches were pushed.`,
    '',
    `- **Blocking findings:** ${verdict.beforeBlockingCount} → ${verdict.afterBlockingCount}`,
    `- **Failed checks:** ${failedChecks.length > 0 ? failedChecks.join(', ') : 'none'}`,
    ...(verdict.failureReasons.length > 0
      ? ['- **Details:**', ...verdict.failureReasons.map((r) => `  - ${r}`)]
      : []),
    '',
    '> If a Layer 1 (`◆`) scope violation is intentional, grant an audited human waiver via Kiro MCP `elicit_scope_waiver` (Form Mode).',
  ].join('\n');
}

export interface PatrolDispatchOptions {
  pr: PrPatrolTarget;
  repoRoot: string;
  reportBefore: ReportBefore;
  processedShas: Set<string>;
  runOfflineEval: (params: {
    repoRoot: string;
    reportBefore: ReportBefore;
    patchDiff: string;
  }) => EvalVerdict;
  repairExecutor?: RepairAgentExecutor;
  dryRunPublish?: boolean;
}

export interface PatrolDispatchOutcome {
  action: 'skipped' | 'published-review-branch' | 'escalated-to-human';
  reason?: string;
  verdict?: EvalVerdict;
  publishResult?: PublishResult;
  escalationComment?: string;
}

export function dispatchPrPatrol(
  options: PatrolDispatchOptions,
): PatrolDispatchOutcome {
  const { pr, repoRoot, reportBefore, processedShas } = options;

  const eligibility = isEligibleForPatrol(pr);
  if (!eligibility.eligible) {
    return { action: 'skipped', reason: eligibility.reason };
  }

  // Single-pass isolation: max 1 repair attempt per (prNumber, headSha)
  const dedupeKey = `${pr.prNumber}:${pr.headSha.toLowerCase()}`;
  if (processedShas.has(dedupeKey)) {
    return {
      action: 'skipped',
      reason: `Single-pass limit reached for ${dedupeKey}.`,
    };
  }
  processedShas.add(dedupeKey);

  const repairResult = runSinglePassRepair({
    repoRoot,
    report: reportBefore,
    executor: options.repairExecutor,
  });

  if (repairResult.status === 'skipped-no-findings') {
    return { action: 'skipped', reason: 'No blocking findings to repair.' };
  }

  const verdict = EvalVerdictSchema.parse(
    options.runOfflineEval({
      repoRoot,
      reportBefore,
      patchDiff: repairResult.patchDiff,
    }),
  );

  if (verdict.verdict !== 'PASS') {
    return {
      action: 'escalated-to-human',
      reason: repairResult.reason ?? 'Offline acceptance evaluation failed.',
      verdict,
      escalationComment: formatHumanEscalationComment(pr, verdict),
    };
  }

  const publishResult = publishVerifiedReviewBranch({
    repoRoot,
    verdict,
    originalPrHeadRef: pr.headRef,
    candidatePatchDiff: repairResult.patchDiff,
    dryRun: options.dryRunPublish ?? false,
  });

  if (!publishResult.published) {
    return {
      action: 'escalated-to-human',
      reason: publishResult.reason,
      verdict,
      publishResult,
      escalationComment: formatHumanEscalationComment(pr, verdict),
    };
  }

  return {
    action: 'published-review-branch',
    verdict,
    publishResult,
  };
}
