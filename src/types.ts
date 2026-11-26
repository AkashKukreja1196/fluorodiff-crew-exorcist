import { z } from 'zod';

export const LayerIdSchema = z.enum(['L1', 'L2', 'L3', 'L4']);
export type LayerId = z.infer<typeof LayerIdSchema>;

export const FindingSummarySchema = z.object({
  id: z.string().min(1),
  layer: LayerIdSchema,
  glyph: z.enum(['◆', '▲', '✕', '⊘']),
  ruleId: z.string().min(1),
  severity: z.enum(['critical', 'high', 'medium', 'low']),
  file: z.string().min(1),
  line: z.number().int().min(1),
  endLine: z.number().int().min(1),
  title: z.string().min(1),
  message: z.string().min(1),
  remediation: z.string().min(1),
  waived: z.boolean().default(false),
});
export type FindingSummary = z.infer<typeof FindingSummarySchema>;

export const ReportBeforeSchema = z.object({
  schemaVersion: z.literal('1.0.0').default('1.0.0'),
  prNumber: z.number().int().min(1).optional(),
  baseCommitSha: z.string().min(7).max(40).optional(),
  prIdentifier: z.string().optional(),
  summary: z.object({
    totalBlocking: z.number().int().min(0),
    totalWaived: z.number().int().min(0).default(0),
    byLayer: z
      .object({
        L1: z.number().int().min(0),
        L2: z.number().int().min(0),
        L3: z.number().int().min(0),
        L4: z.number().int().min(0),
      })
      .optional(),
  }),
  findings: z.array(FindingSummarySchema),
});
export type ReportBefore = z.infer<typeof ReportBeforeSchema>;

export const CheckStatusSchema = z.enum(['pass', 'fail']);
export type CheckStatus = z.infer<typeof CheckStatusSchema>;

export const EvalVerdictSchema = z.object({
  schemaVersion: z.literal('1.0.0'),
  verdict: z.enum(['PASS', 'FAIL']),
  prNumber: z.number().int().min(1),
  baseCommitSha: z.string().regex(/^[0-9a-f]{7,40}$/i),
  beforeBlockingCount: z.number().int().min(0),
  afterBlockingCount: z.number().int().min(0),
  checks: z.object({
    symlinkHygiene: CheckStatusSchema,
    allowlistDiff: CheckStatusSchema,
    secretScan: CheckStatusSchema,
    kiroDirUntouched: CheckStatusSchema,
    zeroBlockingFindings: CheckStatusSchema,
  }),
  patchSha256: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  failureReasons: z.array(z.string()).default([]),
});
export type EvalVerdict = z.infer<typeof EvalVerdictSchema>;

export const PrPatrolTargetSchema = z.object({
  prNumber: z.number().int().min(1),
  headRef: z.string().min(1),
  headSha: z.string().regex(/^[0-9a-f]{7,40}$/i),
  baseRef: z.string().min(1).default('main'),
  checkSuiteConclusion: z.enum([
    'success',
    'failure',
    'neutral',
    'cancelled',
    'timed_out',
    'action_required',
    'pending',
  ]),
  changedFiles: z.array(z.string()),
  isDraft: z.boolean().default(false),
});
export type PrPatrolTarget = z.infer<typeof PrPatrolTargetSchema>;

export interface RepairPassResult {
  status: 'completed' | 'rolled-back' | 'skipped-no-findings' | 'error';
  exitCode: number;
  changedFiles: string[];
  patchDiff: string;
  patchSha256: string;
  reason?: string;
}

export interface PublishRequest {
  repoRoot: string;
  verdict: EvalVerdict;
  originalPrHeadRef: string;
  candidatePatchDiff: string;
  dryRun?: boolean;
}

export interface PublishResult {
  published: boolean;
  reviewBranch: string;
  targetBaseBranch: string;
  patchSha256: string;
  draftPrTitle: string;
  draftPrBody: string;
  reason?: string;
}
