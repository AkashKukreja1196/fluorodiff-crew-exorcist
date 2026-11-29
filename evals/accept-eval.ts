/**
 * Secret-free deterministic offline acceptance evaluator for FluoroDiff Crew Exorcist.
 *
 * Designed to be baked read-only (0444) into docker/Dockerfile.eval at
 * /opt/crew/evals/accept-eval.ts and executed via tsx inside a hardened
 * `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`
 * container with ZERO secrets in env or mounted volumes.
 *
 * Self-contained (imports only Node built-ins + zod) so it runs standalone in Dockerfile.eval.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

const ReportBeforeSchema = z.object({
  schemaVersion: z.literal('1.0.0').default('1.0.0'),
  prNumber: z.number().int().min(1).default(1),
  baseCommitSha: z.string().regex(/^[0-9a-f]{7,40}$/i).default('0000000'),
  summary: z.object({
    totalBlocking: z.number().int().min(0),
  }),
  findings: z.array(
    z.object({
      id: z.string().min(1),
      layer: z.enum(['L1', 'L2', 'L3', 'L4']),
      ruleId: z.string().min(1),
      file: z.string().min(1),
      waived: z.boolean().default(false),
    }),
  ),
});

export const EvalVerdictSchema = z.object({
  schemaVersion: z.literal('1.0.0'),
  verdict: z.enum(['PASS', 'FAIL']),
  prNumber: z.number().int().min(1),
  baseCommitSha: z.string().regex(/^[0-9a-f]{7,40}$/i),
  beforeBlockingCount: z.number().int().min(0),
  afterBlockingCount: z.number().int().min(0),
  checks: z.object({
    symlinkHygiene: z.enum(['pass', 'fail']),
    allowlistDiff: z.enum(['pass', 'fail']),
    secretScan: z.enum(['pass', 'fail']),
    kiroDirUntouched: z.enum(['pass', 'fail']),
    zeroBlockingFindings: z.enum(['pass', 'fail']),
  }),
  patchSha256: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  failureReasons: z.array(z.string()).default([]),
});

export type EvalVerdict = z.infer<typeof EvalVerdictSchema>;

const PROTECTED_PATTERNS: readonly RegExp[] = [
  /^\.kiro(\/|$)/,
  /^\.git(\/|$)/,
  /^package\.json$/,
  /(^|\/)pnpm-lock\.yaml$/,
  /(^|\/)package-lock\.json$/,
  /(^|\/)yarn\.lock$/,
  /^\.github\/workflows(\/|$)/,
  /(^|\/)Dockerfile(\.[^/]+)?$/,
];

const SECRET_REGEXES: ReadonlyArray<{ name: string; regex: RegExp }> = [
  { name: 'aws-access-key', regex: /(?:A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}/ },
  { name: 'github-token', regex: /(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})/ },
  { name: 'private-key-pem', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  {
    name: 'provider-token',
    regex: /(?:sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{24,})/,
  },
];

const HIGH_ENTROPY_CRED_REGEX =
  /\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"`]([^\s'"`]{24,})['"`]/i;

// Deterministic offline Layer 4 & Layer 3 residual-defect patterns checked on candidate diff
const RESIDUAL_BLOCKING_PATTERNS: ReadonlyArray<{ ruleId: string; regex: RegExp }> = [
  { ruleId: 'FD-L4-01', regex: /catch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\/[^\n]*)?\s*\}/ },
  { ruleId: 'FD-L4-03', regex: /\b(?:it|test|describe|suite)\.(?:skip|only)\s*\(/ },
  { ruleId: 'FD-L4-04', regex: /@ts-(?:ignore|nocheck)\b/ },
  { ruleId: 'FD-L4-05', regex: /\b(?:eslint-disable(?:-next-line|-line)?|biome-ignore)\b/ },
  { ruleId: 'FD-L3-02', regex: /\b(?:eval|new\s+Function)\s*\(/ },
];

function normalizePath(p: string): string {
  return p.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let h = 0;
  for (const c of freq.values()) {
    const p = c / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function checkSymlinks(workspaceDir: string): string[] {
  const errors: string[] = [];
  const realRoot = fs.realpathSync(workspaceDir);
  const kiroPrefix = path.join(realRoot, '.kiro');
  const gitPrefix = path.join(realRoot, '.git');

  function walk(dir: string): void {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') {
        continue;
      }
      const full = path.join(dir, entry.name);
      const rel = normalizePath(path.relative(workspaceDir, full));
      const stat = fs.lstatSync(full);
      if (stat.isSymbolicLink()) {
        let target: string;
        try {
          target = fs.realpathSync(full);
        } catch {
          errors.push(`Dangling symlink: ${rel}`);
          continue;
        }
        const inside = target === realRoot || target.startsWith(`${realRoot}${path.sep}`);
        if (!inside) {
          errors.push(`Symlink escapes workspace: ${rel} -> ${target}`);
        } else if (
          target === kiroPrefix ||
          target.startsWith(`${kiroPrefix}${path.sep}`) ||
          target === gitPrefix ||
          target.startsWith(`${gitPrefix}${path.sep}`)
        ) {
          errors.push(`Symlink points into protected dir: ${rel}`);
        }
      } else if (stat.isDirectory()) {
        walk(full);
      }
    }
  }

  walk(workspaceDir);
  return errors;
}

function getWorkspaceChangedFiles(workspaceDir: string): string[] {
  const statusRes = spawnSync('git', ['status', '--porcelain', '-uall'], {
    cwd: workspaceDir,
    encoding: 'utf8',
  });
  if (statusRes.status !== 0) {
    throw new Error(`git status failed in ${workspaceDir}: ${statusRes.stderr}`);
  }
  const files: string[] = [];
  for (const rawLine of (statusRes.stdout ?? '').split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    // Porcelain v1 format: XY <path> (or XY <old> -> <new>)
    const pathPart = rawLine.slice(3).trim();
    const finalPath = pathPart.includes(' -> ')
      ? pathPart.split(' -> ').pop() ?? pathPart
      : pathPart;
    files.push(normalizePath(finalPath));
  }
  return Array.from(new Set(files)).sort();
}

function getWorkspacePatchDiff(workspaceDir: string): string {
  // Inspect both staged and unstaged changes against HEAD
  const diffRes = spawnSync('git', ['diff', 'HEAD', '--no-ext-diff', '--unified=3'], {
    cwd: workspaceDir,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
  if (diffRes.status === 0) {
    return diffRes.stdout ?? '';
  }

  // Fallback for unborn HEAD (initial repo without commits): combine staged + unstaged
  const stagedRes = spawnSync('git', ['diff', '--cached', '--no-ext-diff', '--unified=3'], {
    cwd: workspaceDir,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
  const unstagedRes = spawnSync('git', ['diff', '--no-ext-diff', '--unified=3'], {
    cwd: workspaceDir,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
  if (stagedRes.status !== 0 && unstagedRes.status !== 0) {
    throw new Error(`git diff HEAD failed in ${workspaceDir}: ${diffRes.stderr}`);
  }
  return [stagedRes.stdout ?? '', unstagedRes.stdout ?? ''].filter(Boolean).join('\n');
}

function scanSecretsInDiff(patchDiff: string): string[] {
  const hits: string[] = [];
  const lines = patchDiff.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const added = line.slice(1);
    for (const pat of SECRET_REGEXES) {
      if (pat.regex.test(added)) {
        hits.push(`${pat.name} at diff line ${i + 1}`);
      }
    }
    const cred = HIGH_ENTROPY_CRED_REGEX.exec(added);
    if (cred?.[1] && shannonEntropy(cred[1]) >= 4.2) {
      hits.push(`high-entropy-credential at diff line ${i + 1}`);
    }
  }
  return hits;
}

function countResidualBlockingDefects(
  workspaceDir: string,
  allowlistedFiles: readonly string[],
): { count: number; details: string[] } {
  let count = 0;
  const details: string[] = [];

  for (const relFile of allowlistedFiles) {
    const full = path.join(workspaceDir, relFile);
    if (!fs.existsSync(full) || !fs.lstatSync(full).isFile()) {
      continue;
    }
    const content = fs.readFileSync(full, 'utf8');
    for (const rule of RESIDUAL_BLOCKING_PATTERNS) {
      if (rule.regex.test(content)) {
        count++;
        details.push(`${rule.ruleId} still present in ${relFile}`);
      }
    }
  }

  return { count, details };
}

export interface AcceptEvalOptions {
  workspaceDir: string;
  reportBeforePath: string;
  outputDir: string;
  afterBlockingCountOverride?: number;
}

export function runAcceptEval(options: AcceptEvalOptions): EvalVerdict {
  const rawReport = JSON.parse(
    fs.readFileSync(options.reportBeforePath, 'utf8'),
  ) as unknown;
  const reportBefore = ReportBeforeSchema.parse(rawReport);

  const failureReasons: string[] = [];

  // 1. Symlink hygiene check
  const symlinkErrors = checkSymlinks(options.workspaceDir);
  const symlinkOk = symlinkErrors.length === 0;
  if (!symlinkOk) {
    failureReasons.push(...symlinkErrors);
  }

  // 2. Changed files & protected / .kiro/ checks
  const changedFiles = getWorkspaceChangedFiles(options.workspaceDir);
  const kiroTouched = changedFiles.filter(
    (f) => f === '.kiro' || f.startsWith('.kiro/'),
  );
  const kiroDirUntouchedOk = kiroTouched.length === 0;
  if (!kiroDirUntouchedOk) {
    failureReasons.push(`.kiro/ modified: ${kiroTouched.join(', ')}`);
  }

  // 3. Allowlist & protected path diff check
  const allowlist = new Set(
    reportBefore.findings
      .filter((f) => !f.waived)
      .map((f) => normalizePath(f.file))
      .filter((f) => !PROTECTED_PATTERNS.some((p) => p.test(f))),
  );
  const disallowedFiles = changedFiles.filter(
    (f) => PROTECTED_PATTERNS.some((p) => p.test(f)) || !allowlist.has(f),
  );
  const allowlistOk = disallowedFiles.length === 0;
  if (!allowlistOk) {
    failureReasons.push(
      `Disallowed or protected files modified: ${disallowedFiles.join(', ')}`,
    );
  }

  // 4. Secret-pattern scan on candidate diff
  const patchDiff = getWorkspacePatchDiff(options.workspaceDir);
  const secretHits = scanSecretsInDiff(patchDiff);
  const secretScanOk = secretHits.length === 0;
  if (!secretScanOk) {
    failureReasons.push(`Secret patterns detected: ${secretHits.join(', ')}`);
  }

  // 5. Post-repair blocking findings check
  let afterBlockingCount: number;
  if (typeof options.afterBlockingCountOverride === 'number') {
    afterBlockingCount = options.afterBlockingCountOverride;
  } else {
    const residual = countResidualBlockingDefects(
      options.workspaceDir,
      Array.from(allowlist),
    );
    afterBlockingCount = residual.count;
    if (residual.details.length > 0) {
      failureReasons.push(...residual.details);
    }
  }
  const zeroBlockingOk = afterBlockingCount === 0;

  const allPassed =
    symlinkOk &&
    kiroDirUntouchedOk &&
    allowlistOk &&
    secretScanOk &&
    zeroBlockingOk;

  const patchSha256 = `sha256:${createHash('sha256').update(patchDiff).digest('hex')}`;

  const verdict: EvalVerdict = EvalVerdictSchema.parse({
    schemaVersion: '1.0.0',
    verdict: allPassed ? 'PASS' : 'FAIL',
    prNumber: reportBefore.prNumber,
    baseCommitSha: reportBefore.baseCommitSha,
    beforeBlockingCount: reportBefore.summary.totalBlocking,
    afterBlockingCount,
    checks: {
      symlinkHygiene: symlinkOk ? 'pass' : 'fail',
      allowlistDiff: allowlistOk ? 'pass' : 'fail',
      secretScan: secretScanOk ? 'pass' : 'fail',
      kiroDirUntouched: kiroDirUntouchedOk ? 'pass' : 'fail',
      zeroBlockingFindings: zeroBlockingOk ? 'pass' : 'fail',
    },
    patchSha256,
    failureReasons,
  });

  fs.mkdirSync(options.outputDir, { recursive: true });
  fs.writeFileSync(
    path.join(options.outputDir, 'eval-verdict.json'),
    `${JSON.stringify(verdict, null, 2)}\n`,
    'utf8',
  );

  return verdict;
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  const workspaceDir = process.env['FLUORODIFF_WORKSPACE'] ?? '/workspace';
  const reportBeforePath =
    process.env['FLUORODIFF_REPORT_BEFORE'] ?? '/input/report-before.json';
  const outputDir = process.env['FLUORODIFF_EVAL_OUT'] ?? '/output';

  try {
    const verdict = runAcceptEval({
      workspaceDir,
      reportBeforePath,
      outputDir,
    });
    process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
    process.exit(verdict.verdict === 'PASS' ? 0 : 1);
  } catch (error) {
    process.stderr.write(
      `accept-eval fatal error: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    process.exit(1);
  }
}
