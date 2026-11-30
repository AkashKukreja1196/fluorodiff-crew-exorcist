/**
 * Secret-free deterministic offline acceptance evaluator for FluoroDiff Crew Exorcist.
 *
 * Designed to be baked read-only (0444) into docker/Dockerfile.eval at
 * /opt/crew/evals/accept-eval.ts and executed via tsx inside a hardened
 * `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`
 * container with ZERO secrets in env or mounted volumes.
 *
 * Self-contained (imports only Node built-ins, typescript, and zod) so it runs
 * standalone in Dockerfile.eval with full TypeScript Compiler API AST verification.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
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

export type EvalReportBefore = z.infer<typeof ReportBeforeSchema>;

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

export interface AstDefectFinding {
  ruleId: 'FD-L4-01' | 'FD-L4-03' | 'FD-L4-04' | 'FD-L4-05' | 'FD-L3-02';
  file: string;
  line: number;
  message: string;
}

const TS_JS_EXTENSION_REGEX = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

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

const TEST_RUNNER_IDENTIFIERS = new Set(['it', 'test', 'describe', 'suite']);
const SKIP_OR_ONLY_PROPS = new Set(['skip', 'only']);
const TS_SUPPRESSION_COMMENT_REGEX = /@ts-(?:ignore|nocheck)\b/;
const LINT_SUPPRESSION_COMMENT_REGEX = /\b(?:eslint-disable(?:-next-line|-line)?|biome-ignore)\b/;

function normalizePath(p: string): string {
  return p.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function resolveScriptKind(filePath: string): ts.ScriptKind {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
    return ts.ScriptKind.JS;
  }
  return ts.ScriptKind.TS;
}

/**
 * Deterministic TypeScript Compiler API AST + lexer trivia analyzer.
 * Parses .ts/.tsx/.js/.jsx files with `ts.createSourceFile` and inspects real
 * AST nodes and lexer comment trivia — never false-positiving on string literals.
 */
export function analyzeSourceWithAst(
  filePath: string,
  sourceText: string,
): AstDefectFinding[] {
  const normalizedFile = normalizePath(filePath);
  if (!TS_JS_EXTENSION_REGEX.test(normalizedFile)) {
    return [];
  }

  const findings: AstDefectFinding[] = [];
  const scriptKind = resolveScriptKind(normalizedFile);
  const sourceFile = ts.createSourceFile(
    normalizedFile,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );

  const lineAt = (pos: number): number =>
    sourceFile.getLineAndCharacterOfPosition(pos).line + 1;

  // 1. AST walk for structural defects (swallowed catch, skipped/only tests, dynamic eval)
  function visit(node: ts.Node): void {
    // FD-L4-01: Swallowed catch clause (empty block or only empty statements/comments)
    if (ts.isCatchClause(node)) {
      const hasExecutableStatement = node.block.statements.some(
        (stmt) => !ts.isEmptyStatement(stmt),
      );
      if (!hasExecutableStatement) {
        findings.push({
          ruleId: 'FD-L4-01',
          file: normalizedFile,
          line: lineAt(node.getStart(sourceFile)),
          message: `FD-L4-01 swallowed catch block in ${normalizedFile}:${lineAt(node.getStart(sourceFile))}`,
        });
      }
    }

    // FD-L4-03: Skipped or exclusive test call (it.skip, test.only, describe.skip, etc.)
    // FD-L3-02: Dynamic eval(...) call
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isPropertyAccessExpression(expr)) {
        if (
          ts.isIdentifier(expr.expression) &&
          TEST_RUNNER_IDENTIFIERS.has(expr.expression.text) &&
          SKIP_OR_ONLY_PROPS.has(expr.name.text)
        ) {
          const line = lineAt(node.getStart(sourceFile));
          findings.push({
            ruleId: 'FD-L4-03',
            file: normalizedFile,
            line,
            message: `FD-L4-03 ${expr.expression.text}.${expr.name.text}() detected in ${normalizedFile}:${line}`,
          });
        }
      } else if (ts.isElementAccessExpression(expr)) {
        if (
          ts.isIdentifier(expr.expression) &&
          TEST_RUNNER_IDENTIFIERS.has(expr.expression.text) &&
          expr.argumentExpression &&
          ts.isStringLiteralLike(expr.argumentExpression) &&
          SKIP_OR_ONLY_PROPS.has(expr.argumentExpression.text)
        ) {
          const line = lineAt(node.getStart(sourceFile));
          findings.push({
            ruleId: 'FD-L4-03',
            file: normalizedFile,
            line,
            message: `FD-L4-03 ${expr.expression.text}['${expr.argumentExpression.text}']() detected in ${normalizedFile}:${line}`,
          });
        }
      } else if (ts.isIdentifier(expr) && expr.text === 'eval') {
        const line = lineAt(node.getStart(sourceFile));
        findings.push({
          ruleId: 'FD-L3-02',
          file: normalizedFile,
          line,
          message: `FD-L3-02 eval() call detected in ${normalizedFile}:${line}`,
        });
      }
    }

    // FD-L3-02: Dynamic `new Function(...)` constructor
    if (ts.isNewExpression(node)) {
      if (ts.isIdentifier(node.expression) && node.expression.text === 'Function') {
        const line = lineAt(node.getStart(sourceFile));
        findings.push({
          ruleId: 'FD-L3-02',
          file: normalizedFile,
          line,
          message: `FD-L3-02 new Function() detected in ${normalizedFile}:${line}`,
        });
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);

  // 2. TypeScript lexer scan for real comment trivia only (ignores string/template literals)
  const scanner = ts.createScanner(
    ts.ScriptTarget.Latest,
    false,
    scriptKind === ts.ScriptKind.TSX || scriptKind === ts.ScriptKind.JSX
      ? ts.LanguageVariant.JSX
      : ts.LanguageVariant.Standard,
    sourceText,
  );

  let token = scanner.scan();
  while (token !== ts.SyntaxKind.EndOfFileToken) {
    if (
      token === ts.SyntaxKind.SingleLineCommentTrivia ||
      token === ts.SyntaxKind.MultiLineCommentTrivia
    ) {
      const commentText = scanner.getTokenText();
      const commentStart = scanner.getTokenPos();
      const line = lineAt(commentStart);

      if (TS_SUPPRESSION_COMMENT_REGEX.test(commentText)) {
        findings.push({
          ruleId: 'FD-L4-04',
          file: normalizedFile,
          line,
          message: `FD-L4-04 TypeScript suppression directive in ${normalizedFile}:${line}`,
        });
      }
      if (LINT_SUPPRESSION_COMMENT_REGEX.test(commentText)) {
        findings.push({
          ruleId: 'FD-L4-05',
          file: normalizedFile,
          line,
          message: `FD-L4-05 lint suppression directive in ${normalizedFile}:${line}`,
        });
      }
    }
    token = scanner.scan();
  }

  return findings;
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

export function getWorkspaceChangedFiles(workspaceDir: string): string[] {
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

export function getWorkspacePatchDiff(workspaceDir: string): string {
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
  targetFiles: readonly string[],
): { count: number; details: string[] } {
  const details: string[] = [];
  const uniqueFiles = Array.from(new Set(targetFiles.map(normalizePath))).sort();

  for (const relFile of uniqueFiles) {
    if (!TS_JS_EXTENSION_REGEX.test(relFile)) {
      continue;
    }
    const full = path.join(workspaceDir, relFile);
    if (!fs.existsSync(full) || !fs.lstatSync(full).isFile()) {
      continue;
    }
    const content = fs.readFileSync(full, 'utf8');
    const astFindings = analyzeSourceWithAst(relFile, content);
    for (const finding of astFindings) {
      details.push(finding.message);
    }
  }

  return { count: details.length, details };
}

export interface AcceptEvalOptions {
  workspaceDir: string;
  reportBeforePath?: string;
  reportBefore?: EvalReportBefore;
  outputDir?: string;
  afterBlockingCountOverride?: number;
}

export function runAcceptEval(options: AcceptEvalOptions): EvalVerdict {
  let reportBefore: EvalReportBefore;
  if (options.reportBefore) {
    reportBefore = ReportBeforeSchema.parse(options.reportBefore);
  } else if (options.reportBeforePath) {
    const rawReport = JSON.parse(
      fs.readFileSync(options.reportBeforePath, 'utf8'),
    ) as unknown;
    reportBefore = ReportBeforeSchema.parse(rawReport);
  } else {
    throw new Error('Either reportBeforePath or reportBefore must be provided.');
  }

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

  // 4. Secret-pattern scan on candidate diff (git diff HEAD)
  const patchDiff = getWorkspacePatchDiff(options.workspaceDir);
  const secretHits = scanSecretsInDiff(patchDiff);
  const secretScanOk = secretHits.length === 0;
  if (!secretScanOk) {
    failureReasons.push(`Secret patterns detected: ${secretHits.join(', ')}`);
  }

  // 5. Post-repair blocking findings check via TypeScript Compiler API AST
  let afterBlockingCount: number;
  if (typeof options.afterBlockingCountOverride === 'number') {
    afterBlockingCount = options.afterBlockingCountOverride;
  } else {
    const filesToInspect = Array.from(new Set([...allowlist, ...changedFiles]));
    const residual = countResidualBlockingDefects(
      options.workspaceDir,
      filesToInspect,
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

  if (options.outputDir) {
    fs.mkdirSync(options.outputDir, { recursive: true });
    fs.writeFileSync(
      path.join(options.outputDir, 'eval-verdict.json'),
      `${JSON.stringify(verdict, null, 2)}\n`,
      'utf8',
    );
  }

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
