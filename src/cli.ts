#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeSourceWithAst,
  getWorkspaceChangedFiles,
  runAcceptEval,
} from '../evals/accept-eval.js';
import {
  buildOfflineEvalDockerCommand,
  dispatchPrPatrol,
  type PatrolDispatchOutcome,
} from './conductor-dispatch.js';
import type { RepairAgentExecutor } from './run-single-pass.js';
import { isProtectedPath, normalizePosixPath } from './security.js';
import {
  ReportBeforeSchema,
  type EvalVerdict,
  type FindingSummary,
  type PrPatrolTarget,
  type ReportBefore,
} from './types.js';

const CLI_VERSION = '1.0.0';
const TS_JS_EXTENSION_REGEX = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

export const HELP_TEXT = `fluorodiff-crew v${CLI_VERSION} — Companion Kiro Crew Exorcist CLI

Usage:
  fluorodiff-crew patrol --repo <path> --pr <num> [options]
  fluorodiff-crew eval   --repo <path> [options]
  fluorodiff-crew --help | --version

Commands:
  patrol   Run Conductor Mode single-pass PR patrol (repair -> offline AST eval -> review branch)
    --repo <path>          Path to target git repository (default: cwd)
    --pr <num>             Pull request number (required, positive integer)
    --head-ref <ref>       PR head branch name (inferred from git if omitted)
    --head-sha <sha>       PR head commit SHA (inferred from git HEAD if omitted)
    --base-ref <ref>       PR base branch name (default: main)
    --report <path>        Path to report-before.json (auto-scanned via TS AST if omitted)
    --eval-out <dir>       Directory to write eval-verdict.json
    --dry-run              Evaluate and prepare review branch without pushing to git remote
    --use-docker-eval      Run offline evaluator via hardened Docker (--network=none --read-only)

  eval     Run deterministic TypeScript AST offline acceptance evaluator on a repository
    --repo <path>          Path to target git repository (default: cwd)
    --report <path>        Path to report-before.json (synthesized from git changes if omitted)
    --out <dir>            Directory to write eval-verdict.json

Examples:
  fluorodiff-crew patrol --repo ./target-repo --pr 42 --dry-run
  fluorodiff-crew eval --repo ./target-repo
`;

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

export interface CliDependencies {
  io?: CliIo;
  repairExecutor?: RepairAgentExecutor;
  runOfflineEval?: (params: {
    repoRoot: string;
    reportBefore: ReportBefore;
    patchDiff: string;
  }) => EvalVerdict;
}

function readGitStdout(repoRoot: string, args: string[]): string | null {
  const res = spawnSync('git', args, { cwd: repoRoot, encoding: 'utf8' });
  if (res.status !== 0) {
    return null;
  }
  const out = (res.stdout ?? '').trim();
  return out.length > 0 ? out : null;
}

function listCandidateTsFiles(repoRoot: string): string[] {
  const changed = getWorkspaceChangedFiles(repoRoot).filter((f) =>
    TS_JS_EXTENSION_REGEX.test(f),
  );
  if (changed.length > 0) {
    return changed;
  }

  const tracked = readGitStdout(repoRoot, ['ls-files']);
  if (!tracked) {
    return [];
  }
  return tracked
    .split(/\r?\n/)
    .map((f) => normalizePosixPath(f.trim()))
    .filter((f) => f.length > 0 && TS_JS_EXTENSION_REGEX.test(f) && !isProtectedPath(f));
}

function buildAstReportBefore(
  repoRoot: string,
  prNumber: number,
  baseCommitSha: string,
  files: readonly string[],
): ReportBefore {
  const findings: FindingSummary[] = [];
  let idx = 1;

  for (const relFile of files) {
    const fullPath = path.join(repoRoot, relFile);
    if (!fs.existsSync(fullPath) || !fs.lstatSync(fullPath).isFile()) {
      continue;
    }
    const content = fs.readFileSync(fullPath, 'utf8');
    const astDefects = analyzeSourceWithAst(relFile, content);
    for (const defect of astDefects) {
      const isL3 = defect.ruleId === 'FD-L3-02';
      findings.push({
        id: `ast-${String(idx++).padStart(3, '0')}`,
        layer: isL3 ? 'L3' : 'L4',
        glyph: isL3 ? '✕' : '⊘',
        ruleId: defect.ruleId,
        severity: isL3 ? 'critical' : 'high',
        file: defect.file,
        line: defect.line,
        endLine: defect.line,
        title: `${defect.ruleId} AST defect`,
        message: defect.message,
        remediation: 'Resolve the AST defect without touching protected files.',
        waived: false,
      });
    }
  }

  return ReportBeforeSchema.parse({
    schemaVersion: '1.0.0',
    prNumber,
    baseCommitSha,
    summary: {
      totalBlocking: findings.length,
      totalWaived: 0,
    },
    findings,
  });
}

function getFlagValue(argv: readonly string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === flag) {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error(`Missing value for ${flag}`);
      }
      return next;
    }
  }
  return undefined;
}

function hasFlag(argv: readonly string[], flag: string): boolean {
  return argv.includes(flag);
}

function handleEvalCommand(argv: readonly string[], io: CliIo): number {
  const repoArg = getFlagValue(argv, '--repo') ?? process.cwd();
  const repoRoot = path.resolve(repoArg);
  const reportArg = getFlagValue(argv, '--report');
  const outArg = getFlagValue(argv, '--out');

  if (!fs.existsSync(repoRoot) || !fs.statSync(repoRoot).isDirectory()) {
    io.stderr(`Error: repository path does not exist: ${repoRoot}\n`);
    return 1;
  }

  const outputDir = outArg ? path.resolve(outArg) : undefined;
  let verdict: EvalVerdict;

  if (reportArg) {
    verdict = runAcceptEval({
      workspaceDir: repoRoot,
      reportBeforePath: path.resolve(reportArg),
      outputDir,
    });
  } else {
    const headSha = readGitStdout(repoRoot, ['rev-parse', '--short', 'HEAD']) ?? '0000000';
    const changedFiles = getWorkspaceChangedFiles(repoRoot);
    const nonProtectedChanged = changedFiles.filter((f) => !isProtectedPath(f));
    const astFiles =
      nonProtectedChanged.length > 0 ? nonProtectedChanged : listCandidateTsFiles(repoRoot);

    const astReport = buildAstReportBefore(repoRoot, 1, headSha, astFiles);
    // Allow currently changed non-protected files in standalone eval mode so clean fixes PASS
    const syntheticFindings = [...astReport.findings];
    const seenFiles = new Set(syntheticFindings.map((f) => f.file));
    let syntheticIdx = 1;
    for (const file of nonProtectedChanged) {
      if (!seenFiles.has(file)) {
        syntheticFindings.push({
          id: `changed-${syntheticIdx++}`,
          layer: 'L4',
          glyph: '⊘',
          ruleId: 'FD-CHANGED',
          severity: 'low',
          file,
          line: 1,
          endLine: 1,
          title: 'Changed file in workspace',
          message: `Inspecting changed file ${file}`,
          remediation: 'Ensure zero AST defects and zero secrets.',
          waived: false,
        });
      }
    }

    verdict = runAcceptEval({
      workspaceDir: repoRoot,
      reportBefore: {
        schemaVersion: '1.0.0',
        prNumber: 1,
        baseCommitSha: headSha,
        summary: {
          totalBlocking: astReport.summary.totalBlocking,
        },
        findings: syntheticFindings.map((f) => ({
          id: f.id,
          layer: f.layer,
          ruleId: f.ruleId,
          file: f.file,
          waived: f.waived,
        })),
      },
      outputDir,
    });
  }

  io.stdout(`${JSON.stringify(verdict, null, 2)}\n`);
  return verdict.verdict === 'PASS' ? 0 : 1;
}

function handlePatrolCommand(
  argv: readonly string[],
  io: CliIo,
  deps: CliDependencies,
): number {
  const repoArg = getFlagValue(argv, '--repo') ?? process.cwd();
  const repoRoot = path.resolve(repoArg);
  const prArg = getFlagValue(argv, '--pr');
  const reportArg = getFlagValue(argv, '--report');
  const evalOutArg = getFlagValue(argv, '--eval-out');
  const dryRun = hasFlag(argv, '--dry-run');
  const useDockerEval = hasFlag(argv, '--use-docker-eval');

  if (!prArg) {
    io.stderr('Error: --pr <num> is required for patrol.\n');
    return 1;
  }
  const prNumber = Number(prArg);
  if (!Number.isInteger(prNumber) || prNumber < 1) {
    io.stderr(`Error: invalid --pr value "${prArg}" (expected positive integer).\n`);
    return 1;
  }
  if (!fs.existsSync(repoRoot) || !fs.statSync(repoRoot).isDirectory()) {
    io.stderr(`Error: repository path does not exist: ${repoRoot}\n`);
    return 1;
  }

  const rawHeadRef =
    getFlagValue(argv, '--head-ref') ??
    readGitStdout(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD']) ??
    `feat/pr-${prNumber}`;
  const headRef =
    rawHeadRef === 'HEAD' || rawHeadRef === 'main' || rawHeadRef === 'master'
      ? `feat/pr-${prNumber}`
      : rawHeadRef;
  const headSha =
    getFlagValue(argv, '--head-sha') ??
    readGitStdout(repoRoot, ['rev-parse', 'HEAD']) ??
    '0000000';
  const baseRef = getFlagValue(argv, '--base-ref') ?? 'main';

  const candidateFiles = listCandidateTsFiles(repoRoot);
  let reportBefore: ReportBefore;
  if (reportArg) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(reportArg), 'utf8')) as unknown;
    reportBefore = ReportBeforeSchema.parse(raw);
  } else {
    reportBefore = buildAstReportBefore(
      repoRoot,
      prNumber,
      headSha.slice(0, 12),
      candidateFiles,
    );
  }

  const changedFiles = Array.from(
    new Set([
      ...candidateFiles,
      ...reportBefore.findings.map((f) => normalizePosixPath(f.file)),
    ]),
  ).sort();

  const prTarget: PrPatrolTarget = {
    prNumber,
    headRef,
    headSha,
    baseRef,
    checkSuiteConclusion: 'success',
    changedFiles,
    isDraft: false,
  };

  const evalOutputDir = evalOutArg
    ? path.resolve(evalOutArg)
    : fs.mkdtempSync(path.join(os.tmpdir(), 'fd-crew-eval-out-'));
  const reportTmpPath = reportArg
    ? path.resolve(reportArg)
    : path.join(evalOutputDir, 'report-before.json');

  const dockerEvalCommand = buildOfflineEvalDockerCommand({
    candidateWorktreePath: repoRoot,
    reportBeforeJsonPath: reportTmpPath,
    evalOutputDirPath: evalOutputDir,
  });

  const runOfflineEval =
    deps.runOfflineEval ??
    (({ repoRoot: evalRepoRoot, reportBefore: before }) => {
      if (useDockerEval) {
        fs.mkdirSync(evalOutputDir, { recursive: true });
        if (!reportArg) {
          fs.writeFileSync(reportTmpPath, `${JSON.stringify(before, null, 2)}\n`, 'utf8');
        }
        const dockerRes = spawnSync(dockerEvalCommand.command, dockerEvalCommand.args, {
          encoding: 'utf8',
          maxBuffer: 10 * 1024 * 1024,
        });
        const verdictFile = path.join(evalOutputDir, 'eval-verdict.json');
        if (fs.existsSync(verdictFile)) {
          return JSON.parse(fs.readFileSync(verdictFile, 'utf8')) as EvalVerdict;
        }
        throw new Error(
          `Offline Docker evaluator did not emit eval-verdict.json (exit ${String(dockerRes.status)}): ${dockerRes.stderr}`,
        );
      }

      return runAcceptEval({
        workspaceDir: evalRepoRoot,
        reportBefore: {
          schemaVersion: '1.0.0',
          prNumber: before.prNumber ?? prNumber,
          baseCommitSha: before.baseCommitSha ?? headSha.slice(0, 7),
          summary: { totalBlocking: before.summary.totalBlocking },
          findings: before.findings.map((f) => ({
            id: f.id,
            layer: f.layer,
            ruleId: f.ruleId,
            file: f.file,
            waived: f.waived,
          })),
        },
        outputDir: evalOutArg ? evalOutputDir : undefined,
      });
    });

  const processedShas = new Set<string>();
  const outcome: PatrolDispatchOutcome = dispatchPrPatrol({
    pr: prTarget,
    repoRoot,
    reportBefore,
    processedShas,
    runOfflineEval,
    repairExecutor: deps.repairExecutor,
    dryRunPublish: dryRun,
  });

  if (!evalOutArg && fs.existsSync(evalOutputDir)) {
    fs.rmSync(evalOutputDir, { recursive: true, force: true });
  }

  io.stdout(
    `${JSON.stringify(
      {
        command: 'patrol',
        dryRun,
        pr: prTarget,
        dockerEvalCommand,
        outcome,
      },
      null,
      2,
    )}\n`,
  );

  return outcome.action === 'escalated-to-human' ? 1 : 0;
}

export function runCli(
  argv: readonly string[],
  deps: CliDependencies = {},
): number {
  const io: CliIo = deps.io ?? {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
  };

  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    io.stdout(HELP_TEXT);
    return 0;
  }

  if (argv[0] === '--version' || argv[0] === '-v') {
    io.stdout(`fluorodiff-crew-exorcist ${CLI_VERSION}\n`);
    return 0;
  }

  const [subcommand, ...rest] = argv;
  try {
    if (subcommand === 'eval') {
      return handleEvalCommand(rest, io);
    }
    if (subcommand === 'patrol') {
      return handlePatrolCommand(rest, io, deps);
    }
    io.stderr(`Unknown command: ${String(subcommand)}\n\n${HELP_TEXT}`);
    return 1;
  } catch (error) {
    io.stderr(`fluorodiff-crew error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }
}

const isDirectExecution = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  const resolvedEntry = path.resolve(entry);
  const currentFile = fileURLToPath(import.meta.url);
  return (
    resolvedEntry === currentFile ||
    path.basename(resolvedEntry) === 'cli.js' ||
    path.basename(resolvedEntry) === 'fluorodiff-crew'
  );
})();

if (isDirectExecution) {
  process.exit(runCli(process.argv.slice(2)));
}
