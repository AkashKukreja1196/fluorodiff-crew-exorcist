import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  checkSymlinkHygiene,
  computePatchSha256,
  computeSha256Hex,
  isProtectedPath,
  normalizePosixPath,
  scanDiffForSecrets,
  validateAllowlistDiff,
} from './security.js';
import { ReportBeforeSchema, type RepairPassResult, type ReportBefore } from './types.js';

export const FORBIDDEN_KIRO_FLAGS = [
  '--headless',
  '--auto-approve',
  '--no-shell',
  '--max-turns',
  '--json-output',
  '--yolo',
] as const;

export const VERIFIED_KIRO_REPAIR_ARGS = [
  'chat',
  '--no-interactive',
  '--agent',
  'fluorodiff-exorcist',
] as const;

export interface SnapshotEntry {
  sha256: string;
  content: Buffer;
}

export function takeRepoSnapshot(repoRoot: string): Map<string, SnapshotEntry> {
  const snapshot = new Map<string, SnapshotEntry>();

  function walk(dirPath: string): void {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') {
        continue;
      }
      const fullPath = path.join(dirPath, entry.name);
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink()) {
        continue;
      }
      if (stat.isDirectory()) {
        walk(fullPath);
        continue;
      }
      if (stat.isFile()) {
        const relPath = normalizePosixPath(path.relative(repoRoot, fullPath));
        const content = fs.readFileSync(fullPath);
        snapshot.set(relPath, {
          sha256: computeSha256Hex(content),
          content,
        });
      }
    }
  }

  walk(repoRoot);
  return snapshot;
}

export function restoreRepoSnapshot(
  repoRoot: string,
  snapshot: Map<string, SnapshotEntry>,
): void {
  const current = takeRepoSnapshot(repoRoot);

  // Remove unauthorized new files
  for (const relPath of current.keys()) {
    if (!snapshot.has(relPath)) {
      const fullPath = path.join(repoRoot, relPath);
      if (fs.existsSync(fullPath)) {
        fs.rmSync(fullPath, { force: true });
      }
    }
  }

  // Restore modified or deleted files
  for (const [relPath, entry] of snapshot.entries()) {
    const currentEntry = current.get(relPath);
    if (!currentEntry || currentEntry.sha256 !== entry.sha256) {
      const fullPath = path.join(repoRoot, relPath);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, entry.content);
    }
  }
}

export function diffRepoSnapshots(
  before: Map<string, SnapshotEntry>,
  after: Map<string, SnapshotEntry>,
): string[] {
  const changed = new Set<string>();
  for (const [file, entry] of before.entries()) {
    const next = after.get(file);
    if (!next || next.sha256 !== entry.sha256) {
      changed.add(file);
    }
  }
  for (const file of after.keys()) {
    if (!before.has(file)) {
      changed.add(file);
    }
  }
  return Array.from(changed).sort();
}

export function buildRepairPrompt(report: ReportBefore): string {
  const blockingFindings = report.findings.filter((f) => !f.waived);
  const allowedFiles = Array.from(
    new Set(
      blockingFindings
        .map((f) => normalizePosixPath(f.file))
        .filter((f) => !isProtectedPath(f)),
    ),
  ).sort();

  return [
    'Execute a single-pass minimal repair for the FluoroDiff blocking findings below.',
    'You MUST edit ONLY files in allowedFiles. NEVER touch .kiro/, .git/, package.json, lockfiles, CI, or Dockerfiles.',
    JSON.stringify(
      {
        allowedFiles,
        totalBlocking: blockingFindings.length,
        findings: blockingFindings,
      },
      null,
      2,
    ),
  ].join('\n\n');
}

export type RepairAgentExecutor = (params: {
  repoRoot: string;
  prompt: string;
  args: readonly string[];
  timeoutMs: number;
}) => { status: number; stdout: string; stderr: string };

export function defaultKiroCliExecutor(params: {
  repoRoot: string;
  prompt: string;
  args: readonly string[];
  timeoutMs: number;
}): { status: number; stdout: string; stderr: string } {
  for (const forbidden of FORBIDDEN_KIRO_FLAGS) {
    if (params.args.includes(forbidden)) {
      throw new Error(`Forbidden kiro-cli flag detected: ${forbidden}`);
    }
  }

  const res = spawnSync('kiro-cli', [...params.args], {
    cwd: params.repoRoot,
    input: params.prompt,
    encoding: 'utf8',
    timeout: params.timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });

  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? (res.error ? String(res.error) : ''),
  };
}

function getGitDiff(repoRoot: string): string {
  const res = spawnSync('git', ['diff', 'HEAD', '--no-ext-diff', '--unified=3'], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
  return res.status === 0 ? (res.stdout ?? '') : '';
}

export interface RunSinglePassOptions {
  repoRoot: string;
  report: ReportBefore;
  timeoutMs?: number;
  executor?: RepairAgentExecutor;
}

export function runSinglePassRepair(
  options: RunSinglePassOptions,
): RepairPassResult {
  const { repoRoot, report, timeoutMs = 120_000 } = options;
  const executor = options.executor ?? defaultKiroCliExecutor;

  // Gate 1: Repo-wide pre-flight symlink hygiene check
  const preSymlink = checkSymlinkHygiene(repoRoot);
  if (!preSymlink.ok) {
    return {
      status: 'error',
      exitCode: 10,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
      reason: `PREFLIGHT_SYMLINK_VIOLATION: ${preSymlink.violations.map((v) => `${v.path} (${v.reason})`).join('; ')}`,
    };
  }

  const blockingFindings = report.findings.filter((f) => !f.waived);
  if (blockingFindings.length === 0) {
    return {
      status: 'skipped-no-findings',
      exitCode: 0,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
    };
  }

  // Gate 2: In-memory pre-flight snapshot & allowlist
  const preSnapshot = takeRepoSnapshot(repoRoot);
  const findingFiles = blockingFindings.map((f) => normalizePosixPath(f.file));

  // Gate 3: Single-pass invocation (maxPasses = 1, verified Kiro CLI V3 flags only)
  const prompt = buildRepairPrompt(report);
  const execRes = executor({
    repoRoot,
    prompt,
    args: VERIFIED_KIRO_REPAIR_ARGS,
    timeoutMs,
  });

  // Post-flight symlink re-check before reading anything
  const postSymlink = checkSymlinkHygiene(repoRoot);
  if (!postSymlink.ok) {
    restoreRepoSnapshot(repoRoot, preSnapshot);
    return {
      status: 'rolled-back',
      exitCode: 10,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
      reason: `POSTFLIGHT_SYMLINK_VIOLATION: ${postSymlink.violations.map((v) => v.path).join(', ')}`,
    };
  }

  const postSnapshot = takeRepoSnapshot(repoRoot);
  const changedFiles = diffRepoSnapshots(preSnapshot, postSnapshot);

  // Validate post-flight allowlist diff
  const allowlistCheck = validateAllowlistDiff(changedFiles, findingFiles);
  if (!allowlistCheck.ok) {
    restoreRepoSnapshot(repoRoot, preSnapshot);
    return {
      status: 'rolled-back',
      exitCode: 11,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
      reason: `ALLOWLIST_VIOLATION: unauthorized edits to ${allowlistCheck.violations.join(', ')}`,
    };
  }

  // Gate 4: Post-repair secret-pattern scan
  const patchDiff = getGitDiff(repoRoot);
  const secretCheck = scanDiffForSecrets(patchDiff);
  if (!secretCheck.ok) {
    restoreRepoSnapshot(repoRoot, preSnapshot);
    return {
      status: 'rolled-back',
      exitCode: 12,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
      reason: `SECRET_PATTERN_DETECTED: ${secretCheck.findings.map((f) => f.rule).join(', ')}`,
    };
  }

  if (execRes.status !== 0 && changedFiles.length === 0) {
    return {
      status: 'error',
      exitCode: execRes.status,
      changedFiles: [],
      patchDiff: '',
      patchSha256: computePatchSha256(''),
      reason: execRes.stderr.trim() || 'Repair agent exited non-zero with no edits.',
    };
  }

  return {
    status: 'completed',
    exitCode: 0,
    changedFiles,
    patchDiff,
    patchSha256: computePatchSha256(patchDiff),
  };
}

function parseCliArgs(argv: string[]): { workspace: string; reportPath: string } {
  let workspace = process.cwd();
  let reportPath = '.fluorodiff-work/report-before.json';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--workspace' && next) {
      workspace = path.resolve(next);
      i++;
    } else if (arg === '--report' && next) {
      reportPath = path.resolve(next);
      i++;
    }
  }
  return { workspace, reportPath };
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  const { workspace, reportPath } = parseCliArgs(process.argv.slice(2));
  const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as unknown;
  const report = ReportBeforeSchema.parse(raw);
  const result = runSinglePassRepair({ repoRoot: workspace, report });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exit(result.exitCode);
}
