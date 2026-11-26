import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EvalVerdictSchema, runAcceptEval } from '../evals/accept-eval.js';

const tempDirs: string[] = [];

function createGitWorkspace(): {
  workspace: string;
  reportBeforePath: string;
  outputDir: string;
} {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'fd-crew-eval-'));
  tempDirs.push(base);

  const workspace = path.join(base, 'workspace');
  const outputDir = path.join(base, 'output');
  fs.mkdirSync(path.join(workspace, 'src'), { recursive: true });
  fs.mkdirSync(path.join(workspace, '.kiro', 'specs'), { recursive: true });

  fs.writeFileSync(
    path.join(workspace, '.kiro', 'specs', 'contract.json'),
    '{"version":"1.0.0"}\n',
    'utf8',
  );
  fs.writeFileSync(
    path.join(workspace, 'src', 'handler.ts'),
    [
      'export function runTask(fn: () => void): void {',
      '  try {',
      '    fn();',
      '  } catch (err) {}',
      '}',
    ].join('\n') + '\n',
    'utf8',
  );
  fs.writeFileSync(
    path.join(workspace, 'src', 'untouched.ts'),
    'export const ok = true;\n',
    'utf8',
  );

  const runGit = (args: string[]) => {
    const res = spawnSync('git', args, { cwd: workspace, encoding: 'utf8' });
    if (res.status !== 0) {
      throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
    }
  };

  runGit(['init', '-b', 'main']);
  runGit(['config', 'user.email', 'test@fluorodiff.dev']);
  runGit(['config', 'user.name', 'FluoroDiff Test']);
  runGit(['add', '-A']);
  runGit(['commit', '-m', 'initial']);

  const reportBeforePath = path.join(base, 'report-before.json');
  fs.writeFileSync(
    reportBeforePath,
    JSON.stringify(
      {
        schemaVersion: '1.0.0',
        prNumber: 42,
        baseCommitSha: 'a1b2c3d',
        summary: { totalBlocking: 1 },
        findings: [
          {
            id: 'f-001',
            layer: 'L4',
            ruleId: 'FD-L4-01',
            file: 'src/handler.ts',
            waived: false,
          },
        ],
      },
      null,
      2,
    ),
    'utf8',
  );

  return { workspace, reportBeforePath, outputDir };
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('evals/accept-eval.ts offline deterministic evaluator', () => {
  it('emits PASS verdict and writes eval-verdict.json when repair is clean', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();

    // Apply clean repair to allowlisted src/handler.ts
    fs.writeFileSync(
      path.join(workspace, 'src', 'handler.ts'),
      [
        'export function runTask(fn: () => void): void {',
        '  try {',
        '    fn();',
        '  } catch (err) {',
        '    throw err;',
        '  }',
        '}',
      ].join('\n') + '\n',
      'utf8',
    );

    const verdict = runAcceptEval({ workspaceDir: workspace, reportBeforePath, outputDir });
    expect(verdict.verdict).toBe('PASS');
    expect(verdict.beforeBlockingCount).toBe(1);
    expect(verdict.afterBlockingCount).toBe(0);
    expect(verdict.checks).toEqual({
      symlinkHygiene: 'pass',
      allowlistDiff: 'pass',
      secretScan: 'pass',
      kiroDirUntouched: 'pass',
      zeroBlockingFindings: 'pass',
    });

    const written = EvalVerdictSchema.parse(
      JSON.parse(fs.readFileSync(path.join(outputDir, 'eval-verdict.json'), 'utf8')),
    );
    expect(written).toEqual(verdict);
  });

  it('fails closed if .kiro/ is modified', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();
    fs.writeFileSync(
      path.join(workspace, '.kiro', 'specs', 'contract.json'),
      '{"version":"tampered"}\n',
      'utf8',
    );

    const verdict = runAcceptEval({ workspaceDir: workspace, reportBeforePath, outputDir });
    expect(verdict.verdict).toBe('FAIL');
    expect(verdict.checks.kiroDirUntouched).toBe('fail');
    expect(verdict.checks.allowlistDiff).toBe('fail');
  });

  it('fails closed if a non-allowlisted file is modified', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();
    fs.writeFileSync(
      path.join(workspace, 'src', 'untouched.ts'),
      'export const ok = false;\n',
      'utf8',
    );

    const verdict = runAcceptEval({ workspaceDir: workspace, reportBeforePath, outputDir });
    expect(verdict.verdict).toBe('FAIL');
    expect(verdict.checks.allowlistDiff).toBe('fail');
  });

  it('fails closed if a secret pattern is introduced in the candidate diff', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();
    fs.writeFileSync(
      path.join(workspace, 'src', 'handler.ts'),
      [
        'export const token = "AKIA1234567890ABCDEF";',
        'export function runTask(fn: () => void): void {',
        '  fn();',
        '}',
      ].join('\n') + '\n',
      'utf8',
    );

    const verdict = runAcceptEval({ workspaceDir: workspace, reportBeforePath, outputDir });
    expect(verdict.verdict).toBe('FAIL');
    expect(verdict.checks.secretScan).toBe('fail');
  });

  it('fails closed if a residual blocking defect remains', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();
    // Leave swallowed catch block untouched
    const verdict = runAcceptEval({ workspaceDir: workspace, reportBeforePath, outputDir });
    expect(verdict.verdict).toBe('FAIL');
    expect(verdict.checks.zeroBlockingFindings).toBe('fail');
    expect(verdict.afterBlockingCount).toBeGreaterThan(0);
  });
});
