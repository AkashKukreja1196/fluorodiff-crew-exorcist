import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  analyzeSourceWithAst,
  EvalVerdictSchema,
  runAcceptEval,
} from '../evals/accept-eval.js';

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

  it('inspects staged changes via git diff HEAD (catches staged secrets and hashes clean staged repairs)', () => {
    // 1. Staged secret must be detected by secretScan
    const secretWs = createGitWorkspace();
    fs.writeFileSync(
      path.join(secretWs.workspace, 'src', 'handler.ts'),
      [
        'export const token = "AKIA1234567890ABCDEF";',
        'export function runTask(fn: () => void): void {',
        '  fn();',
        '}',
      ].join('\n') + '\n',
      'utf8',
    );
    const addSecret = spawnSync('git', ['add', 'src/handler.ts'], {
      cwd: secretWs.workspace,
      encoding: 'utf8',
    });
    expect(addSecret.status).toBe(0);

    const secretVerdict = runAcceptEval({
      workspaceDir: secretWs.workspace,
      reportBeforePath: secretWs.reportBeforePath,
      outputDir: secretWs.outputDir,
    });
    expect(secretVerdict.verdict).toBe('FAIL');
    expect(secretVerdict.checks.secretScan).toBe('fail');

    // 2. Clean staged repair must PASS with non-empty diff hash matching EvalVerdictSchema
    const cleanWs = createGitWorkspace();
    fs.writeFileSync(
      path.join(cleanWs.workspace, 'src', 'handler.ts'),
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
    const addClean = spawnSync('git', ['add', 'src/handler.ts'], {
      cwd: cleanWs.workspace,
      encoding: 'utf8',
    });
    expect(addClean.status).toBe(0);

    const cleanVerdict = runAcceptEval({
      workspaceDir: cleanWs.workspace,
      reportBeforePath: cleanWs.reportBeforePath,
      outputDir: cleanWs.outputDir,
    });
    expect(cleanVerdict.verdict).toBe('PASS');
    expect(cleanVerdict.failureReasons).toEqual([]);
    // Empty-string sha256 would be e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    expect(cleanVerdict.patchSha256).not.toBe(
      'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(() => EvalVerdictSchema.parse(cleanVerdict)).not.toThrow();
  });

  it('uses TypeScript Compiler API AST to detect swallowed catch, it.skip/test.only, @ts-ignore/@ts-nocheck, and eval/new Function', () => {
    const defectiveSource = [
      '// @ts-nocheck',
      'export function risky(code: string) {',
      '  try {',
      '    // @ts-ignore',
      '    return eval(code);',
      '  } catch (err) {',
      '    /* intentionally swallowed */',
      '  }',
      '  const fn = new Function("return 1");',
      '  return fn();',
      '}',
      'it.skip("skipped test", () => {});',
      'test.only("exclusive test", () => {});',
    ].join('\n');

    const findings = analyzeSourceWithAst('src/defective.ts', defectiveSource);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('FD-L4-01');
    expect(ruleIds).toContain('FD-L4-03');
    expect(ruleIds).toContain('FD-L4-04');
    expect(ruleIds).toContain('FD-L3-02');
    expect(findings.filter((f) => f.ruleId === 'FD-L4-03')).toHaveLength(2);
    expect(findings.filter((f) => f.ruleId === 'FD-L4-04')).toHaveLength(2);
    expect(findings.filter((f) => f.ruleId === 'FD-L3-02')).toHaveLength(2);
  });

  it('does NOT false-positive on defect patterns inside string literals (proving AST parsing over regex)', () => {
    const safeSource = [
      'export const docs = {',
      '  catchExample: "try { run(); } catch (err) {}",',
      '  skipExample: "it.skip(\'foo\', () => {}) and test.only(\'bar\', () => {})",',
      '  tsIgnoreDoc: "// @ts-ignore and // @ts-nocheck should never be used",',
      '  evalDoc: "Avoid eval(input) and new Function(src)",',
      '};',
    ].join('\n');

    const findings = analyzeSourceWithAst('src/docs.tsx', safeSource);
    expect(findings).toEqual([]);
  });

  it('parses JSX/TSX and JS files cleanly with AST checks in runAcceptEval', () => {
    const { workspace, reportBeforePath, outputDir } = createGitWorkspace();
    fs.writeFileSync(
      path.join(workspace, 'src', 'handler.ts'),
      [
        'export const hint = "catch (e) {} it.skip() @ts-ignore";',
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
    expect(verdict.afterBlockingCount).toBe(0);
    expect(verdict.checks.zeroBlockingFindings).toBe('pass');
  });
});
