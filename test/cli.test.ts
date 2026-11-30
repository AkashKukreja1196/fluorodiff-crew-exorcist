import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EvalVerdictSchema } from '../evals/accept-eval.js';
import { HELP_TEXT, runCli } from '../src/cli.js';

const tempDirs: string[] = [];

function createGitRepoWithDefect(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fd-crew-cli-'));
  tempDirs.push(dir);

  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'src', 'webhook.ts'),
    [
      'export function handleWebhook(fn: () => void): void {',
      '  try {',
      '    fn();',
      '  } catch (err) {',
      '    /* swallowed */',
      '  }',
      '}',
    ].join('\n') + '\n',
    'utf8',
  );

  const git = (args: string[]) => {
    const res = spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
    if (res.status !== 0) {
      throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
    }
  };

  git(['init', '-b', 'feat/webhook-fix']);
  git(['config', 'user.email', 'test@fluorodiff.dev']);
  git(['config', 'user.name', 'FluoroDiff Test']);
  git(['add', '-A']);
  git(['commit', '-m', 'initial defective webhook']);

  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('fluorodiff-crew CLI entrypoint (src/cli.ts)', () => {
  it('prints help text and exits 0 on --help', () => {
    let stdout = '';
    let stderr = '';
    const code = runCli(['--help'], {
      io: {
        stdout: (t) => {
          stdout += t;
        },
        stderr: (t) => {
          stderr += t;
        },
      },
    });

    expect(code).toBe(0);
    expect(stderr).toBe('');
    expect(stdout).toBe(HELP_TEXT);
    expect(stdout).toContain('fluorodiff-crew patrol --repo <path> --pr <num>');
    expect(stdout).toContain('fluorodiff-crew eval');
  });

  it('runs `eval --repo <path>` and fails on residual AST defects, then passes after clean repair', () => {
    const repo = createGitRepoWithDefect();

    // 1. Defective repo -> FAIL verdict JSON + exit 1
    let failOut = '';
    const failCode = runCli(['eval', '--repo', repo], {
      io: {
        stdout: (t) => {
          failOut += t;
        },
        stderr: () => {},
      },
    });
    expect(failCode).toBe(1);
    const failVerdict = EvalVerdictSchema.parse(JSON.parse(failOut));
    expect(failVerdict.verdict).toBe('FAIL');
    expect(failVerdict.checks.zeroBlockingFindings).toBe('fail');
    expect(failVerdict.afterBlockingCount).toBe(1);

    // 2. Apply clean repair -> PASS verdict JSON + exit 0
    fs.writeFileSync(
      path.join(repo, 'src', 'webhook.ts'),
      [
        'export function handleWebhook(fn: () => void): void {',
        '  try {',
        '    fn();',
        '  } catch (err) {',
        '    throw err;',
        '  }',
        '}',
      ].join('\n') + '\n',
      'utf8',
    );

    let passOut = '';
    const passCode = runCli(['eval', '--repo', repo], {
      io: {
        stdout: (t) => {
          passOut += t;
        },
        stderr: () => {},
      },
    });
    expect(passCode).toBe(0);
    const passVerdict = EvalVerdictSchema.parse(JSON.parse(passOut));
    expect(passVerdict.verdict).toBe('PASS');
    expect(passVerdict.afterBlockingCount).toBe(0);
    expect(passVerdict.checks.zeroBlockingFindings).toBe('pass');
  });

  it('wires patrol --repo <path> --pr <num> --dry-run end-to-end through dispatch -> repair -> AST eval -> publisher', () => {
    const repo = createGitRepoWithDefect();
    let stdout = '';
    let stderr = '';

    const code = runCli(['patrol', '--repo', repo, '--pr', '77', '--dry-run'], {
      io: {
        stdout: (t) => {
          stdout += t;
        },
        stderr: (t) => {
          stderr += t;
        },
      },
      repairExecutor: ({ repoRoot }) => {
        fs.writeFileSync(
          path.join(repoRoot, 'src', 'webhook.ts'),
          [
            'export function handleWebhook(fn: () => void): void {',
            '  try {',
            '    fn();',
            '  } catch (err) {',
            '    throw err;',
            '  }',
            '}',
          ].join('\n') + '\n',
          'utf8',
        );
        return { status: 0, stdout: 'repaired', stderr: '' };
      },
    });

    expect(code).toBe(0);
    expect(stderr).toBe('');
    const payload = JSON.parse(stdout) as {
      command: string;
      dryRun: boolean;
      dockerEvalCommand: { command: string; args: string[] };
      outcome: {
        action: string;
        verdict?: { verdict: string; afterBlockingCount: number };
        publishResult?: { published: boolean; reviewBranch: string; targetBaseBranch: string };
      };
    };

    expect(payload.command).toBe('patrol');
    expect(payload.dryRun).toBe(true);
    expect(payload.dockerEvalCommand.command).toBe('docker');
    expect(payload.dockerEvalCommand.args).toContain('--network=none');
    expect(payload.outcome.action).toBe('published-review-branch');
    expect(payload.outcome.verdict?.verdict).toBe('PASS');
    expect(payload.outcome.verdict?.afterBlockingCount).toBe(0);
    expect(payload.outcome.publishResult?.published).toBe(true);
    expect(payload.outcome.publishResult?.reviewBranch).toMatch(
      /^fluorodiff\/exorcise-pr-77-[0-9a-f]{7}$/,
    );
    expect(payload.outcome.publishResult?.targetBaseBranch).toBe('feat/webhook-fix');
  });

  it('rejects missing --pr flag on patrol with exit 1', () => {
    let stderr = '';
    const code = runCli(['patrol', '--repo', '.'], {
      io: {
        stdout: () => {},
        stderr: (t) => {
          stderr += t;
        },
      },
    });
    expect(code).toBe(1);
    expect(stderr).toContain('--pr <num> is required');
  });
});
