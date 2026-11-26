import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSafeReviewBranchName,
  checkSymlinkHygiene,
  isProtectedPath,
  scanDiffForSecrets,
  validateAllowlistDiff,
} from '../src/security.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fd-crew-sec-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('security primitives', () => {
  it('identifies protected paths accurately', () => {
    expect(isProtectedPath('.kiro/specs/fluorodiff-contract.json')).toBe(true);
    expect(isProtectedPath('.git/config')).toBe(true);
    expect(isProtectedPath('package.json')).toBe(true);
    expect(isProtectedPath('pnpm-lock.yaml')).toBe(true);
    expect(isProtectedPath('.github/workflows/ci.yml')).toBe(true);
    expect(isProtectedPath('docker/Dockerfile.eval')).toBe(true);
    expect(isProtectedPath('src/orders.ts')).toBe(false);
  });

  it('validates allowlist diffs and rejects protected or out-of-allowlist edits', () => {
    const ok = validateAllowlistDiff(['src/a.ts'], ['src/a.ts', 'src/b.ts']);
    expect(ok.ok).toBe(true);
    expect(ok.violations).toEqual([]);

    const outOfScope = validateAllowlistDiff(['src/a.ts', 'src/c.ts'], ['src/a.ts']);
    expect(outOfScope.ok).toBe(false);
    expect(outOfScope.violations).toEqual(['src/c.ts']);

    const protectedEdit = validateAllowlistDiff(
      ['.kiro/specs/contract.json'],
      ['.kiro/specs/contract.json'],
    );
    expect(protectedEdit.ok).toBe(false);
    expect(protectedEdit.protectedViolations).toEqual(['.kiro/specs/contract.json']);
  });

  it('detects secret patterns in added diff lines and ignores removed lines', () => {
    const cleanDiff = [
      '--- a/src/auth.ts',
      '+++ b/src/auth.ts',
      '-const oldKey = "AKIA1234567890ABCDEF";',
      '+const key = process.env.API_KEY;',
    ].join('\n');
    expect(scanDiffForSecrets(cleanDiff).ok).toBe(true);

    const awsDiff = '+const key = "AKIA1234567890ABCDEF";';
    const awsScan = scanDiffForSecrets(awsDiff);
    expect(awsScan.ok).toBe(false);
    expect(awsScan.findings[0]?.rule).toBe('aws-access-key');

    const pemDiff = '+const pem = "-----BEGIN RSA PRIVATE KEY-----";';
    const pemScan = scanDiffForSecrets(pemDiff);
    expect(pemScan.ok).toBe(false);
    expect(pemScan.findings[0]?.rule).toBe('private-key-pem');

    const highEntropyDiff =
      '+const api_key = "aB9$kL2mN8pQ4rS7tU1vW5xY0zC3eF6gH";';
    const highEntropyScan = scanDiffForSecrets(highEntropyDiff);
    expect(highEntropyScan.ok).toBe(false);
    expect(highEntropyScan.findings[0]?.rule).toBe('high-entropy-credential-literal');
  });

  it('detects escaping symlinks and symlinks targeting .kiro/', () => {
    const repo = createTempDir();
    fs.mkdirSync(path.join(repo, '.kiro'), { recursive: true });
    fs.writeFileSync(path.join(repo, '.kiro', 'rule.md'), 'rule', 'utf8');
    fs.writeFileSync(path.join(repo, 'index.ts'), 'export const x = 1;\n', 'utf8');

    expect(checkSymlinkHygiene(repo).ok).toBe(true);

    // Symlink into .kiro/
    fs.symlinkSync(
      path.join(repo, '.kiro', 'rule.md'),
      path.join(repo, 'sneaky-kiro-link.md'),
    );
    const kiroLink = checkSymlinkHygiene(repo);
    expect(kiroLink.ok).toBe(false);
    expect(kiroLink.violations[0]?.path).toBe('sneaky-kiro-link.md');

    fs.unlinkSync(path.join(repo, 'sneaky-kiro-link.md'));

    // Escaping symlink outside repo
    const outsideFile = path.join(createTempDir(), 'outside.txt');
    fs.writeFileSync(outsideFile, 'secret', 'utf8');
    fs.symlinkSync(outsideFile, path.join(repo, 'escape.txt'));
    const escapeLink = checkSymlinkHygiene(repo);
    expect(escapeLink.ok).toBe(false);
    expect(escapeLink.violations[0]?.path).toBe('escape.txt');
  });

  it('constructs strict review branch names and rejects invalid inputs', () => {
    expect(buildSafeReviewBranchName(42, 'A1B2C3D4E5F6')).toBe(
      'fluorodiff/exorcise-pr-42-a1b2c3d',
    );
    expect(() => buildSafeReviewBranchName(0, 'a1b2c3d')).toThrow();
    expect(() => buildSafeReviewBranchName(42, 'not-a-sha!')).toThrow();
  });
});
