import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const REVIEW_BRANCH_REGEX =
  /^fluorodiff\/exorcise-pr-[1-9][0-9]*-[0-9a-f]{7,12}$/;

export const PROTECTED_PATH_PATTERNS: readonly RegExp[] = [
  /^\.kiro(\/|$)/,
  /^\.git(\/|$)/,
  /^package\.json$/,
  /(^|\/)pnpm-lock\.yaml$/,
  /(^|\/)package-lock\.json$/,
  /(^|\/)yarn\.lock$/,
  /^\.github\/workflows(\/|$)/,
  /(^|\/)Dockerfile(\.[^/]+)?$/,
];

export const SECRET_PATTERNS: ReadonlyArray<{ name: string; regex: RegExp }> = [
  {
    name: 'aws-access-key',
    regex: /(?:A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}/,
  },
  {
    name: 'github-token',
    regex: /(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})/,
  },
  {
    name: 'private-key-pem',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  },
  {
    name: 'provider-token',
    regex: /(?:sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{24,})/,
  },
];

const CREDENTIAL_ASSIGNMENT_REGEX =
  /\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"`]([^\s'"`]{24,})['"`]/i;

export function normalizePosixPath(filePath: string): string {
  return filePath
    .replaceAll('\\', '/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '');
}

export function isProtectedPath(repoRelativePath: string): boolean {
  const normalized = normalizePosixPath(repoRelativePath);
  return PROTECTED_PATH_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function isKiroPath(repoRelativePath: string): boolean {
  const normalized = normalizePosixPath(repoRelativePath);
  return normalized === '.kiro' || normalized.startsWith('.kiro/');
}

export function computeSha256Hex(content: string | Buffer): string {
  return createHash('sha256').update(content).digest('hex');
}

export function computePatchSha256(patchDiff: string): string {
  return `sha256:${computeSha256Hex(patchDiff)}`;
}

export function computeShannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export interface SymlinkViolation {
  path: string;
  reason: string;
}

export function checkSymlinkHygiene(repoRoot: string): {
  ok: boolean;
  violations: SymlinkViolation[];
} {
  const violations: SymlinkViolation[] = [];
  const realRoot = fs.realpathSync(repoRoot);
  const kiroRealPrefix = path.join(realRoot, '.kiro');
  const gitRealPrefix = path.join(realRoot, '.git');

  function walk(dirPath: string): void {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') {
        continue;
      }
      const fullPath = path.join(dirPath, entry.name);
      const relPath = normalizePosixPath(path.relative(repoRoot, fullPath));
      const stat = fs.lstatSync(fullPath);

      if (stat.isSymbolicLink()) {
        let resolved: string;
        try {
          resolved = fs.realpathSync(fullPath);
        } catch {
          violations.push({
            path: relPath,
            reason: 'Dangling or cyclic symlink detected inside repository.',
          });
          continue;
        }

        const withinRoot =
          resolved === realRoot || resolved.startsWith(`${realRoot}${path.sep}`);
        if (!withinRoot) {
          violations.push({
            path: relPath,
            reason: `Symlink escapes repository root (${resolved}).`,
          });
          continue;
        }

        if (
          resolved === kiroRealPrefix ||
          resolved.startsWith(`${kiroRealPrefix}${path.sep}`) ||
          resolved === gitRealPrefix ||
          resolved.startsWith(`${gitRealPrefix}${path.sep}`)
        ) {
          violations.push({
            path: relPath,
            reason: 'Symlink targets protected .kiro/ or .git/ directory.',
          });
        }
        continue;
      }

      if (stat.isDirectory()) {
        walk(fullPath);
      }
    }
  }

  walk(repoRoot);
  return { ok: violations.length === 0, violations };
}

export function validateAllowlistDiff(
  changedFiles: readonly string[],
  findingFiles: readonly string[],
): {
  ok: boolean;
  violations: string[];
  protectedViolations: string[];
} {
  const allowedSet = new Set(
    findingFiles
      .map((file) => normalizePosixPath(file))
      .filter((file) => !isProtectedPath(file)),
  );

  const violations: string[] = [];
  const protectedViolations: string[] = [];

  for (const rawFile of changedFiles) {
    const file = normalizePosixPath(rawFile);
    if (isProtectedPath(file)) {
      protectedViolations.push(file);
      violations.push(file);
      continue;
    }
    if (!allowedSet.has(file)) {
      violations.push(file);
    }
  }

  return {
    ok: violations.length === 0,
    violations,
    protectedViolations,
  };
}

export interface SecretFinding {
  rule: string;
  lineNumber: number;
  redactedPreview: string;
}

export function scanDiffForSecrets(diffText: string): {
  ok: boolean;
  findings: SecretFinding[];
} {
  const findings: SecretFinding[] = [];
  const lines = diffText.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (!line.startsWith('+') || line.startsWith('+++')) {
      continue;
    }
    const addedContent = line.slice(1);

    for (const pattern of SECRET_PATTERNS) {
      if (pattern.regex.test(addedContent)) {
        findings.push({
          rule: pattern.name,
          lineNumber: i + 1,
          redactedPreview: `${addedContent.slice(0, 24)}...[REDACTED]`,
        });
      }
    }

    const credMatch = CREDENTIAL_ASSIGNMENT_REGEX.exec(addedContent);
    const literal = credMatch?.[1];
    if (literal && computeShannonEntropy(literal) >= 4.2) {
      findings.push({
        rule: 'high-entropy-credential-literal',
        lineNumber: i + 1,
        redactedPreview: `${addedContent.slice(0, 24)}...[REDACTED]`,
      });
    }
  }

  return { ok: findings.length === 0, findings };
}

export function buildSafeReviewBranchName(
  prNumber: number,
  commitSha: string,
): string {
  if (!Number.isInteger(prNumber) || prNumber < 1) {
    throw new Error(`Invalid PR number: ${String(prNumber)}`);
  }
  const normalizedSha = commitSha.trim().toLowerCase();
  if (!/^[0-9a-f]{7,40}$/.test(normalizedSha)) {
    throw new Error(`Invalid commit SHA: ${commitSha}`);
  }
  const shortSha = normalizedSha.slice(0, 7);
  const branchName = `fluorodiff/exorcise-pr-${prNumber}-${shortSha}`;
  if (!REVIEW_BRANCH_REGEX.test(branchName)) {
    throw new Error(`Constructed review branch failed policy regex: ${branchName}`);
  }
  return branchName;
}
