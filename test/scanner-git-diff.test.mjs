import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveConfig, runPolicyGate, scanGitDiff } from '../src/index.js';

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function createTempRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-git-'));
  git(dir, ['init', '-b', 'main']);
  git(dir, ['config', 'user.email', 'ci@datadock.local']);
  git(dir, ['config', 'user.name', 'DataDock CI']);
  return dir;
}

describe('Scanner git diff mode (real temporary repository)', () => {
  it('scans only changed files and detects LOCKFILE_DRIFT, MISSING_TEST_CHANGES, and NO_HARDCODED_SECRETS', () => {
    const repo = createTempRepo();
    try {
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"demo","version":"1.0.0"}\n');
      fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"name":"demo","lockfileVersion":3}\n');
      // Existing untouched file with eval() should NOT be flagged in diff mode
      fs.writeFileSync(path.join(repo, 'src', 'legacy.js'), 'eval("old");\n');
      fs.writeFileSync(path.join(repo, 'src', 'app.js'), 'export const v = 1;\n');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'base']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']);

      git(repo, ['checkout', '-b', 'feat/ai-change']);
      fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"demo","version":"1.0.1"}\n');
      const fakeKey = 'AKIA' + '555566667777ABCD';
      fs.writeFileSync(path.join(repo, 'src', 'app.js'), `export const key = "${fakeKey}";\n`);
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'pr change']);

      const config = resolveConfig({ rootDir: repo });
      const scan = scanGitDiff(repo, { baseRef: baseSha, headRef: 'HEAD' }, config);
      const report = runPolicyGate({ ...scan, config });

      assert.equal(scan.mode, 'diff');
      assert.deepEqual(scan.changedFiles.sort(), ['package.json', 'src/app.js']);
      assert.equal(scan.totalAddedLines, 2);
      assert.equal(report.failed, true);

      const ruleIds = new Set(report.findings.map((f) => f.ruleId));
      assert.ok(ruleIds.has('NO_HARDCODED_SECRETS'));
      assert.ok(ruleIds.has('LOCKFILE_DRIFT'));
      assert.ok(ruleIds.has('MISSING_TEST_CHANGES'));
      assert.ok(!ruleIds.has('NO_DANGEROUS_CODE'), 'untouched legacy.js must not be scanned');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('passes clean PR diff when tests and lockfile are updated together', () => {
    const repo = createTempRepo();
    try {
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
      fs.mkdirSync(path.join(repo, 'test'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"demo","version":"1.0.0"}\n');
      fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"name":"demo","lockfileVersion":3}\n');
      fs.writeFileSync(path.join(repo, 'src', 'math.js'), 'export const add = (a, b) => a + b;\n');
      fs.writeFileSync(path.join(repo, 'test', 'math.test.js'), "import { add } from '../src/math.js';\nconsole.log(add(1, 2));\n");
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'init']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']);

      fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"demo","version":"1.1.0"}\n');
      fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"name":"demo","version":"1.1.0","lockfileVersion":3}\n');
      fs.writeFileSync(path.join(repo, 'src', 'math.js'), 'export const add = (a, b) => a + b;\nexport const sub = (a, b) => a - b;\n');
      fs.writeFileSync(path.join(repo, 'test', 'math.test.js'), "import { add, sub } from '../src/math.js';\nconsole.log(add(1, 2), sub(2, 1));\n");
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'add sub']);

      const config = resolveConfig({ rootDir: repo });
      const scan = scanGitDiff(repo, { baseRef: baseSha, headRef: 'HEAD' }, config);
      const report = runPolicyGate({ ...scan, config });

      assert.equal(report.status, 'pass');
      assert.equal(report.counts.errors, 0);
      assert.equal(report.counts.warnings, 0);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('triggers PR_BLAST_RADIUS when added lines exceed maxLines in real git diff', () => {
    const repo = createTempRepo();
    try {
      fs.mkdirSync(path.join(repo, 'docs'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'docs', 'a.md'), 'init\n');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'init']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']);

      const bigLines = Array.from({ length: 60 }, (_, i) => `line ${i}`).join('\n') + '\n';
      fs.writeFileSync(path.join(repo, 'docs', 'a.md'), bigLines);
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'big change']);

      const config = resolveConfig({ rootDir: repo, overrides: { maxLines: 50 } });
      const scan = scanGitDiff(repo, { baseRef: baseSha, headRef: 'HEAD' }, config);
      const report = runPolicyGate({ ...scan, config });

      assert.ok(scan.totalAddedLines >= 59);
      assert.ok(report.findings.some((f) => f.ruleId === 'PR_BLAST_RADIUS'));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('rejects option-injection git refs starting with hyphen', () => {
    const repo = createTempRepo();
    try {
      assert.throws(() => scanGitDiff(repo, { baseRef: '--exec=whoami', headRef: 'HEAD' }));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
