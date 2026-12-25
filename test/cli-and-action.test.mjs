import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'pr-policy-gate.mjs');
const ACTION_ENTRY = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');

function runCli(args, cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: 'utf8',
  });
}

describe('CLI (bin/pr-policy-gate.mjs)', () => {
  it('supports --help, --version, and rules --json with exit code 0', () => {
    const help = runCli(['--help']);
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('pr-policy-gate scan'));

    const ver = runCli(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');

    const rules = runCli(['rules', '--json']);
    assert.equal(rules.status, 0);
    const list = JSON.parse(rules.stdout);
    assert.equal(list.length, 10);
  });

  it('exits 0 on clean directory and writes SARIF 2.1.0 report', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-cli-ok-'));
    try {
      const scanDir = path.join(tmpDir, 'proj');
      fs.mkdirSync(scanDir, { recursive: true });
      fs.writeFileSync(path.join(scanDir, 'index.js'), 'export const hello = "world";\n');
      const sarifOut = path.join(tmpDir, 'out', 'results.sarif');

      const res = runCli(['scan', scanDir, '--json', '--sarif', sarifOut]);
      assert.equal(res.status, 0);
      const report = JSON.parse(res.stdout);
      assert.equal(report.status, 'pass');
      assert.ok(fs.existsSync(sarifOut));
      const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
      assert.equal(sarif.version, '2.1.0');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('exits 1 on error findings, respects --fail-on none and --disable, and supports --markdown', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-cli-fail-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'bad.js'), 'eval(x);\n');

      const fail = runCli(['scan', tmpDir]);
      assert.equal(fail.status, 1);
      assert.ok(fail.stdout.includes('NO_DANGEROUS_CODE'));

      const warnNone = runCli(['scan', tmpDir, '--fail-on', 'none', '--markdown']);
      assert.equal(warnNone.status, 0);
      assert.ok(warnNone.stdout.includes('PASS'));

      const disabled = runCli(['scan', tmpDir, '--disable', 'NO_DANGEROUS_CODE']);
      assert.equal(disabled.status, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('exits 1 on warning-only findings when --fail-on warning or --strict is set', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-cli-warn-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'dev.js'), 'debugger;\n');

      assert.equal(runCli(['scan', tmpDir]).status, 0);
      assert.equal(runCli(['scan', tmpDir, '--fail-on', 'warning']).status, 1);
      assert.equal(runCli(['scan', tmpDir, '--strict']).status, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('exits 2 on usage, config, or missing git ref errors', () => {
    assert.equal(runCli(['unknowncmd']).status, 2);
    assert.equal(runCli(['--bogus-flag']).status, 2);
    assert.equal(runCli(['diff']).status, 2);
    assert.equal(runCli(['scan', '.', '--fail-on', 'invalid']).status, 2);
    assert.equal(runCli(['scan', '.', '--config', 'does-not-exist.json']).status, 2);
  });

  it('runs diff subcommand against a real temp git repo', () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-cli-diff-'));
    try {
      execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'ci@datadock.local'], { cwd: repo, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'CI'], { cwd: repo, stdio: 'ignore' });
      fs.writeFileSync(path.join(repo, 'a.js'), 'export const a = 1;\n');
      execFileSync('git', ['add', '.'], { cwd: repo, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: repo, stdio: 'ignore' });
      const base = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim();

      fs.writeFileSync(path.join(repo, 'a.js'), 'export const a = eval(1);\n');
      execFileSync('git', ['add', '.'], { cwd: repo, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'bad'], { cwd: repo, stdio: 'ignore' });

      const res = runCli(['diff', '--base', base, '--head', 'HEAD', '--path', repo, '--json']);
      assert.equal(res.status, 1);
      const report = JSON.parse(res.stdout);
      assert.equal(report.mode, 'diff');
      assert.ok(report.findings.some((f) => f.ruleId === 'NO_DANGEROUS_CODE'));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe('GitHub Action entry (bin/action-entry.mjs)', () => {
  it('reads INPUT_* (including hyphenated names), writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and SARIF', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-action-'));
    try {
      const workspace = path.join(tmpDir, 'ws');
      fs.mkdirSync(workspace, { recursive: true });
      fs.writeFileSync(path.join(workspace, 'app.js'), 'debugger;\neval(input);\n');

      const outputFile = path.join(tmpDir, 'github_output.txt');
      const summaryFile = path.join(tmpDir, 'github_summary.md');

      const res = spawnSync(process.execPath, [ACTION_ENTRY], {
        cwd: workspace,
        encoding: 'utf8',
        env: {
          ...process.env,
          GITHUB_WORKSPACE: workspace,
          GITHUB_OUTPUT: outputFile,
          GITHUB_STEP_SUMMARY: summaryFile,
          INPUT_PATH: '.',
          'INPUT_FAIL-ON': 'error',
          'INPUT_SARIF-FILE': 'reports/gate.sarif',
          'INPUT_WRITE-SUMMARY': 'true',
          INPUT_STRICT: 'false',
        },
      });

      assert.equal(res.status, 1);
      assert.ok(res.stdout.includes('::error file=app.js'));
      assert.ok(res.stdout.includes('::warning file=app.js'));

      const outputs = fs.readFileSync(outputFile, 'utf8');
      assert.ok(outputs.includes('status=fail'));
      assert.ok(outputs.includes('errors=1'));
      assert.ok(outputs.includes('warnings=1'));
      assert.ok(outputs.includes('total-findings=2'));
      assert.ok(outputs.includes('sarif-file=reports/gate.sarif'));

      const summary = fs.readFileSync(summaryFile, 'utf8');
      assert.ok(summary.includes('AI-PR & Shift-Left Policy Gate'));
      assert.ok(summary.includes('NO_DANGEROUS_CODE'));
      assert.ok(summary.includes('NO_DEBUG_LEFTOVERS'));

      const sarifPath = path.join(workspace, 'reports', 'gate.sarif');
      assert.ok(fs.existsSync(sarifPath));
      const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results.length, 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('auto-detects pull_request event SHAs and passes clean PR with exit code 0', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-action-pr-'));
    try {
      const workspace = path.join(tmpDir, 'ws');
      fs.mkdirSync(path.join(workspace, 'src'), { recursive: true });
      fs.mkdirSync(path.join(workspace, 'test'), { recursive: true });

      execFileSync('git', ['init', '-b', 'main'], { cwd: workspace, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'ci@datadock.local'], { cwd: workspace, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'CI'], { cwd: workspace, stdio: 'ignore' });
      fs.writeFileSync(path.join(workspace, 'src', 'index.js'), 'export const x = 1;\n');
      fs.writeFileSync(path.join(workspace, 'test', 'index.test.js'), "import { x } from '../src/index.js';\nconsole.log(x);\n");
      execFileSync('git', ['add', '.'], { cwd: workspace, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: workspace, stdio: 'ignore' });
      const baseSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: workspace, encoding: 'utf8' }).trim();

      fs.writeFileSync(path.join(workspace, 'src', 'index.js'), 'export const x = 2;\n');
      fs.writeFileSync(path.join(workspace, 'test', 'index.test.js'), "import { x } from '../src/index.js';\nif (x !== 2) throw new Error();\n");
      execFileSync('git', ['add', '.'], { cwd: workspace, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'head'], { cwd: workspace, stdio: 'ignore' });
      const headSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: workspace, encoding: 'utf8' }).trim();

      const eventFile = path.join(tmpDir, 'event.json');
      fs.writeFileSync(
        eventFile,
        JSON.stringify({
          pull_request: {
            base: { sha: baseSha },
            head: { sha: headSha },
          },
        }),
      );
      const outputFile = path.join(tmpDir, 'out.txt');
      const summaryFile = path.join(tmpDir, 'summary.md');

      const res = spawnSync(process.execPath, [ACTION_ENTRY], {
        cwd: workspace,
        encoding: 'utf8',
        env: {
          ...process.env,
          GITHUB_WORKSPACE: workspace,
          GITHUB_EVENT_PATH: eventFile,
          GITHUB_OUTPUT: outputFile,
          GITHUB_STEP_SUMMARY: summaryFile,
          'INPUT_WRITE-SUMMARY': 'false',
        },
      });

      assert.equal(res.status, 0);
      const outputs = fs.readFileSync(outputFile, 'utf8');
      assert.ok(outputs.includes('status=pass'));
      assert.ok(outputs.includes('total-findings=0'));
      assert.equal(fs.existsSync(summaryFile), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
