import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ALL_RULES,
  ConfigError,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  shouldFailGate,
} from '../src/index.js';

describe('Engine & Config', () => {
  it('registers exactly 10 deterministic policy rules', () => {
    assert.equal(ALL_RULES.length, 10);
    const ids = ALL_RULES.map((r) => r.id);
    assert.deepEqual(ids, [
      'NO_HARDCODED_SECRETS',
      'NO_FORBIDDEN_FILES',
      'WORKFLOW_SECURITY',
      'NO_DANGEROUS_CODE',
      'MERGE_CONFLICT_AND_SYNTAX',
      'LOCKFILE_DRIFT',
      'MISSING_TEST_CHANGES',
      'PR_BLAST_RADIUS',
      'NO_DEBUG_LEFTOVERS',
      'BROKEN_LOCAL_IMPORTS',
    ]);
  });

  it('merges .pr-policy.json with CLI/Action overrides', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, '.pr-policy.json'),
        JSON.stringify({
          maxFiles: 12,
          maxLines: 500,
          disableRules: ['NO_DEBUG_LEFTOVERS'],
          ignorePaths: ['vendor'],
          ruleSeverities: { PR_BLAST_RADIUS: 'error' },
        }),
      );

      const cfg = resolveConfig({
        rootDir: tmpDir,
        overrides: { maxFiles: 20, disableRules: 'MISSING_TEST_CHANGES' },
      });

      assert.equal(cfg.maxFiles, 20);
      assert.equal(cfg.maxLines, 500);
      assert.ok(cfg.disableRules.includes('NO_DEBUG_LEFTOVERS'));
      assert.ok(cfg.disableRules.includes('MISSING_TEST_CHANGES'));
      assert.ok(cfg.ignorePaths.includes('node_modules'));
      assert.ok(cfg.ignorePaths.includes('vendor'));
      assert.equal(cfg.ruleSeverities.PR_BLAST_RADIUS, 'error');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, negative maxFiles, or missing explicit config', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-badcfg-'));
    try {
      assert.throws(() => resolveConfig({ rootDir: tmpDir, configPath: 'nope.json' }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: tmpDir, overrides: { failOn: 'critical' } }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: tmpDir, overrides: { maxFiles: -5 } }), ConfigError);
      assert.throws(
        () => resolveConfig({ rootDir: tmpDir, overrides: { ruleSeverities: { NO_DEBUG_LEFTOVERS: 'fatal' } } }),
        ConfigError,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('evaluates failOn and strict threshold matrix accurately', () => {
    assert.equal(shouldFailGate({ errors: 0, warnings: 0, failOn: 'error', strict: false }), false);
    assert.equal(shouldFailGate({ errors: 0, warnings: 2, failOn: 'error', strict: false }), false);
    assert.equal(shouldFailGate({ errors: 1, warnings: 0, failOn: 'error', strict: false }), true);
    assert.equal(shouldFailGate({ errors: 0, warnings: 1, failOn: 'warning', strict: false }), true);
    assert.equal(shouldFailGate({ errors: 0, warnings: 1, failOn: 'error', strict: true }), true);
    assert.equal(shouldFailGate({ errors: 5, warnings: 5, failOn: 'none', strict: true }), false);
  });

  it('ignores node_modules, dist, build, coverage, and .git in scanDirectory', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-ignore-'));
    try {
      for (const dir of ['node_modules/pkg', 'dist', 'build', 'coverage', '.git', 'src']) {
        fs.mkdirSync(path.join(tmpDir, dir), { recursive: true });
      }
      const badContent = 'eval(x);\n';
      fs.writeFileSync(path.join(tmpDir, 'node_modules/pkg/index.js'), badContent);
      fs.writeFileSync(path.join(tmpDir, 'dist/bundle.js'), badContent);
      fs.writeFileSync(path.join(tmpDir, 'build/out.js'), badContent);
      fs.writeFileSync(path.join(tmpDir, 'coverage/cov.js'), badContent);
      fs.writeFileSync(path.join(tmpDir, '.git/HEAD'), badContent);
      fs.writeFileSync(path.join(tmpDir, 'src/clean.js'), 'export const ok = 42;\n');

      const config = resolveConfig({ rootDir: tmpDir });
      const scan = scanDirectory(tmpDir, config);
      const report = runPolicyGate({ ...scan, config });

      assert.equal(scan.files.length, 1);
      assert.equal(scan.files[0].path, 'src/clean.js');
      assert.equal(report.status, 'pass');
      assert.equal(report.counts.total, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('respects disableRules and ruleSeverities overrides with deterministic sorting', () => {
    const config = resolveConfig({
      overrides: {
        disableRules: ['NO_DANGEROUS_CODE'],
        ruleSeverities: { NO_DEBUG_LEFTOVERS: 'error' },
      },
    });

    const report = runPolicyGate({
      mode: 'scan',
      files: [
        { path: 'src/b.js', content: 'debugger;\n', isBinary: false },
        { path: 'src/a.js', content: 'eval(1);\ndebugger;\n', isBinary: false },
      ],
      config,
    });

    assert.equal(report.failed, true);
    assert.equal(report.counts.errors, 2);
    assert.equal(report.findings[0].file, 'src/a.js');
    assert.equal(report.findings[1].file, 'src/b.js');
    assert.ok(!report.findings.some((f) => f.ruleId === 'NO_DANGEROUS_CODE'));
  });
});
