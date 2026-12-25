import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig, runPolicyGate, scanDirectory } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectTextFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectTextFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('Package & Repository Hygiene', () => {
  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and Node >= 18', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/ai-pr-policy-gate');
    assert.equal(pkg.version, '1.0.2');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.bin['pr-policy-gate'], './bin/pr-policy-gate.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.equal(pkg.engines.node, '>=18');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml defines Node24 entrypoint, branding, and all required inputs/outputs', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('using: "node24"') || yml.includes("using: 'node24'"));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"') || yml.includes("main: 'bin/action-entry.mjs'"));
    assert.ok(yml.includes('icon: shield'));
    assert.ok(yml.includes('color: blue'));

    for (const input of [
      'path:',
      'base-ref:',
      'head-ref:',
      'fail-on:',
      'config:',
      'disable-rules:',
      'max-files:',
      'max-lines:',
      'sarif-file:',
      'write-summary:',
      'strict:',
    ]) {
      assert.ok(yml.includes(input), `action.yml missing input ${input}`);
    }

    for (const output of [
      'status:',
      'errors:',
      'warnings:',
      'total-findings:',
      'sarif-file:',
    ]) {
      assert.ok(yml.includes(output), `action.yml missing output ${output}`);
    }

    assert.ok(fs.existsSync(path.join(REPO_ROOT, 'bin', 'action-entry.mjs')));
  });

  it('all repository files are UTF-8 without BOM and use LF line endings', () => {
    const files = collectTextFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      const text = buf.toString('utf8');
      assert.ok(!text.includes('\r\n'), `CRLF line endings found in ${rel}`);
    }
  });

  it('passes dogfood self-scan of src/, bin/, and root files with zero errors and zero warnings', () => {
    const config = resolveConfig({ rootDir: REPO_ROOT, overrides: { ignorePaths: ['test'] } });
    const scan = scanDirectory(REPO_ROOT, config);
    const report = runPolicyGate({ ...scan, config });
    assert.ok(scan.files.length >= 20);
    assert.equal(report.counts.errors, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.warnings, 0, JSON.stringify(report.findings, null, 2));
  });
});
