import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatJson,
  formatMarkdown,
  formatSarif,
  runPolicyGate,
} from '../src/index.js';

describe('Reporters (SARIF 2.1.0, Markdown, JSON)', () => {
  const sampleReport = runPolicyGate({
    mode: 'scan',
    files: [
      { path: 'src/bad.js', content: 'eval(input);\ndebugger;\n', isBinary: false },
      { path: '.env', content: 'FOO=bar\n', isBinary: false },
    ],
  });

  it('produces valid SARIF 2.1.0 schema output', () => {
    const raw = formatSarif(sampleReport);
    const sarif = JSON.parse(raw);

    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);

    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, '@datadock-labs/ai-pr-policy-gate');
    assert.equal(run.tool.driver.rules.length, 10);
    assert.equal(run.results.length, sampleReport.findings.length);

    for (const result of run.results) {
      assert.ok(result.ruleId);
      assert.ok(result.level === 'error' || result.level === 'warning');
      assert.ok(result.message?.text);
      const loc = result.locations[0].physicalLocation;
      assert.ok(loc.artifactLocation.uri);
      assert.equal(loc.artifactLocation.uriBaseId, '%SRCROOT%');
      assert.ok(Number.isInteger(loc.region.startLine) && loc.region.startLine >= 1);
      assert.ok(Number.isInteger(result.ruleIndex));
    }
  });

  it('produces clean GitHub Step Summary Markdown table and handles pass report', () => {
    const failMd = formatMarkdown(sampleReport);
    assert.ok(failMd.includes('FAIL'));
    assert.ok(failMd.includes('NO_DANGEROUS_CODE'));
    assert.ok(failMd.includes('NO_FORBIDDEN_FILES'));
    assert.ok(failMd.includes('`src/bad.js:1`'));
    assert.ok(failMd.includes('| Severity | Rule | Location | Message | Remediation |'));

    const passReport = runPolicyGate({ mode: 'scan', files: [] });
    const passMd = formatMarkdown(passReport);
    assert.ok(passMd.includes('PASS'));
    assert.ok(passMd.includes('zero findings'));
  });

  it('escapes pipes and newlines in Markdown table cells', () => {
    const customReport = {
      ...sampleReport,
      findings: [
        {
          ruleId: 'WORKFLOW_SECURITY',
          severity: 'error',
          file: '.github/workflows/ci.yml',
          line: 10,
          message: 'bad curl | bash\nnext line',
          remediation: 'remove | pipe',
        },
      ],
    };
    const md = formatMarkdown(customReport);
    assert.ok(md.includes('bad curl \\| bash next line'));
    assert.ok(md.includes('remove \\| pipe'));
  });

  it('produces deterministic JSON output ending in LF', () => {
    const json1 = formatJson(sampleReport);
    const json2 = formatJson(sampleReport);
    assert.equal(json1, json2);
    assert.ok(json1.endsWith('\n'));
    const parsed = JSON.parse(json1);
    assert.equal(parsed.status, 'fail');
    assert.equal(parsed.counts.errors, 2);
    assert.equal(parsed.counts.warnings, 1);
  });
});
