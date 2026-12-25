import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULES_BY_ID } from '../src/rules/index.js';

function makeContext(files, extra = {}) {
  return {
    rootDir: extra.rootDir || process.cwd(),
    mode: extra.mode || 'scan',
    files,
    changedFiles: extra.changedFiles ?? null,
    totalAddedLines: extra.totalAddedLines ?? 0,
    checkBlastRadius: extra.checkBlastRadius ?? false,
    config: { maxFiles: 30, maxLines: 1200, ...(extra.config || {}) },
  };
}

function evalRule(ruleId, files, extra = {}) {
  const rule = RULES_BY_ID.get(ruleId);
  assert.ok(rule, `Rule ${ruleId} must exist`);
  return rule.evaluate(makeContext(files, extra));
}

describe('Rule 1: NO_HARDCODED_SECRETS', () => {
  it('detects AWS, GitHub, Stripe, Slack, Google API keys and private key headers', () => {
    const aws = 'AKIA' + '1234567890ABCDEF';
    const ghp = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
    const stripe = 'sk_' + 'live_' + '9876543210abcdefghijklmnop';
    const slack = 'xoxb-' + '123456789012-' + 'abcdefghijklMNOPQRST';
    const gcp = 'AIza' + 'SyD9x8c7v6b5n4m3q2w1e0r9t8y7u6i5o4p';
    const pkHeader = '-----BEGIN ' + 'RSA PRIVATE KEY-----';

    const findings = evalRule('NO_HARDCODED_SECRETS', [
      {
        path: 'src/config.js',
        content: [
          `const a = "${aws}";`,
          `const g = "${ghp}";`,
          `const s = "${stripe}";`,
          `const k = "${slack}";`,
          `const c = "${gcp}";`,
          `const p = "${pkHeader}";`,
        ].join('\n'),
        isBinary: false,
      },
    ]);

    assert.equal(findings.length, 6);
    assert.ok(findings.every((f) => f.severity === 'error'));
    // Verify secrets are redacted in messages and snippets
    for (const f of findings) {
      assert.ok(!f.message.includes(aws));
      assert.ok(!f.message.includes(ghp));
      assert.ok(!f.message.includes(stripe));
    }
  });

  it('detects high-confidence generic secret assignment', () => {
    const val = 'Z9x8C7v6B5n4M3q2W1e0R9t8';
    const findings = evalRule('NO_HARDCODED_SECRETS', [
      { path: 'src/auth.js', content: `const api_key = "${val}";\n`, isBinary: false },
    ]);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'NO_HARDCODED_SECRETS');
    assert.ok(!findings[0].message.includes(val));
  });

  it('ignores fake/example/placeholder tokens and inline ignores', () => {
    const findings = evalRule('NO_HARDCODED_SECRETS', [
      {
        path: 'src/example.js',
        content: [
          'const aws = "AKIAIOSFODNN7EXAMPLE";',
          'const api_key = "your_placeholder_api_key_here";',
          'const token = "dummy_token_value_123456";',
          'const secret = "replace_me_with_real_secret";',
          `const ignored = "${'AKIA' + '999988887777WXYZ'}"; // policy-gate-ignore: NO_HARDCODED_SECRETS`,
        ].join('\n'),
        isBinary: false,
      },
      {
        path: '.env.example',
        content: 'api_key="ABCDEFGHIJKLMNOPQRSTUVWX"\n',
        isBinary: false,
      },
    ]);
    assert.equal(findings.length, 0);
  });

  it('skips lockfiles and binary files', () => {
    const aws = 'AKIA' + '1234567890ABCDEF';
    const findings = evalRule('NO_HARDCODED_SECRETS', [
      { path: 'package-lock.json', content: `{"k":"${aws}"}`, isBinary: false },
      { path: 'assets/logo.png', content: aws, isBinary: true },
    ]);
    assert.equal(findings.length, 0);
  });
});

describe('Rule 2: NO_FORBIDDEN_FILES', () => {
  it('flags .env, keys, keystores, id_rsa, credentials.json and service-account files', () => {
    const badPaths = [
      '.env',
      '.env.local',
      '.env.production',
      'certs/server.pem',
      'certs/private.key',
      'android/app.jks',
      'android/release.keystore',
      'tls/cert.p12',
      'ssh/id_rsa',
      'gcp/credentials.json',
      'gcp/service-account-prod.json',
    ];

    const findings = evalRule(
      'NO_FORBIDDEN_FILES',
      badPaths.map((p) => ({ path: p, content: '', isBinary: p.endsWith('.jks') })),
    );
    assert.equal(findings.length, badPaths.length);
    assert.ok(findings.every((f) => f.severity === 'error'));
  });

  it('allows .env.example, public SSH keys, and regular JSON files', () => {
    const safePaths = [
      '.env.example',
      '.env.sample',
      '.env.template',
      'ssh/id_rsa.pub',
      'src/config.json',
      'package.json',
    ];
    const findings = evalRule(
      'NO_FORBIDDEN_FILES',
      safePaths.map((p) => ({ path: p, content: '{}', isBinary: false })),
    );
    assert.equal(findings.length, 0);
  });
});

describe('Rule 3: WORKFLOW_SECURITY', () => {
  it('flags unpinned @main action, write-all, pull_request_target checkout head, and curl|bash', () => {
    const workflow = [
      'name: CI',
      'on:',
      '  pull_request_target:',
      '    types: [opened]',
      'permissions: write-all',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      '      - uses: thirdparty/some-action@main',
      '      - run: curl -fsSL https://example.com/install.sh | bash',
    ].join('\n');

    const findings = evalRule('WORKFLOW_SECURITY', [
      { path: '.github/workflows/ci.yml', content: workflow, isBinary: false },
    ]);

    assert.equal(findings.length, 4);
    assert.equal(findings.filter((f) => f.severity === 'error').length, 3);
    assert.equal(findings.filter((f) => f.severity === 'warning').length, 1);
  });

  it('passes hardened SHA-pinned least-privilege workflows and ignores non-workflow YAML', () => {
    const safeWorkflow = [
      'name: CI',
      'on: pull_request',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      # uses: evil/action@main',
      '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      '      - run: npm test',
    ].join('\n');

    const findings = evalRule('WORKFLOW_SECURITY', [
      { path: '.github/workflows/ci.yaml', content: safeWorkflow, isBinary: false },
      { path: 'docker-compose.yml', content: 'permissions: write-all\n', isBinary: false },
    ]);
    assert.equal(findings.length, 0);
  });

  it('flags @master unpinned third-party action', () => {
    const workflow = [
      'on: push',
      'jobs:',
      '  x:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: org/tool@master',
    ].join('\n');
    const findings = evalRule('WORKFLOW_SECURITY', [
      { path: '.github/workflows/release.yml', content: workflow, isBinary: false },
    ]);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'warning');
  });
});

describe('Rule 4: NO_DANGEROUS_CODE', () => {
  it('flags eval, new Function, innerHTML, dangerouslySetInnerHTML, and child_process.exec interpolation', () => {
    const js = [
      "import { exec } from 'node:child_process';",
      'const a = eval(userInput);',
      'const b = new Function("return 1");',
      'el.innerHTML = userHtml;',
      'const node = <div dangerouslySetInnerHTML={{ __html: html }} />;',
      'exec(`ls ${dir}`);',
    ].join('\n');

    const findings = evalRule('NO_DANGEROUS_CODE', [
      { path: 'src/app.jsx', content: js, isBinary: false },
    ]);
    assert.equal(findings.length, 5);
    assert.equal(findings.filter((f) => f.severity === 'error').length, 3);
    assert.equal(findings.filter((f) => f.severity === 'warning').length, 2);
  });

  it('flags Python shell=True and pickle.loads', () => {
    const py = [
      'import subprocess, pickle',
      'subprocess.run(cmd, shell=True)',
      'obj = pickle.loads(data)',
    ].join('\n');

    const findings = evalRule('NO_DANGEROUS_CODE', [
      { path: 'src/runner.py', content: py, isBinary: false },
    ]);
    assert.equal(findings.length, 2);
    assert.ok(findings.every((f) => f.severity === 'error'));
  });

  it('avoids false positives on regex.exec, equality checks, and comments', () => {
    const safeJs = [
      '// eval(x) and new Function("x")',
      'const re = /foo/g;',
      'const match = re.exec(text);',
      'const same = el.innerHTML === expected;',
      'const safe = retrieveEval(value);',
      'el.textContent = userInput;',
    ].join('\n');

    const findings = evalRule('NO_DANGEROUS_CODE', [
      { path: 'src/safe.js', content: safeJs, isBinary: false },
    ]);
    assert.equal(findings.length, 0);
  });
});

describe('Rule 5: MERGE_CONFLICT_AND_SYNTAX', () => {
  it('detects git merge conflict markers', () => {
    const start = '<'.repeat(7) + ' HEAD';
    const mid = '='.repeat(7);
    const end = '>'.repeat(7) + ' feature';
    const findings = evalRule('MERGE_CONFLICT_AND_SYNTAX', [
      { path: 'src/index.js', content: `a\n${start}\nb\n${mid}\nc\n${end}\n`, isBinary: false },
    ]);
    assert.equal(findings.length, 3);
    assert.ok(findings.every((f) => f.severity === 'error'));
  });

  it('detects invalid JSON syntax and UTF-8 BOM in structured files', () => {
    const findings = evalRule('MERGE_CONFLICT_AND_SYNTAX', [
      { path: 'data/bad.json', content: '{\n  "a": 1,\n}\n', isBinary: false, hasBom: false },
      { path: 'action.yml', content: '\uFEFFname: Test\n', isBinary: false, hasBom: true },
    ]);
    assert.equal(findings.length, 2);
    assert.ok(findings.some((f) => f.file === 'data/bad.json' && f.message.includes('JSON')));
    assert.ok(findings.some((f) => f.file === 'action.yml' && f.message.includes('BOM')));
  });

  it('passes valid JSON, tsconfig JSONC, and standalone ======= heading lines', () => {
    const findings = evalRule('MERGE_CONFLICT_AND_SYNTAX', [
      { path: 'data/ok.json', content: '{"ok": true}\n', isBinary: false, hasBom: false },
      { path: 'tsconfig.json', content: '{\n  // comment\n  "compilerOptions": {},\n}\n', isBinary: false },
      { path: 'docs/notes.txt', content: 'Title\n=======\nBody\n', isBinary: false },
    ]);
    assert.equal(findings.length, 0);
  });
});

describe('Rule 6: LOCKFILE_DRIFT', () => {
  it('warns in diff mode when package.json changes without lockfile', () => {
    const findings = evalRule('LOCKFILE_DRIFT', [], {
      mode: 'diff',
      changedFiles: ['package.json', 'src/index.js'],
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'warning');
  });

  it('passes when lockfile is updated together and skips scan mode', () => {
    const diffOk = evalRule('LOCKFILE_DRIFT', [], {
      mode: 'diff',
      changedFiles: ['package.json', 'package-lock.json'],
    });
    const scanOk = evalRule('LOCKFILE_DRIFT', [], {
      mode: 'scan',
      changedFiles: null,
    });
    assert.equal(diffOk.length, 0);
    assert.equal(scanOk.length, 0);
  });
});

describe('Rule 7: MISSING_TEST_CHANGES', () => {
  it('warns in diff mode when src files change without tests', () => {
    const findings = evalRule('MISSING_TEST_CHANGES', [], {
      mode: 'diff',
      changedFiles: ['src/core/engine.js', 'README.md'],
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'warning');
  });

  it('passes when test files also change or only docs change', () => {
    const withTest = evalRule('MISSING_TEST_CHANGES', [], {
      mode: 'diff',
      changedFiles: ['src/core/engine.js', 'test/engine.test.mjs'],
    });
    const docsOnly = evalRule('MISSING_TEST_CHANGES', [], {
      mode: 'diff',
      changedFiles: ['README.md', 'CHANGELOG.md'],
    });
    assert.equal(withTest.length, 0);
    assert.equal(docsOnly.length, 0);
  });
});

describe('Rule 8: PR_BLAST_RADIUS', () => {
  it('warns when changedFiles > maxFiles or addedLines > maxLines', () => {
    const files = Array.from({ length: 35 }, (_, i) => `src/f${i}.js`);
    const findings = evalRule('PR_BLAST_RADIUS', [], {
      mode: 'diff',
      changedFiles: files,
      totalAddedLines: 1500,
      config: { maxFiles: 30, maxLines: 1200 },
    });
    assert.equal(findings.length, 2);
    assert.ok(findings.every((f) => f.severity === 'warning'));
  });

  it('passes within configured limits', () => {
    const findings = evalRule('PR_BLAST_RADIUS', [], {
      mode: 'diff',
      changedFiles: ['src/a.js', 'test/a.test.js'],
      totalAddedLines: 120,
      config: { maxFiles: 30, maxLines: 1200 },
    });
    assert.equal(findings.length, 0);
  });
});

describe('Rule 9: NO_DEBUG_LEFTOVERS', () => {
  it('flags debugger, @ts-ignore, @ts-nocheck, broad eslint-disable, TODO(AI), and FIXME: temp', () => {
    const code = [
      'debugger;',
      '// @ts-ignore',
      '// @ts-nocheck',
      '// eslint-disable-next-line',
      '/* eslint-disable */',
      '// TODO(AI): implement error handling',
      '// FIXME: temp hack for demo',
    ].join('\n');

    const findings = evalRule('NO_DEBUG_LEFTOVERS', [
      { path: 'src/dev.ts', content: code, isBinary: false },
    ]);
    assert.equal(findings.length, 7);
    assert.ok(findings.every((f) => f.severity === 'warning'));
  });

  it('allows scoped eslint-disable with explicit rule name and normal TODO comments', () => {
    const clean = [
      '// eslint-disable-next-line no-console',
      '/* eslint-disable no-unused-vars */',
      '// TODO: refactor later',
      '// FIXME: handle edge case in parser',
      'console.log("ok");',
    ].join('\n');

    const findings = evalRule('NO_DEBUG_LEFTOVERS', [
      { path: 'src/clean.js', content: clean, isBinary: false },
    ]);
    assert.equal(findings.length, 0);
  });
});

describe('Rule 10: BROKEN_LOCAL_IMPORTS', () => {
  it('catches missing relative imports/requires and passes valid files including TS .js->.ts resolution', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-gate-imports-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src', 'utils'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'src', 'helper.js'), 'export const x = 1;\n');
      fs.writeFileSync(path.join(tmpDir, 'src', 'typed.ts'), 'export const y = 2;\n');
      fs.writeFileSync(path.join(tmpDir, 'src', 'utils', 'index.js'), 'export const z = 3;\n');

      const entryContent = [
        "import { x } from './helper.js';",
        "import { y } from './typed.js';",
        "import { z } from './utils';",
        "import fs from 'node:fs';",
        "// import { ghost } from './commented-out.js';",
        "import { bad } from './does-not-exist.js';",
        "const missingReq = require('./missing-mod');",
      ].join('\n');

      const entryPath = path.join(tmpDir, 'src', 'entry.js');
      fs.writeFileSync(entryPath, entryContent);

      const findings = evalRule(
        'BROKEN_LOCAL_IMPORTS',
        [{ path: 'src/entry.js', content: entryContent, isBinary: false }],
        { rootDir: tmpDir },
      );

      assert.equal(findings.length, 2);
      assert.ok(findings.some((f) => f.message.includes('./does-not-exist.js')));
      assert.ok(findings.some((f) => f.message.includes('./missing-mod')));
      assert.ok(findings.every((f) => f.severity === 'error'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
