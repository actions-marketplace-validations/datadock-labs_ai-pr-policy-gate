#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_RULES,
  ConfigError,
  GitDiffError,
  TOOL_NAME,
  TOOL_VERSION,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanGitDiff,
} from '../src/index.js';

const USAGE = `${TOOL_NAME} v${TOOL_VERSION}

Usage:
  pr-policy-gate scan [dir] [options]
  pr-policy-gate diff --base <ref> [--head <ref>] [--path <dir>] [options]
  pr-policy-gate rules [--json]

Options:
  --base <ref>         Base git ref for diff mode
  --head <ref>         Head git ref for diff mode (default: HEAD)
  --path <dir>         Target directory to scan (default: .)
  --config <file>      Path to .pr-policy.json config file
  --json               Output deterministic JSON report to stdout
  --markdown           Output Markdown summary report to stdout
  --sarif <file>       Write SARIF 2.1.0 report to file
  --fail-on <level>    Failure threshold: error | warning | none (default: error)
  --strict             Fail on warnings as well as errors
  --disable <r1,r2>    Comma-separated list of rule IDs to disable
  --max-files <n>      Max changed files for PR_BLAST_RADIUS (default: 30)
  --max-lines <n>      Max added lines for PR_BLAST_RADIUS (default: 1200)
  -h, --help           Show help
  -v, --version        Show version

Exit codes:
  0  Policy gate passed
  1  Policy violation exceeded failure threshold
  2  Usage, configuration, or git error
`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function readFlagValue(argv, index, flagName) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    throw new UsageError(`Missing value for option '${flagName}'.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    command: null,
    targetPath: null,
    baseRef: '',
    headRef: 'HEAD',
    configPath: '',
    format: 'text',
    sarifFile: '',
    failOn: undefined,
    strict: undefined,
    disableRules: undefined,
    maxFiles: undefined,
    maxLines: undefined,
    help: false,
    version: false,
  };

  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown') {
      opts.format = 'markdown';
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--base') {
      opts.baseRef = readFlagValue(argv, i, '--base');
      i += 1;
    } else if (arg.startsWith('--base=')) {
      opts.baseRef = arg.slice('--base='.length);
    } else if (arg === '--head') {
      opts.headRef = readFlagValue(argv, i, '--head');
      i += 1;
    } else if (arg.startsWith('--head=')) {
      opts.headRef = arg.slice('--head='.length);
    } else if (arg === '--path') {
      opts.targetPath = readFlagValue(argv, i, '--path');
      i += 1;
    } else if (arg.startsWith('--path=')) {
      opts.targetPath = arg.slice('--path='.length);
    } else if (arg === '--config') {
      opts.configPath = readFlagValue(argv, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--sarif') {
      opts.sarifFile = readFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifFile = arg.slice('--sarif='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = readFlagValue(argv, i, '--fail-on');
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--disable') {
      opts.disableRules = readFlagValue(argv, i, '--disable');
      i += 1;
    } else if (arg.startsWith('--disable=')) {
      opts.disableRules = arg.slice('--disable='.length);
    } else if (arg === '--max-files') {
      opts.maxFiles = readFlagValue(argv, i, '--max-files');
      i += 1;
    } else if (arg.startsWith('--max-files=')) {
      opts.maxFiles = arg.slice('--max-files='.length);
    } else if (arg === '--max-lines') {
      opts.maxLines = readFlagValue(argv, i, '--max-lines');
      i += 1;
    } else if (arg.startsWith('--max-lines=')) {
      opts.maxLines = arg.slice('--max-lines='.length);
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: '${arg}'. Run with --help for usage.`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length > 0) {
    const first = positionals[0];
    if (first === 'scan' || first === 'diff' || first === 'rules') {
      opts.command = first;
      if (positionals[1] && !opts.targetPath) {
        opts.targetPath = positionals[1];
      }
      if (positionals.length > 2) {
        throw new UsageError(`Unexpected extra argument: '${positionals[2]}'.`);
      }
    } else {
      throw new UsageError(`Unknown command: '${first}'. Expected scan, diff, or rules.`);
    }
  }

  return opts;
}

function formatTextReport(report) {
  const lines = [];
  const counts = report.counts;
  lines.push(
    `Policy Gate ${report.status.toUpperCase()} | mode=${report.mode} | files=${counts.filesScanned} | errors=${counts.errors} | warnings=${counts.warnings} | ${report.durationMs}ms`,
  );

  if (report.findings.length === 0) {
    lines.push('No policy violations found.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    const tag = f.severity === 'error' ? 'ERROR' : 'WARN ';
    lines.push(`[${tag}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    if (f.remediation) {
      lines.push(`        fix: ${f.remediation}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function writeFileEnsuringDir(filePath, content) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exitCode = 0;
    return;
  }

  const command = opts.command || (opts.baseRef ? 'diff' : 'scan');

  if (command === 'rules') {
    const list = ALL_RULES.map((rule) => ({
      id: rule.id,
      title: rule.title,
      defaultSeverity: rule.defaultSeverity,
      category: rule.category,
      description: rule.description,
    }));
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(list, null, 2)}\n`);
    } else {
      for (const r of list) {
        process.stdout.write(
          `${r.id} (${r.defaultSeverity}, ${r.category}) — ${r.title}\n  ${r.description}\n`,
        );
      }
    }
    process.exitCode = 0;
    return;
  }

  const rootDir = path.resolve(opts.targetPath || '.');
  const config = resolveConfig({
    rootDir,
    configPath: opts.configPath,
    overrides: {
      failOn: opts.failOn,
      strict: opts.strict,
      disableRules: opts.disableRules,
      maxFiles: opts.maxFiles,
      maxLines: opts.maxLines,
    },
  });

  let scanResult;
  if (command === 'diff') {
    if (!opts.baseRef) {
      throw new UsageError("Command 'diff' requires '--base <ref>'.");
    }
    scanResult = scanGitDiff(
      rootDir,
      { baseRef: opts.baseRef, headRef: opts.headRef || 'HEAD' },
      config,
    );
  } else {
    scanResult = scanDirectory(rootDir, config);
  }

  const report = runPolicyGate({
    ...scanResult,
    config,
  });

  if (opts.sarifFile) {
    writeFileEnsuringDir(opts.sarifFile, formatSarif(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'markdown') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exitCode = report.failed ? 1 : 0;
}

try {
  main();
} catch (err) {
  if (
    err instanceof UsageError ||
    err instanceof ConfigError ||
    err instanceof GitDiffError
  ) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  }
}
