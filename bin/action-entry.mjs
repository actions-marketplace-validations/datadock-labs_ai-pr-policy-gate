import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanGitDiff,
} from '../src/index.js';
import {
  escapeGitHubAnnotationProperty,
  escapeGitHubAnnotationValue,
} from '../src/core/utils.js';

const ZERO_SHA_RE = /^0+$/;

function getInput(name, env = process.env) {
  const upper = name.toUpperCase();
  const underscored = upper.replace(/-/g, '_');
  const val = env[`INPUT_${upper}`] ?? env[`INPUT_${underscored}`] ?? '';
  return String(val).trim();
}

function parseBool(value, defaultValue = false) {
  if (value === '' || value === undefined || value === null) return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function detectRefsFromEvent(env) {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return null;

  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    if (payload.pull_request?.base?.sha) {
      return {
        baseRef: payload.pull_request.base.sha,
        headRef: payload.pull_request.head?.sha || 'HEAD',
      };
    }
    if (payload.before && !ZERO_SHA_RE.test(payload.before)) {
      return {
        baseRef: payload.before,
        headRef: payload.after && !ZERO_SHA_RE.test(payload.after) ? payload.after : 'HEAD',
      };
    }
  } catch {
    return null;
  }

  return null;
}

function appendOutput(outputFile, outputs) {
  if (!outputFile) return;
  fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
  const lines = [];
  for (const [key, rawValue] of Object.entries(outputs)) {
    const value = String(rawValue ?? '');
    if (value.includes('\n') || value.includes('\r')) {
      const delimiter = `EOF_${key.replace(/[^a-zA-Z0-9]/g, '_')}`;
      lines.push(`${key}<<${delimiter}`);
      lines.push(value);
      lines.push(delimiter);
    } else {
      lines.push(`${key}=${value}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function emitAnnotations(findings) {
  for (const f of findings) {
    const level = f.severity === 'error' ? 'error' : 'warning';
    const file = escapeGitHubAnnotationProperty(f.file);
    const title = escapeGitHubAnnotationProperty(f.ruleId);
    const msg = escapeGitHubAnnotationValue(`[${f.ruleId}] ${f.message}`);
    const linePart = f.line > 0 ? `,line=${f.line}` : '';
    const colPart = f.column > 0 ? `,col=${f.column}` : '';
    process.stdout.write(`::${level} file=${file}${linePart}${colPart},title=${title}::${msg}\n`);
  }
}

export function runAction(env = process.env) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const inputPath = getInput('path', env) || '.';
  const targetDir = path.isAbsolute(inputPath)
    ? inputPath
    : path.resolve(workspace, inputPath);

  const explicitBaseRef = getInput('base-ref', env);
  const explicitHeadRef = getInput('head-ref', env);
  const failOn = getInput('fail-on', env) || 'error';
  const configPath = getInput('config', env);
  const disableRules = getInput('disable-rules', env);
  const maxFiles = getInput('max-files', env);
  const maxLines = getInput('max-lines', env);
  const sarifFileInput = getInput('sarif-file', env);
  const writeSummary = parseBool(getInput('write-summary', env), true);
  const strict = parseBool(getInput('strict', env), false);

  const config = resolveConfig({
    rootDir: targetDir,
    configPath,
    overrides: {
      failOn,
      strict,
      disableRules,
      maxFiles: maxFiles || undefined,
      maxLines: maxLines || undefined,
    },
  });

  let scanResult = null;
  if (explicitBaseRef) {
    scanResult = scanGitDiff(
      targetDir,
      { baseRef: explicitBaseRef, headRef: explicitHeadRef || 'HEAD' },
      config,
    );
  } else {
    const eventRefs = detectRefsFromEvent(env);
    if (eventRefs) {
      try {
        scanResult = scanGitDiff(targetDir, eventRefs, config);
      } catch {
        scanResult = scanDirectory(targetDir, config);
      }
    } else {
      scanResult = scanDirectory(targetDir, config);
    }
  }

  const report = runPolicyGate({
    ...scanResult,
    config,
  });

  let writtenSarifPath = '';
  if (sarifFileInput) {
    writtenSarifPath = path.isAbsolute(sarifFileInput)
      ? sarifFileInput
      : path.resolve(workspace, sarifFileInput);
    fs.mkdirSync(path.dirname(writtenSarifPath), { recursive: true });
    fs.writeFileSync(writtenSarifPath, formatSarif(report), 'utf8');
  }

  const markdown = formatMarkdown(report);
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    fs.mkdirSync(path.dirname(path.resolve(env.GITHUB_STEP_SUMMARY)), { recursive: true });
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  appendOutput(env.GITHUB_OUTPUT, {
    status: report.status,
    errors: report.counts.errors,
    warnings: report.counts.warnings,
    'total-findings': report.counts.total,
    'sarif-file': writtenSarifPath ? path.relative(workspace, writtenSarifPath).replace(/\\/g, '/') : '',
  });

  emitAnnotations(report.findings);
  process.stdout.write(
    `Policy Gate ${report.status.toUpperCase()} (${report.mode}): ${report.counts.errors} error(s), ${report.counts.warnings} warning(s) across ${report.counts.filesScanned} file(s).\n`,
  );

  return report;
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  try {
    const report = runAction(process.env);
    process.exitCode = report.failed ? 1 : 0;
  } catch (err) {
    process.stdout.write(`::error::AI-PR Policy Gate failed: ${escapeGitHubAnnotationValue(err.message)}\n`);
    process.exitCode = 2;
  }
}
