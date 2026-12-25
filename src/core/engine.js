import { performance } from 'node:perf_hooks';
import { ALL_RULES } from '../rules/index.js';
import { createDefaultConfig, shouldFailGate } from './config.js';
import { toPosixPath } from './utils.js';

export const TOOL_NAME = '@datadock-labs/ai-pr-policy-gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/ai-pr-policy-gate';

const SEVERITY_ORDER = {
  error: 0,
  warning: 1,
};

function normalizeFinding(finding, rule, severityOverride) {
  const severity = severityOverride || finding.severity || rule.defaultSeverity || 'warning';
  return {
    ruleId: finding.ruleId || rule.id,
    severity: severity === 'error' ? 'error' : 'warning',
    message: String(finding.message || rule.description),
    file: toPosixPath(finding.file || '.'),
    line: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
    ...(Number.isInteger(finding.column) && finding.column > 0
      ? { column: finding.column }
      : {}),
    ...(finding.remediation ? { remediation: String(finding.remediation) } : {}),
    ...(finding.snippet ? { snippet: String(finding.snippet) } : {}),
  };
}

function compareFindings(a, b) {
  const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
  if (sevDiff !== 0) return sevDiff;
  const fileDiff = a.file.localeCompare(b.file);
  if (fileDiff !== 0) return fileDiff;
  const lineDiff = a.line - b.line;
  if (lineDiff !== 0) return lineDiff;
  return a.ruleId.localeCompare(b.ruleId);
}

export function runPolicyGate({
  rootDir = process.cwd(),
  mode = 'scan',
  baseRef = null,
  headRef = null,
  files = [],
  changedFiles = null,
  totalAddedLines = 0,
  checkBlastRadius = false,
  config = createDefaultConfig(),
  rules = ALL_RULES,
} = {}) {
  const startedAt = performance.now();
  const disabledSet = new Set((config.disableRules || []).map((id) => id.toUpperCase()));
  const severityOverrides = config.ruleSeverities || {};

  const activeRules = rules.filter((rule) => {
    const id = rule.id.toUpperCase();
    if (disabledSet.has(id)) return false;
    if (severityOverrides[id] === 'off') return false;
    return true;
  });

  const context = {
    rootDir,
    mode,
    baseRef,
    headRef,
    files,
    changedFiles,
    totalAddedLines,
    checkBlastRadius,
    config,
  };

  const findings = [];
  for (const rule of activeRules) {
    const overrideSev = severityOverrides[rule.id.toUpperCase()] || null;
    const rawFindings = rule.evaluate(context) || [];
    for (const raw of rawFindings) {
      findings.push(normalizeFinding(raw, rule, overrideSev));
    }
  }

  findings.sort(compareFindings);

  let errors = 0;
  let warnings = 0;
  for (const finding of findings) {
    if (finding.severity === 'error') errors += 1;
    else warnings += 1;
  }

  const effectiveFailOn = config.failOn || 'error';
  const strict = Boolean(config.strict);
  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: effectiveFailOn,
    strict,
  });

  const durationMs = Math.max(0, Math.round((performance.now() - startedAt) * 100) / 100);

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
    },
    mode,
    ...(baseRef ? { baseRef } : {}),
    ...(headRef ? { headRef } : {}),
    status: failed ? 'fail' : 'pass',
    failed,
    failOn: effectiveFailOn,
    strict,
    counts: {
      filesScanned: files.length,
      changedFiles: Array.isArray(changedFiles) ? changedFiles.length : null,
      addedLines: Number(totalAddedLines || 0),
      errors,
      warnings,
      total: findings.length,
    },
    rulesEvaluated: activeRules.map((r) => r.id),
    durationMs,
    findings,
  };
}
