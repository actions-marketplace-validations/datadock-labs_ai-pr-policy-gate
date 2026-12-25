import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} AI-PR & Shift-Left Policy Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Mode | \`${escapeMarkdownCell(report.mode || 'scan')}\` |`);
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} |`);
  if (counts.changedFiles !== null && counts.changedFiles !== undefined) {
    lines.push(`| Changed Files | ${counts.changedFiles} |`);
    lines.push(`| Added Lines | ${counts.addedLines ?? 0} |`);
  }
  lines.push(`| Errors | **${counts.errors ?? 0}** |`);
  lines.push(`| Warnings | **${counts.warnings ?? 0}** |`);
  lines.push(`| Total Findings | ${counts.total ?? 0} |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All deterministic policy checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Message | Remediation |');
  lines.push('| --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge = f.severity === 'error' ? '\ud83d\udd34 error' : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    const message = escapeMarkdownCell(f.message);
    const remediation = escapeMarkdownCell(f.remediation || '-');
    lines.push(`| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${location} | ${message} | ${remediation} |`);
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
