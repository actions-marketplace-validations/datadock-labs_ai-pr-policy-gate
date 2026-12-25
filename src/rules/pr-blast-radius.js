const RULE_ID = 'PR_BLAST_RADIUS';

export default {
  id: RULE_ID,
  title: 'PR Blast Radius Limit',
  description:
    'Warns when a PR/diff touches more files than maxFiles (default 30) or adds more lines than maxLines (default 1200) to catch oversized AI-generated changes.',
  defaultSeverity: 'warning',
  category: 'ai-hygiene',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#pr_blast_radius',

  evaluate(context) {
    if (context.mode !== 'diff' && !context.checkBlastRadius) {
      return [];
    }

    const findings = [];
    const maxFiles = context.config?.maxFiles ?? 30;
    const maxLines = context.config?.maxLines ?? 1200;
    const fileCount = Array.isArray(context.changedFiles)
      ? context.changedFiles.length
      : context.files.length;
    const addedLines = Number(context.totalAddedLines || 0);
    const anchorFile =
      (Array.isArray(context.changedFiles) && context.changedFiles[0]) ||
      (context.files[0] && context.files[0].path) ||
      '.';

    if (maxFiles > 0 && fileCount > maxFiles) {
      findings.push({
        ruleId: RULE_ID,
        severity: 'warning',
        message: `PR blast radius exceeded: ${fileCount} files changed (limit: ${maxFiles}).`,
        file: anchorFile,
        line: 1,
        remediation:
          'Split this change into smaller, focused PRs so human reviewers can verify each slice safely.',
      });
    }

    if (maxLines > 0 && addedLines > maxLines) {
      findings.push({
        ruleId: RULE_ID,
        severity: 'warning',
        message: `PR blast radius exceeded: ${addedLines} lines added (limit: ${maxLines}).`,
        file: anchorFile,
        line: 1,
        remediation:
          'Break large AI-generated edits into smaller incremental PRs or exclude generated artifacts from diff scanning.',
      });
    }

    return findings;
  },
};
