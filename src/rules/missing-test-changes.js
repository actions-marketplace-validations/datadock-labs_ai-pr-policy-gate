import { isSourceCodeFile, isTestFile, toPosixPath } from '../core/utils.js';

const RULE_ID = 'MISSING_TEST_CHANGES';

export default {
  id: RULE_ID,
  title: 'Missing Test Changes',
  description:
    'Warns when source files under src/, lib/, or app/ are modified in a diff/PR without any corresponding test file updates.',
  defaultSeverity: 'warning',
  category: 'reliability',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#missing_test_changes',

  evaluate(context) {
    if (context.mode !== 'diff' || !Array.isArray(context.changedFiles)) {
      return [];
    }

    const changed = context.changedFiles.map(toPosixPath);
    const sourceFiles = changed.filter(isSourceCodeFile);
    if (sourceFiles.length === 0) return [];

    const hasTestChange = changed.some(isTestFile);
    if (hasTestChange) return [];

    return [
      {
        ruleId: RULE_ID,
        severity: 'warning',
        message: `${sourceFiles.length} source file(s) changed under src/lib/app without any accompanying test file changes.`,
        file: sourceFiles[0],
        line: 1,
        remediation:
          'Add or update unit/integration tests covering the changed behavior (or add MISSING_TEST_CHANGES to disableRules for docs-only/refactor PRs).',
      },
    ];
  },
};
