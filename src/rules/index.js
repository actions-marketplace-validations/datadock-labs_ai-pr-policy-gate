import noHardcodedSecrets from './no-hardcoded-secrets.js';
import noForbiddenFiles from './no-forbidden-files.js';
import workflowSecurity from './workflow-security.js';
import noDangerousCode from './no-dangerous-code.js';
import mergeConflictAndSyntax from './merge-conflict-and-syntax.js';
import lockfileDrift from './lockfile-drift.js';
import missingTestChanges from './missing-test-changes.js';
import prBlastRadius from './pr-blast-radius.js';
import noDebugLeftovers from './no-debug-leftovers.js';
import brokenLocalImports from './broken-local-imports.js';

export const ALL_RULES = [
  noHardcodedSecrets,
  noForbiddenFiles,
  workflowSecurity,
  noDangerousCode,
  mergeConflictAndSyntax,
  lockfileDrift,
  missingTestChanges,
  prBlastRadius,
  noDebugLeftovers,
  brokenLocalImports,
];

export const RULES_BY_ID = new Map(ALL_RULES.map((rule) => [rule.id, rule]));
