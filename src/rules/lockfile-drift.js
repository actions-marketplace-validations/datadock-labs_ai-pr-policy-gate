import path from 'node:path';
import { getBasename, LOCKFILE_NAMES, toPosixPath } from '../core/utils.js';

const RULE_ID = 'LOCKFILE_DRIFT';

export default {
  id: RULE_ID,
  title: 'Lockfile Drift Detection',
  description:
    'Warns when package.json is modified in a diff/PR without updating a matching lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lockb, bun.lock).',
  defaultSeverity: 'warning',
  category: 'supply-chain',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#lockfile_drift',

  evaluate(context) {
    if (context.mode !== 'diff' || !Array.isArray(context.changedFiles)) {
      return [];
    }

    const changedSet = new Set(context.changedFiles.map(toPosixPath));
    const changedLockfileDirs = new Set();

    for (const filePath of changedSet) {
      const base = getBasename(filePath).toLowerCase();
      if (LOCKFILE_NAMES.has(base)) {
        changedLockfileDirs.add(path.posix.dirname(filePath));
      }
    }

    const findings = [];
    for (const filePath of changedSet) {
      if (getBasename(filePath).toLowerCase() !== 'package.json') continue;
      const pkgDir = path.posix.dirname(filePath);
      const hasMatchingLockfile =
        changedLockfileDirs.has(pkgDir) || changedLockfileDirs.has('.');

      if (!hasMatchingLockfile) {
        findings.push({
          ruleId: RULE_ID,
          severity: 'warning',
          message: `'${filePath}' changed without an accompanying lockfile update (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock).`,
          file: filePath,
          line: 1,
          remediation:
            'Run your package manager install command to keep the lockfile synchronized with package.json.',
        });
      }
    }

    return findings;
  },
};
