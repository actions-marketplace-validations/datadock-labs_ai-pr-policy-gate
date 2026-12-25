import { getBasename, getExtension } from '../core/utils.js';

const RULE_ID = 'NO_FORBIDDEN_FILES';

const ALLOWED_ENV_NAMES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
  '.env.dist',
  '.env.defaults',
]);

const FORBIDDEN_EXTENSIONS = new Set([
  '.pem',
  '.key',
  '.jks',
  '.keystore',
  '.p12',
  '.pfx',
]);

const FORBIDDEN_EXACT_NAMES = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.staging',
  '.env.development',
  '.env.prod',
  '.env.secret',
  'id_rsa',
  'id_ed25519',
  'id_dsa',
  'id_ecdsa',
  'credentials.json',
]);

function checkForbiddenFile(filePath) {
  const base = getBasename(filePath).toLowerCase();
  if (ALLOWED_ENV_NAMES.has(base)) return null;
  if (base.endsWith('.pub')) return null;

  if (FORBIDDEN_EXACT_NAMES.has(base)) {
    return `Forbidden sensitive file committed: '${base}'.`;
  }

  if (base.startsWith('.env.') && !ALLOWED_ENV_NAMES.has(base)) {
    return `Forbidden environment file committed: '${base}'.`;
  }

  const ext = getExtension(base);
  if (FORBIDDEN_EXTENSIONS.has(ext)) {
    return `Forbidden cryptographic/keystore file committed ('*${ext}'): '${base}'.`;
  }

  if (/^service[-_]account.*\.json$/i.test(base)) {
    return `Forbidden service account credential file committed: '${base}'.`;
  }

  return null;
}

export default {
  id: RULE_ID,
  title: 'No Forbidden Sensitive Files',
  description:
    'Blocks committing sensitive environment files, private keys, keystores, SSH keys, and service account credential files.',
  defaultSeverity: 'error',
  category: 'security',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#no_forbidden_files',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      const reason = checkForbiddenFile(file.path);
      if (!reason) continue;

      findings.push({
        ruleId: RULE_ID,
        severity: 'error',
        message: reason,
        file: file.path,
        line: 1,
        remediation:
          'Remove this file from version control, add it to .gitignore, and rotate any credentials it contained.',
      });
    }

    return findings;
  },
};
