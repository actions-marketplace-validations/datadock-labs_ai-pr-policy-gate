import {
  getBasename,
  hasInlineIgnore,
  isLockfile,
  redactSecret,
  splitLines,
} from '../core/utils.js';

const RULE_ID = 'NO_HARDCODED_SECRETS';

const PLACEHOLDER_RE =
  /(example|dummy|placeholder|your[_-]|changeme|replace[_-]?me|fake|sample|mock|redacted|insert[_-]|not[_-]?a[_-]?real|xxxx+|00000000|aaaaaaa+|todo|test[_-]?key|test[_-]?token)/i;

const ENV_TEMPLATE_RE = /^\.env\.(example|sample|template|dist|defaults)$/i;

const PROVIDER_PATTERNS = [
  {
    name: 'AWS Access Key ID',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  },
  {
    name: 'GitHub Token',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    name: 'Stripe Live Key',
    regex: /\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b/g,
  },
  {
    name: 'Slack Token',
    regex: /\b(xox[baprs]-[0-9]{10,}-[0-9A-Za-z-]{10,})\b/g,
  },
  {
    name: 'Google API Key',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
  },
];

const PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;

const GENERIC_SECRET_RE =
  /\b(api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password)\b\s*[:=]\s*['"]([^'"\r\n]{16,})['"]/gi;

function isLikelyPlaceholder(value) {
  if (!value) return true;
  if (PLACEHOLDER_RE.test(value)) return true;
  if (/^\$\{|\$\(|<[^>]+>|process\.env\.|os\.environ|getenv/i.test(value)) return true;
  if (/^(.)\1{9,}$/.test(value)) return true;
  return false;
}

export default {
  id: RULE_ID,
  title: 'No Hardcoded Secrets',
  description:
    'Detects hardcoded cloud credentials, API tokens, private keys, and high-confidence secret assignments while ignoring obvious placeholders.',
  defaultSeverity: 'error',
  category: 'security',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#no_hardcoded_secrets',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      if (file.isBinary || !file.content) continue;
      if (isLockfile(file.path)) continue;

      const base = getBasename(file.path);
      const isEnvTemplate = ENV_TEMPLATE_RE.test(base);
      const lines = splitLines(file.content);

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (hasInlineIgnore(line, RULE_ID)) continue;
        const lineNumber = i + 1;

        if (PRIVATE_KEY_RE.test(line)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: 'Private key block header detected in source file.',
            file: file.path,
            line: lineNumber,
            remediation:
              'Remove the private key from the repository, rotate it immediately, and load it from a secrets manager or CI secret.',
            snippet: '-----BEGIN **** PRIVATE KEY-----',
          });
          continue;
        }

        let matchedProvider = false;
        for (const provider of PROVIDER_PATTERNS) {
          provider.regex.lastIndex = 0;
          let match;
          while ((match = provider.regex.exec(line)) !== null) {
            const secretVal = match[1];
            if (isLikelyPlaceholder(secretVal)) continue;
            matchedProvider = true;
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: `Hardcoded ${provider.name} detected (${redactSecret(secretVal)}).`,
              file: file.path,
              line: lineNumber,
              column: match.index + 1,
              remediation: `Rotate this ${provider.name} and inject it via environment variables or repository secrets instead of committing it.`,
              snippet: redactSecret(secretVal),
            });
          }
        }

        if (matchedProvider || isEnvTemplate) continue;

        GENERIC_SECRET_RE.lastIndex = 0;
        let genericMatch;
        while ((genericMatch = GENERIC_SECRET_RE.exec(line)) !== null) {
          const keyName = genericMatch[1];
          const secretVal = genericMatch[2];
          if (isLikelyPlaceholder(secretVal)) continue;
          if (/^\s*\/\//.test(line) && /example|docs?/i.test(line)) continue;
          if (!/[A-Za-z]/.test(secretVal) || !/[\dA-Za-z_-]{16,}/.test(secretVal)) continue;
          if (/^https?:\/\//i.test(secretVal)) continue;
          if (/^[a-z]+(?:-[a-z]+){2,}$/.test(secretVal)) continue;

          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: `Potential hardcoded credential assigned to '${keyName}' (${redactSecret(secretVal)}).`,
            file: file.path,
            line: lineNumber,
            column: genericMatch.index + 1,
            remediation:
              'Move secrets out of source code into environment variables or a secret store, or add a policy-gate-ignore comment only for non-secret fixtures.',
            snippet: `${keyName} = "${redactSecret(secretVal)}"`,
          });
        }
      }
    }

    return findings;
  },
};
