import { hasInlineIgnore, isWorkflowFile, splitLines } from '../core/utils.js';

const RULE_ID = 'WORKFLOW_SECURITY';

const UNPINNED_ACTION_RE =
  /^\s*(?:-\s*)?uses:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@(main|master)['"]?(?:\s|$|#)/;

const WRITE_ALL_RE =
  /^\s*permissions\s*:\s*['"]?write-all['"]?(?:\s|$|#)/i;

const CURL_PIPE_SHELL_RE =
  /(?:curl|wget)\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i;

const PR_TARGET_INLINE_RE =
  /^\s*on\s*:\s*(?:\[[^\]]*\bpull_request_target\b[^\]]*\]|pull_request_target\b)/;

const PR_TARGET_KEY_RE = /^\s*pull_request_target\s*:/;

const CHECKOUT_RE = /^\s*(?:-\s*)?uses:\s*['"]?actions\/checkout@[^'"\s#]+['"]?/;

const PR_HEAD_REF_RE =
  /\bref\s*:\s*['"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['"]?/i;

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

export default {
  id: RULE_ID,
  title: 'GitHub Workflow Security',
  description:
    'Detects insecure GitHub Actions workflow patterns including unpinned @main/@master actions, write-all permissions, dangerous pull_request_target head checkouts, and curl|sh execution.',
  defaultSeverity: 'error',
  category: 'workflow',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#workflow_security',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      if (file.isBinary || !file.content) continue;
      if (!isWorkflowFile(file.path)) continue;

      const lines = splitLines(file.content);
      let hasPullRequestTarget = false;
      let inOnBlock = false;
      let onIndent = -1;

      for (let i = 0; i < lines.length; i += 1) {
        const rawLine = lines[i];
        const code = stripComment(rawLine);
        const trimmed = code.trim();
        if (!trimmed) continue;

        const indent = rawLine.search(/\S/);
        if (PR_TARGET_INLINE_RE.test(code)) {
          hasPullRequestTarget = true;
        } else if (/^\s*on\s*:\s*$/.test(code)) {
          inOnBlock = true;
          onIndent = indent;
        } else if (inOnBlock) {
          if (indent <= onIndent) {
            inOnBlock = false;
          } else if (PR_TARGET_KEY_RE.test(code)) {
            hasPullRequestTarget = true;
          }
        }
      }

      for (let i = 0; i < lines.length; i += 1) {
        const rawLine = lines[i];
        if (hasInlineIgnore(rawLine, RULE_ID)) continue;
        const code = stripComment(rawLine);
        const trimmed = code.trim();
        if (!trimmed) continue;
        const lineNumber = i + 1;

        const unpinnedMatch = code.match(UNPINNED_ACTION_RE);
        if (unpinnedMatch) {
          const actionRef = unpinnedMatch[1];
          const branch = unpinnedMatch[2];
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message: `Third-party action '${actionRef}@${branch}' is pinned to a mutable branch instead of a commit SHA or release tag.`,
            file: file.path,
            line: lineNumber,
            remediation:
              'Pin third-party GitHub Actions to a full 40-character commit SHA (with a version comment for readability).',
            snippet: trimmed,
          });
        }

        if (WRITE_ALL_RE.test(code)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: "Overly broad workflow permissions 'write-all' granted.",
            file: file.path,
            line: lineNumber,
            remediation:
              "Replace 'permissions: write-all' with explicit least-privilege scopes (for example 'permissions: { contents: read }').",
            snippet: trimmed,
          });
        }

        if (CURL_PIPE_SHELL_RE.test(code)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: 'Remote script piped directly to a shell interpreter (curl/wget | sh).',
            file: file.path,
            line: lineNumber,
            remediation:
              'Download the artifact explicitly, verify its checksum or signature, and avoid piping remote content directly into sh/bash.',
            snippet: trimmed,
          });
        }

        if (hasPullRequestTarget && CHECKOUT_RE.test(code)) {
          const checkoutIndent = rawLine.search(/\S/);
          const limit = Math.min(lines.length, i + 15);
          for (let j = i + 1; j < limit; j += 1) {
            const nextRaw = lines[j];
            const nextCode = stripComment(nextRaw);
            const nextTrimmed = nextCode.trim();
            if (!nextTrimmed) continue;
            const nextIndent = nextRaw.search(/\S/);
            if (nextIndent <= checkoutIndent && nextTrimmed.startsWith('-')) break;
            if (nextIndent < checkoutIndent) break;

            if (PR_HEAD_REF_RE.test(nextCode)) {
              findings.push({
                ruleId: RULE_ID,
                severity: 'error',
                message:
                  'Dangerous pull_request_target workflow checks out untrusted PR head ref (pwn-request risk).',
                file: file.path,
                line: j + 1,
                remediation:
                  "Switch the trigger to 'pull_request' or avoid checking out untrusted PR head code inside a privileged 'pull_request_target' job.",
                snippet: nextTrimmed,
              });
              break;
            }
          }
        }
      }
    }

    return findings;
  },
};
