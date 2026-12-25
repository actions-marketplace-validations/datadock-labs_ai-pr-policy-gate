import { getExtension, hasInlineIgnore, splitLines } from '../core/utils.js';

const RULE_ID = 'NO_DEBUG_LEFTOVERS';

const TARGET_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.mts',
  '.cts',
  '.py',
  '.go',
  '.java',
  '.rb',
  '.php',
  '.vue',
  '.svelte',
]);

const DEBUGGER_RE = /^\s*debugger\s*;?\s*(?:\/\/.*|\/\*.*\*\/)?$/;
const TS_SUPPRESS_RE = /(?:\/\/|\/\*)\s*@ts-(?:ignore|nocheck)\b/;
const BROAD_ESLINT_LINE_RE =
  /\/\/\s*eslint-disable(?:-next)?-line\s*(?:--.*)?$/;
const BROAD_ESLINT_BLOCK_RE =
  /\/\*\s*eslint-disable\s*(?:--.*?)?\*\//;
const TODO_AI_RE = /(?:\/\/|#|\/\*|\*)\s*TODO\s*\(\s*AI\s*\)/i;
const FIXME_TEMP_RE = /(?:\/\/|#|\/\*|\*)\s*FIXME\s*:\s*temp\b/i;

export default {
  id: RULE_ID,
  title: 'No Debug or AI Leftovers',
  description:
    'Warns about leftover debugger statements, @ts-ignore/@ts-nocheck directives, blanket eslint-disable comments without rule names, and TODO(AI) / FIXME: temp placeholders.',
  defaultSeverity: 'warning',
  category: 'ai-hygiene',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#no_debug_leftovers',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      if (file.isBinary || !file.content) continue;
      if (!TARGET_EXTENSIONS.has(getExtension(file.path))) continue;

      const lines = splitLines(file.content);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (hasInlineIgnore(line, RULE_ID)) continue;
        const lineNumber = i + 1;

        if (DEBUGGER_RE.test(line)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message: "Leftover 'debugger' statement detected.",
            file: file.path,
            line: lineNumber,
            remediation: 'Remove debugger statements before merging.',
            snippet: line.trim(),
          });
        }

        if (TS_SUPPRESS_RE.test(line)) {
          const directive = line.includes('@ts-nocheck') ? '@ts-nocheck' : '@ts-ignore';
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message: `TypeScript suppression directive '${directive}' detected.`,
            file: file.path,
            line: lineNumber,
            remediation:
              'Fix the underlying type error or replace with @ts-expect-error with an explicit explanation.',
            snippet: line.trim().slice(0, 120),
          });
        }

        if (BROAD_ESLINT_LINE_RE.test(line) || BROAD_ESLINT_BLOCK_RE.test(line)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message:
              'Blanket eslint-disable directive without specifying a rule name detected.',
            file: file.path,
            line: lineNumber,
            remediation:
              'Disable only the specific ESLint rule needed (e.g. // eslint-disable-next-line no-console) or fix the lint warning.',
            snippet: line.trim().slice(0, 120),
          });
        }

        if (TODO_AI_RE.test(line)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message: 'Unresolved TODO(AI) marker detected.',
            file: file.path,
            line: lineNumber,
            remediation:
              'Complete the placeholder implementation or convert it to a tracked issue before merging.',
            snippet: line.trim().slice(0, 120),
          });
        }

        if (FIXME_TEMP_RE.test(line)) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'warning',
            message: 'Temporary workaround marker FIXME: temp detected.',
            file: file.path,
            line: lineNumber,
            remediation:
              'Resolve the temporary workaround before merging or replace with a tracked follow-up ticket.',
            snippet: line.trim().slice(0, 120),
          });
        }
      }
    }

    return findings;
  },
};
