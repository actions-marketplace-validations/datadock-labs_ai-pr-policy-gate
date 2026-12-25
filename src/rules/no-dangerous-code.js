import { getExtension, hasInlineIgnore, splitLines } from '../core/utils.js';

const RULE_ID = 'NO_DANGEROUS_CODE';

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
  '.html',
  '.vue',
  '.svelte',
]);

const PYTHON_EXTS = new Set(['.py']);
const JS_TS_HTML_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.mts',
  '.cts',
  '.html',
  '.vue',
  '.svelte',
]);

const EVAL_RE = /(?<![.\w$])eval\s*\(/;
const NEW_FUNCTION_RE = /\bnew\s+Function\s*\(/;
const INNER_HTML_RE = /\.innerHTML\s*(?:\+?=)(?!=)/;
const DANGEROUS_REACT_RE = /\bdangerouslySetInnerHTML\b/;
const CHILD_PROCESS_IMPORT_RE = /(?:from\s+['"](?:node:)?child_process['"]|require\s*\(\s*['"](?:node:)?child_process['"]\s*\))/;
const EXPLICIT_CP_EXEC_RE = /\bchild_process\.(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+\s*\+|[A-Za-z_$][\w$]*\s*(?:,|\)))/;
const BARE_EXEC_DYNAMIC_RE = /(?<![.\w$])(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+\s*\+)/;
const PY_SHELL_TRUE_RE = /\bshell\s*=\s*True\b/;
const PY_PICKLE_LOAD_RE = /\bpickle\.loads?\s*\(/;

function isCommentLine(line, isPython) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) return trimmed.startsWith('#');
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*')
  );
}

function stripQuotedStrings(line) {
  return line
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

export default {
  id: RULE_ID,
  title: 'No Dangerous Code Patterns',
  description:
    'Detects unsafe dynamic code execution, DOM XSS sinks, command injection risks in child_process.exec, and unsafe Python subprocess/pickle patterns.',
  defaultSeverity: 'error',
  category: 'security',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#no_dangerous_code',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      if (file.isBinary || !file.content) continue;
      const ext = getExtension(file.path);
      if (!TARGET_EXTENSIONS.has(ext)) continue;

      const isPython = PYTHON_EXTS.has(ext);
      const isJsLike = JS_TS_HTML_EXTS.has(ext);
      const importsChildProcess = isJsLike && CHILD_PROCESS_IMPORT_RE.test(file.content);
      const lines = splitLines(file.content);

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (hasInlineIgnore(line, RULE_ID)) continue;
        if (isCommentLine(line, isPython)) continue;
        const lineNumber = i + 1;

        const codeLine = stripQuotedStrings(line);

        if (isJsLike) {
          if (EVAL_RE.test(codeLine)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: "Unsafe 'eval()' call detected.",
              file: file.path,
              line: lineNumber,
              remediation:
                'Replace eval() with safe parsing (such as JSON.parse) or explicit dispatch tables.',
              snippet: line.trim().slice(0, 120),
            });
          }

          if (NEW_FUNCTION_RE.test(codeLine)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: "Unsafe 'new Function()' dynamic code construction detected.",
              file: file.path,
              line: lineNumber,
              remediation:
                'Avoid runtime code compilation with new Function(); use static functions or a safe expression evaluator.',
              snippet: line.trim().slice(0, 120),
            });
          }

          if (INNER_HTML_RE.test(codeLine)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'warning',
              message: 'Direct assignment to .innerHTML may introduce XSS.',
              file: file.path,
              line: lineNumber,
              remediation:
                'Use textContent, createElement, or sanitize HTML with a trusted sanitizer before inserting.',
              snippet: line.trim().slice(0, 120),
            });
          }

          if (DANGEROUS_REACT_RE.test(codeLine)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'warning',
              message: "Use of 'dangerouslySetInnerHTML' detected.",
              file: file.path,
              line: lineNumber,
              remediation:
                'Avoid dangerouslySetInnerHTML where possible; if required, sanitize input strictly before rendering.',
              snippet: line.trim().slice(0, 120),
            });
          }

          if (
            EXPLICIT_CP_EXEC_RE.test(line) ||
            (importsChildProcess && BARE_EXEC_DYNAMIC_RE.test(line))
          ) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message:
                'Dynamic command passed to child_process.exec() risks command injection.',
              file: file.path,
              line: lineNumber,
              remediation:
                'Use execFile() or spawn() with an explicit argument array instead of shell string interpolation.',
              snippet: line.trim().slice(0, 120),
            });
          }
        }

        if (isPython) {
          if (PY_SHELL_TRUE_RE.test(line)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: "Python subprocess call with 'shell=True' risks command injection.",
              file: file.path,
              line: lineNumber,
              remediation:
                'Pass the command as a list of arguments and remove shell=True.',
              snippet: line.trim().slice(0, 120),
            });
          }

          if (PY_PICKLE_LOAD_RE.test(line)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: 'Unsafe Python pickle deserialization detected.',
              file: file.path,
              line: lineNumber,
              remediation:
                'Avoid pickle.loads() on untrusted data; use JSON or another safe data format.',
              snippet: line.trim().slice(0, 120),
            });
          }
        }
      }
    }

    return findings;
  },
};
