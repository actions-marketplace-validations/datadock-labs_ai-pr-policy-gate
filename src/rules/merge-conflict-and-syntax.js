import {
  getBasename,
  getExtension,
  getLineNumber,
  splitLines,
  toPosixPath,
} from '../core/utils.js';

const RULE_ID = 'MERGE_CONFLICT_AND_SYNTAX';

const BOM_CHECK_EXTENSIONS = new Set([
  '.yml',
  '.yaml',
  '.json',
  '.toml',
]);

const BOM_CHECK_BASENAMES = new Set([
  'package.json',
  'action.yml',
  'action.yaml',
  'cargo.toml',
  'pyproject.toml',
  'pom.xml',
  'go.mod',
  'gemfile',
  'composer.json',
]);

const CONFLICT_START_RE = /^<{7}(?:\s|$)/;
const CONFLICT_MID_RE = /^={7}\r?$/;
const CONFLICT_END_RE = /^>{7}(?:\s|$)/;

function isJsoncFile(filePath) {
  const normalized = toPosixPath(filePath).toLowerCase();
  const base = getBasename(normalized);
  if (/^(?:ts|js)config(?:\.[^/]+)?\.json$/.test(base)) return true;
  if (normalized.includes('/.vscode/') || normalized.startsWith('.vscode/')) return true;
  return false;
}

function getJsonErrorLine(text, errMessage) {
  const lineMatch = String(errMessage).match(/line\s+(\d+)/i);
  if (lineMatch) return Number(lineMatch[1]);
  const posMatch = String(errMessage).match(/position\s+(\d+)/i);
  if (posMatch) return getLineNumber(text, Number(posMatch[1]));
  return 1;
}

function shouldCheckBom(filePath) {
  const base = getBasename(filePath).toLowerCase();
  const ext = getExtension(base);
  return BOM_CHECK_EXTENSIONS.has(ext) || BOM_CHECK_BASENAMES.has(base);
}

export default {
  id: RULE_ID,
  title: 'Merge Conflicts, JSON Syntax & BOM Hygiene',
  description:
    'Detects leftover git merge conflict markers, invalid JSON syntax, and UTF-8 BOM bytes in YAML, JSON, and manifest files.',
  defaultSeverity: 'error',
  category: 'reliability',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#merge_conflict_and_syntax',

  evaluate(context) {
    const findings = [];

    for (const file of context.files) {
      if (file.isBinary) continue;

      const content = file.content ?? '';
      const hasBom = Boolean(file.hasBom || content.startsWith('\uFEFF'));

      if (hasBom && shouldCheckBom(file.path)) {
        findings.push({
          ruleId: RULE_ID,
          severity: 'error',
          message: 'UTF-8 BOM (\\uFEFF) detected in structured config/manifest file.',
          file: file.path,
          line: 1,
          remediation:
            'Re-save the file as UTF-8 without BOM to avoid parser failures in CI tools and runtimes.',
        });
      }

      if (!content) continue;

      const lines = splitLines(content);
      const hasStartOrEnd = lines.some(
        (l) => CONFLICT_START_RE.test(l) || CONFLICT_END_RE.test(l),
      );

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (
          CONFLICT_START_RE.test(line) ||
          CONFLICT_END_RE.test(line) ||
          (hasStartOrEnd && CONFLICT_MID_RE.test(line))
        ) {
          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: `Git merge conflict marker detected: '${line.slice(0, 7)}'.`,
            file: file.path,
            line: i + 1,
            remediation:
              'Resolve the merge conflict completely and remove all <<<<<<<, =======, and >>>>>>> markers.',
            snippet: line.trim().slice(0, 80),
          });
        }
      }

      if (getExtension(file.path) === '.json' && !isJsoncFile(file.path)) {
        const textToParse = content.startsWith('\uFEFF')
          ? content.slice(1)
          : content;
        try {
          JSON.parse(textToParse);
        } catch (err) {
          const lineNum = getJsonErrorLine(textToParse, err.message);
          findings.push({
            ruleId: RULE_ID,
            severity: 'error',
            message: `Invalid JSON syntax: ${err.message}`,
            file: file.path,
            line: lineNum,
            remediation:
              'Fix the JSON syntax error (missing commas, trailing commas, or unquoted keys) and re-validate.',
          });
        }
      }
    }

    return findings;
  },
};
