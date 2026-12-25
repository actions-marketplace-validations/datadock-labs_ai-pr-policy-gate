import fs from 'node:fs';
import path from 'node:path';
import {
  getExtension,
  getLineNumber,
  hasInlineIgnore,
  JS_TS_EXTENSIONS,
  splitLines,
} from '../core/utils.js';

const RULE_ID = 'BROKEN_LOCAL_IMPORTS';

const RESOLVE_EXTENSIONS = [
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.mts',
  '.cts',
  '.json',
  '.d.ts',
];

const JS_TO_TS_EXT_MAP = {
  '.js': ['.ts', '.tsx', '.d.ts'],
  '.jsx': ['.tsx', '.ts'],
  '.mjs': ['.mts', '.ts'],
  '.cjs': ['.cts', '.ts'],
};

const IMPORT_PATTERNS = [
  // import ... from './x' / export ... from './x' (supports multiline named imports, never crosses ';')
  /\b(?:import|export)\s+(?:type\s+)?(?:[^;'"`]*?\s+from\s+)?['"](\.\.?\/[^'"\r\n]+)['"]/g,
  // require('./x')
  /\brequire\s*\(\s*['"](\.\.?\/[^'"\r\n]+)['"]\s*\)/g,
  // dynamic import('./x')
  /\bimport\s*\(\s*['"](\.\.?\/[^'"\r\n]+)['"]\s*\)/g,
];

function stripCommentsPreservingLines(code) {
  let out = '';
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;

  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out += '\n';
      } else {
        out += ' ';
      }
      i += 1;
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        out += '  ';
        i += 2;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    if (inSingle) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }

    if (inTemplate) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '`') inTemplate = false;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      out += '  ';
      i += 2;
      continue;
    }

    if (ch === '/' && next === '*') {
      inBlockComment = true;
      out += '  ';
      i += 2;
      continue;
    }

    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;

    out += ch;
    i += 1;
  }

  return out;
}

function isFile(candidate) {
  try {
    return fs.statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function isDirectory(candidate) {
  try {
    return fs.statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

function resolveLocalImport(fromFileAbs, rawSpecifier) {
  const cleanSpec = rawSpecifier.split('?')[0].split('#')[0];
  if (!cleanSpec || cleanSpec.includes('${') || cleanSpec.includes('*')) {
    return true;
  }

  const baseDir = path.dirname(fromFileAbs);
  const target = path.resolve(baseDir, cleanSpec);

  if (isFile(target)) return true;

  const ext = path.extname(target).toLowerCase();
  if (ext && JS_TO_TS_EXT_MAP[ext]) {
    const stem = target.slice(0, -ext.length);
    for (const tsExt of JS_TO_TS_EXT_MAP[ext]) {
      if (isFile(`${stem}${tsExt}`)) return true;
    }
  }

  for (const candidateExt of RESOLVE_EXTENSIONS) {
    if (isFile(`${target}${candidateExt}`)) return true;
  }

  if (isDirectory(target)) {
    for (const candidateExt of RESOLVE_EXTENSIONS) {
      if (isFile(path.join(target, `index${candidateExt}`))) return true;
    }
  }

  return false;
}

export default {
  id: RULE_ID,
  title: 'No Broken Local Imports',
  description:
    'Detects relative JS/MJS/CJS/TS imports and requires pointing to files that do not exist on disk (catches AI-hallucinated local paths).',
  defaultSeverity: 'error',
  category: 'reliability',
  helpUri: 'https://github.com/datadock-labs/ai-pr-policy-gate#broken_local_imports',

  evaluate(context) {
    const findings = [];
    const rootDir = context.rootDir || process.cwd();

    for (const file of context.files) {
      if (file.isBinary || !file.content) continue;
      if (!JS_TS_EXTENSIONS.has(getExtension(file.path))) continue;

      const fileAbs = path.resolve(rootDir, file.path);
      const rawLines = splitLines(file.content);
      const stripped = stripCommentsPreservingLines(file.content);
      const seen = new Set();

      for (const pattern of IMPORT_PATTERNS) {
        pattern.lastIndex = 0;
        let match;
        while ((match = pattern.exec(stripped)) !== null) {
          const specifier = match[1];
          const lineNumber = getLineNumber(stripped, match.index);
          const dedupeKey = `${lineNumber}:${specifier}`;
          if (seen.has(dedupeKey)) continue;

          const rawLine = rawLines[lineNumber - 1] || '';
          const trimmedRaw = rawLine.trim();
          if (
            trimmedRaw.startsWith('//') ||
            trimmedRaw.startsWith('*') ||
            trimmedRaw.startsWith('/*')
          ) {
            continue;
          }
          if (hasInlineIgnore(rawLine, RULE_ID)) continue;

          // Ensure static import matches don't accidentally capture across unrelated statements
          if (match[0].includes(';')) continue;

          // Ensure we didn't match an import example embedded inside a string literal
          const lineStart = stripped.lastIndexOf('\n', match.index) + 1;
          const prefixOnLine = stripped.slice(lineStart, match.index);
          if (/\b(?:import|export)\b/.test(match[0]) && /^\s*['"`]/.test(prefixOnLine)) {
            continue;
          }
          if ((prefixOnLine.match(/'/g) || []).length % 2 === 1) continue;
          if ((prefixOnLine.match(/"/g) || []).length % 2 === 1) continue;
          if ((prefixOnLine.match(/`/g) || []).length % 2 === 1) continue;

          seen.add(dedupeKey);

          if (!resolveLocalImport(fileAbs, specifier)) {
            findings.push({
              ruleId: RULE_ID,
              severity: 'error',
              message: `Broken relative import '${specifier}': target file does not exist on disk.`,
              file: file.path,
              line: lineNumber,
              remediation:
                'Verify the relative path, filename casing, and extension (for example .js/.mjs/.ts), or create the missing module.',
              snippet: rawLine.trim().slice(0, 120),
            });
          }
        }
      }
    }

    return findings;
  },
};
