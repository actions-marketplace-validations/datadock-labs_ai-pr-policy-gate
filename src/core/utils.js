import path from 'node:path';

export const CODE_EXTENSIONS = new Set([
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
  '.rs',
  '.java',
  '.kt',
  '.cs',
  '.rb',
  '.php',
  '.vue',
  '.svelte',
]);

export const JS_TS_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.mts',
  '.cts',
]);

export const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
]);

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getExtension(filePath) {
  return path.posix.extname(toPosixPath(filePath)).toLowerCase();
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function isBinaryBuffer(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const sampleLen = Math.min(buffer.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function hasUtf8BomBuffer(buffer) {
  return (
    Boolean(buffer) &&
    buffer.length >= 3 &&
    buffer[0] === 0xef &&
    buffer[1] === 0xbb &&
    buffer[2] === 0xbf
  );
}

export function getLineNumber(text, index) {
  if (!text || index <= 0) return 1;
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function splitLines(text) {
  return String(text || '').split(/\r?\n/);
}

export function redactSecret(value) {
  const str = String(value || '');
  if (str.length <= 8) return '****';
  return `${str.slice(0, 4)}****${str.slice(-4)}`;
}

export function hasInlineIgnore(line, ruleId) {
  if (!line || !line.includes('policy-gate-ignore')) return false;
  const match = line.match(/policy-gate-ignore(?:\s*:\s*([A-Z0-9_,\s-]+))?/i);
  if (!match) return false;
  if (!match[1]) return true;
  const ids = match[1]
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  return ids.includes(String(ruleId).toUpperCase()) || ids.includes('ALL');
}

export function isTestFile(relPath) {
  const normalized = toPosixPath(relPath).toLowerCase();
  const base = path.posix.basename(normalized);
  if (/(^|\/)(test|tests|__tests__|spec|specs)\//.test(normalized)) return true;
  if (/\.(test|spec)\.[a-z0-9]+$/.test(base)) return true;
  if (/_(test|spec)\.[a-z0-9]+$/.test(base)) return true;
  if (/^test_[^/]+\.[a-z0-9]+$/.test(base)) return true;
  return false;
}

export function isSourceCodeFile(relPath) {
  const normalized = toPosixPath(relPath);
  if (isTestFile(normalized)) return false;
  const lower = normalized.toLowerCase();
  if (!/(^|\/)(src|lib|app)\//.test(lower)) return false;
  return CODE_EXTENSIONS.has(getExtension(lower));
}

export function isLockfile(relPath) {
  return LOCKFILE_NAMES.has(getBasename(relPath).toLowerCase());
}

export function isWorkflowFile(relPath) {
  const normalized = toPosixPath(relPath).toLowerCase();
  return /^\.github\/workflows\/[^/]+\.ya?ml$/.test(normalized);
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;

  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }

  if (!normalizedPattern.includes('/')) {
    const segments = normalizedPath.split('/');
    return segments.includes(normalizedPattern);
  }

  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
