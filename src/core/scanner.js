import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB per file content read
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

export class GitDiffError extends Error {
  constructor(message) {
    super(message);
    this.name = 'GitDiffError';
  }
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  return {
    path: toPosixPath(relPath),
    content: isBinary ? '' : buffer.toString('utf8'),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(rootDir, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new Error(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const ignorePaths = config.ignorePaths || [];
  const files = [];
  walkDirectory(resolvedRoot, resolvedRoot, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolvedRoot,
    files,
    changedFiles: null,
    totalAddedLines: 0,
  };
}

function validateGitRef(ref, label) {
  const value = String(ref || '').trim();
  if (!value) {
    throw new GitDiffError(`Missing required git ref '${label}'.`);
  }
  if (value.startsWith('-') || /[\s\0]/.test(value)) {
    throw new GitDiffError(`Invalid git ref '${label}': '${value}'.`);
  }
  return value;
}

function runGit(rootDir, args) {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'buffer',
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString('utf8').trim() : err.message;
    throw new GitDiffError(`git ${args.slice(0, 2).join(' ')} failed: ${stderr}`);
  }
}

function resolveGitCommit(rootDir, ref) {
  try {
    return runGit(rootDir, ['rev-parse', '--verify', `${ref}^{commit}`])
      .toString('utf8')
      .trim();
  } catch {
    return null;
  }
}

function readGitObjectEntry(rootDir, headRef, relPath) {
  try {
    const buffer = runGit(rootDir, ['show', `${headRef}:${toPosixPath(relPath)}`]);
    if (buffer.length > MAX_FILE_BYTES) {
      return {
        path: toPosixPath(relPath),
        content: '',
        isBinary: true,
        hasBom: false,
        size: buffer.length,
        skippedLarge: true,
      };
    }
    const isBinary = isBinaryBuffer(buffer);
    const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
    return {
      path: toPosixPath(relPath),
      content: isBinary ? '' : buffer.toString('utf8'),
      isBinary,
      hasBom,
      size: buffer.length,
      skippedLarge: false,
    };
  } catch {
    return null;
  }
}

function parseNameStatusZ(buffer) {
  const parts = buffer.toString('utf8').split('\0').filter((s) => s.length > 0);
  const changed = [];
  for (let i = 0; i < parts.length; i += 1) {
    const status = parts[i];
    if (status.startsWith('R') || status.startsWith('C')) {
      const nextPath = parts[i + 2];
      if (nextPath) changed.push(toPosixPath(nextPath));
      i += 2;
    } else {
      const filePath = parts[i + 1];
      if (filePath) changed.push(toPosixPath(filePath));
      i += 1;
    }
  }
  return Array.from(new Set(changed));
}

function parseNumstatZ(buffer, ignorePaths) {
  const raw = buffer.toString('utf8');
  const records = raw.split('\0');
  let totalAdded = 0;
  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    if (!rec) continue;
    const match = rec.match(/^(\d+|-)\t(\d+|-)\t(.*)$/);
    if (!match) continue;
    const addedStr = match[1];
    let filePath = match[3];
    if (!filePath && i + 2 < records.length) {
      // Rename entry in numstat -z: "added\tdeleted\t\0old\0new"
      filePath = records[i + 2];
      i += 2;
    }
    if (filePath && isIgnoredPath(filePath, ignorePaths)) continue;
    if (addedStr !== '-') {
      totalAdded += Number(addedStr);
    }
  }
  return totalAdded;
}

export function scanGitDiff(rootDir, { baseRef, headRef = 'HEAD' } = {}, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new GitDiffError(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const safeBase = validateGitRef(baseRef, 'base-ref');
  const safeHead = validateGitRef(headRef || 'HEAD', 'head-ref');
  const ignorePaths = config.ignorePaths || [];

  const ranges = [`${safeBase}...${safeHead}`, `${safeBase}..${safeHead}`];
  let nameStatusBuf = null;
  let numstatBuf = null;
  let lastError = null;

  for (const range of ranges) {
    try {
      nameStatusBuf = runGit(resolvedRoot, [
        'diff',
        '--name-status',
        '--diff-filter=ACMRT',
        '-z',
        range,
      ]);
      numstatBuf = runGit(resolvedRoot, [
        'diff',
        '--numstat',
        '-z',
        range,
      ]);
      lastError = null;
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (lastError) {
    throw lastError;
  }

  const rawChanged = parseNameStatusZ(nameStatusBuf);
  const changedFiles = rawChanged.filter((relPath) => !isIgnoredPath(relPath, ignorePaths));
  const totalAddedLines = parseNumstatZ(numstatBuf, ignorePaths);

  const headCommit = resolveGitCommit(resolvedRoot, 'HEAD');
  const targetCommit = resolveGitCommit(resolvedRoot, safeHead);
  const preferGitShow = Boolean(headCommit && targetCommit && headCommit !== targetCommit);

  const files = [];
  for (const relPath of changedFiles) {
    let entry = null;
    if (preferGitShow) {
      entry = readGitObjectEntry(resolvedRoot, safeHead, relPath);
    } else {
      entry = readFileEntry(path.join(resolvedRoot, relPath), relPath);
      if (!entry) {
        entry = readGitObjectEntry(resolvedRoot, safeHead, relPath);
      }
    }
    if (entry) files.push(entry);
  }

  return {
    mode: 'diff',
    rootDir: resolvedRoot,
    baseRef: safeBase,
    headRef: safeHead,
    files,
    changedFiles,
    totalAddedLines,
  };
}
