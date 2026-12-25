import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_IGNORE_PATHS = [
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.cache',
];

export const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
export const VALID_SEVERITIES = new Set(['error', 'warning', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    failOn: 'error',
    strict: false,
    maxFiles: 30,
    maxLines: 1200,
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    disableRules: [],
    ruleSeverities: {},
  };
}

export function loadConfigFile(rootDir, configPath) {
  const explicit = Boolean(configPath);
  const resolvedPath = explicit
    ? path.isAbsolute(configPath)
      ? configPath
      : path.resolve(rootDir, configPath)
    : path.join(rootDir, '.pr-policy.json');

  if (!fs.existsSync(resolvedPath)) {
    if (explicit) {
      throw new ConfigError(`Config file not found: ${resolvedPath}`);
    }
    return {};
  }

  let raw;
  try {
    raw = fs.readFileSync(resolvedPath, 'utf8').replace(/^\uFEFF/, '');
  } catch (err) {
    throw new ConfigError(`Unable to read config file ${resolvedPath}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`Invalid JSON in config file ${resolvedPath}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigError(`Config file ${resolvedPath} must contain a JSON object.`);
  }

  return parsed;
}

function normalizePositiveInteger(value, fieldName) {
  const num = Number(value);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0) {
    throw new ConfigError(`Invalid '${fieldName}': expected a non-negative integer, got '${value}'.`);
  }
  return num;
}

function normalizeStringArray(value, fieldName) {
  if (value === undefined || value === null) return undefined;
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}': expected an array of strings or comma-separated string.`);
}

export function resolveConfig({ rootDir = process.cwd(), configPath = '', overrides = {} } = {}) {
  const base = createDefaultConfig();
  const fileConfig = loadConfigFile(rootDir, configPath);

  const merged = {
    ...base,
    ...fileConfig,
  };

  for (const [key, value] of Object.entries(overrides || {})) {
    if (value !== undefined && value !== null && value !== '') {
      merged[key] = value;
    }
  }

  const failOn = String(merged.failOn ?? 'error').toLowerCase();
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new ConfigError(`Invalid 'failOn' value '${merged.failOn}'. Expected one of: error, warning, none.`);
  }

  const strict = Boolean(merged.strict);
  const maxFiles = normalizePositiveInteger(merged.maxFiles, 'maxFiles');
  const maxLines = normalizePositiveInteger(merged.maxLines, 'maxLines');

  const fileIgnore = normalizeStringArray(fileConfig.ignorePaths, 'ignorePaths');
  const overrideIgnore = normalizeStringArray(overrides.ignorePaths, 'ignorePaths');
  const ignorePaths = Array.from(
    new Set([
      ...DEFAULT_IGNORE_PATHS,
      ...(fileIgnore || []),
      ...(overrideIgnore || []),
    ]),
  );

  const fileDisabled = normalizeStringArray(fileConfig.disableRules, 'disableRules') || [];
  const overrideDisabled = normalizeStringArray(overrides.disableRules, 'disableRules') || [];
  const disableRules = Array.from(
    new Set([...fileDisabled, ...overrideDisabled].map((r) => r.toUpperCase())),
  );

  const ruleSeverities = {};
  const rawSeverities = {
    ...(fileConfig.ruleSeverities || {}),
    ...(overrides.ruleSeverities || {}),
  };
  if (rawSeverities && typeof rawSeverities === 'object' && !Array.isArray(rawSeverities)) {
    for (const [ruleId, sev] of Object.entries(rawSeverities)) {
      const normalizedSev = String(sev).toLowerCase();
      if (!VALID_SEVERITIES.has(normalizedSev)) {
        throw new ConfigError(
          `Invalid severity '${sev}' for rule '${ruleId}'. Expected one of: error, warning, off.`,
        );
      }
      ruleSeverities[ruleId.toUpperCase()] = normalizedSev;
    }
  }

  return {
    failOn,
    strict,
    maxFiles,
    maxLines,
    ignorePaths,
    disableRules,
    ruleSeverities,
  };
}

export function shouldFailGate({ errors, warnings, failOn = 'error', strict = false }) {
  if (failOn === 'none') return false;
  if (strict || failOn === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
