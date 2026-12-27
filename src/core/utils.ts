import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { FindingCategory, SASTFinding, SentinelConfig, Severity } from './types.js';

export const DEFAULT_IGNORE = [
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.codesentinel',
  '.next',
  '.nuxt',
  'vendor',
  'target',
];

export const SUPPORTED_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.sql',
]);

export const DEFAULT_CONFIG: SentinelConfig = {
  ignore: [...DEFAULT_IGNORE],
  maxFileSizeBytes: 1_048_576, // 1 MB
  complexityThreshold: 12,
  disabledRules: [],
  customRules: [],
};

export function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

export function sha256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export function detectLanguage(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.ts' || ext === '.tsx') return 'typescript';
  if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.py') return 'python';
  if (ext === '.go') return 'go';
  if (ext === '.sql') return 'sql';
  return 'other';
}

export function isTestFile(filePath: string): boolean {
  const p = toPosix(filePath).toLowerCase();
  return (
    p.includes('/tests/') ||
    p.includes('/test/') ||
    p.includes('/__tests__/') ||
    /\.(test|spec)\.[a-z0-9]+$/.test(p) ||
    /\/test_[^/]+\.py$/.test(p) ||
    /_test\.go$/.test(p)
  );
}

export function loadConfig(rootDir: string): SentinelConfig {
  const configPath = path.join(rootDir, '.codesentinel.json');
  try {
    return parseConfig(fs.readFileSync(configPath, 'utf-8'));
  } catch {
    return parseConfig();
  }
}

export function parseConfig(contents?: string): SentinelConfig {
  try {
    const raw = JSON.parse(contents ?? '{}') as Partial<SentinelConfig>;
    const validSeverities = new Set<Severity>(['INFO', 'WARNING', 'ERROR', 'CRITICAL']);
    const customRules = Array.isArray(raw.customRules)
      ? raw.customRules.filter(
          (r) =>
            typeof r?.id === 'string' &&
            typeof r?.name === 'string' &&
            typeof r?.pattern === 'string' &&
            typeof r?.message === 'string' &&
            typeof r?.recommendation === 'string' &&
            validSeverities.has(r.severity),
        )
      : [];
    return {
      ignore: Array.isArray(raw.ignore) ? raw.ignore.filter((x) => typeof x === 'string') : [...DEFAULT_IGNORE],
      maxFileSizeBytes:
        typeof raw.maxFileSizeBytes === 'number' && raw.maxFileSizeBytes > 0
          ? raw.maxFileSizeBytes
          : DEFAULT_CONFIG.maxFileSizeBytes,
      complexityThreshold:
        typeof raw.complexityThreshold === 'number' && raw.complexityThreshold > 0
          ? raw.complexityThreshold
          : DEFAULT_CONFIG.complexityThreshold,
      disabledRules: Array.isArray(raw.disabledRules)
        ? raw.disabledRules.filter((x) => typeof x === 'string')
        : [],
      customRules,
    };
  } catch {
    return { ...DEFAULT_CONFIG, ignore: [...DEFAULT_CONFIG.ignore] };
  }
}

/** Ensures a user-provided path stays inside rootDir when resolving relative targets. */
export function resolveSafePath(rootDir: string, target: string): string {
  const absRoot = path.resolve(rootDir);
  const absTarget = path.resolve(absRoot, target);
  ensurePathInside(absRoot, absTarget, target);
  const realRoot = fs.realpathSync(absRoot);
  const realTarget = fs.realpathSync(absTarget);
  ensurePathInside(realRoot, realTarget, target);
  return realTarget;
}

function ensurePathInside(root: string, candidate: string, requested: string): void {
  const rel = path.relative(root, candidate);
  if (rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
    throw new Error(`Path escapes repository root: ${requested}`);
  }
}

export function walkSourceFiles(rootDir: string, config: SentinelConfig = DEFAULT_CONFIG): string[] {
  const ignoreSet = new Set(config.ignore);
  const results: string[] = [];

  function walk(dir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (ignoreSet.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SUPPORTED_EXTENSIONS.has(ext)) continue;
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size <= config.maxFileSizeBytes) {
            results.push(fullPath);
          }
        } catch {
          // Skip files that disappear or cannot be stat'd during traversal.
          continue;
        }
      }
    }
  }

  walk(path.resolve(rootDir));
  return results.sort();
}

/**
 * Replaces comments and string literal bodies with spaces while preserving newlines,
 * so regex-based analysis on Go/Python/SAST does not trigger on comments or prose.
 */
export function stripCommentsAndStrings(
  content: string,
  lang: 'c-like' | 'python' | 'sql' = 'c-like',
  keepStrings = false,
): string {
  const out: string[] = [];
  const lineComment = { 'c-like': '//', python: '#', sql: '--' }[lang];
  const quotes = lang === 'c-like' ? ['"', "'", '`'] : ['"', "'"];
  let i = 0;

  while (i < content.length) {
    if (content.startsWith(lineComment, i)) {
      const newline = content.indexOf('\n', i);
      const end = newline < 0 ? content.length : newline;
      out.push(' '.repeat(end - i));
      i = end;
      continue;
    }

    if (lang !== 'python' && content.startsWith('/*', i)) {
      const closing = content.indexOf('*/', i + 2);
      const end = closing < 0 ? content.length : closing + 2;
      out.push(content.slice(i, end).replace(/[^\n]/g, ' '));
      i = end;
      continue;
    }

    const ch = content[i];
    if (quotes.includes(ch)) {
      const end = stringEnd(content, i, lang);
      const token = content.slice(i, end);
      out.push(keepStrings ? token : token.replace(/[^\n]/g, ' '));
      i = end;
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

function stringEnd(content: string, start: number, lang: 'c-like' | 'python' | 'sql'): number {
  const quote = content[start];
  const triple = lang === 'python' && content.startsWith(quote.repeat(3), start);
  const delimiter = triple ? quote.repeat(3) : quote;
  const multiline = triple || quote === '`' || lang === 'sql';
  let i = start + delimiter.length;
  while (i < content.length) {
    if (content.startsWith(delimiter, i)) return i + delimiter.length;
    if (!multiline && content[i] === '\n') return i;
    i += content[i] === '\\' && i + 1 < content.length ? 2 : 1;
  }
  return i;
}

export function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen - 3) + '...';
}

export function escapeMermaidLabel(label: string): string {
  return label.replace(/["<>]/g, "'").replace(/[\r\n]+/g, ' ');
}

export function findingCategory(finding: Pick<SASTFinding, 'category' | 'ruleId'>): FindingCategory {
  if (finding.category === 'security' || finding.category === 'quality') return finding.category;
  return finding.ruleId.startsWith('SEC-') ? 'security' : 'quality';
}

export function severityRank(sev: Severity): number {
  switch (sev) {
    case 'CRITICAL':
      return 4;
    case 'ERROR':
      return 3;
    case 'WARNING':
      return 2;
    case 'INFO':
      return 1;
  }
}
