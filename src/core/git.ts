import { execFileSync } from 'node:child_process';
import type { DiffFile } from './types.js';
import { toPosix } from './utils.js';

function runGit(repoDir: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd: repoDir,
    encoding: 'utf-8',
    maxBuffer: 16 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

export function isGitRepository(repoDir: string): boolean {
  try {
    return runGit(repoDir, ['rev-parse', '--is-inside-work-tree']).trim() === 'true';
  } catch {
    return false;
  }
}

const PATCH_OPTIONS = [
  '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv',
  '--src-prefix=a/', '--dst-prefix=b/', '--find-renames',
];

function readGitDiff(repoDir: string, revision: string[]): DiffFile[] {
  return parseUnifiedDiff(runGit(repoDir, ['diff', ...PATCH_OPTIONS, ...revision, '--']));
}

export function getStagedDiff(repoDir: string): DiffFile[] {
  return readGitDiff(repoDir, ['--cached']);
}

export function getRefDiff(repoDir: string, diffRef: string): DiffFile[] {
  if (diffRef.startsWith('-')) {
    throw new Error('Invalid git diff ref: ' + diffRef);
  }
  return readGitDiff(repoDir, [diffRef]);
}

export function getWorkingTreeDiff(repoDir: string): DiffFile[] {
  return readGitDiff(repoDir, []);
}

export function parseUnifiedDiff(rawDiff: string): DiffFile[] {
  const files: DiffFile[] = [];
  for (const chunk of rawDiff.split(/^diff --git /m).slice(1)) {
    const file = parseDiffFile(chunk);
    if (file) files.push(file);
  }
  return files;
}

const QUOTED_PATH = /^"(?:[^"\\]|\\.)*"/;
const PATH_ESCAPES: Record<string, string> = {
  a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '"': '"', '\\': '\\',
};

function decodeGitPath(field: string): string {
  const quoted = field.match(QUOTED_PATH);
  if (!quoted) return field.split('\t', 1)[0];
  const value = quoted[0].slice(1, -1);
  const bytes: Buffer[] = [];
  let start = 0;
  for (const escape of value.matchAll(/\\([0-7]{3}|.)/g)) {
    const code = escape[1];
    bytes.push(Buffer.from(value.slice(start, escape.index)));
    bytes.push(code.length === 3 ? Buffer.from([parseInt(code, 8)]) : Buffer.from(PATH_ESCAPES[code] ?? code));
    start = escape.index + escape[0].length;
  }
  bytes.push(Buffer.from(value.slice(start)));
  return Buffer.concat(bytes).toString('utf8');
}

function stripPatchPrefix(value: string): string | undefined {
  return value === '/dev/null' ? undefined : value.replace(/^[ab]\//, '');
}

function headerPath(header: string): string | undefined {
  const quoted = header.match(QUOTED_PATH);
  if (quoted) {
    const destination = header.slice(quoted[0].length + 1);
    return stripPatchPrefix(decodeGitPath(destination));
  }
  // For unchanged paths (e.g. a mode-only change), the two names are identical.
  const separator = (header.length - 1) / 2;
  const source = header.slice(0, separator);
  const destination = header.slice(separator + 1);
  if (source.startsWith('a/') && destination === 'b/' + source.slice(2)) {
    return destination.slice(2);
  }
  const match = header.match(/^a\/.*? (b\/.*|"(?:[^"\\]|\\.)*")$/);
  return match ? stripPatchPrefix(decodeGitPath(match[1])) : undefined;
}

function parseFileMetadata(lines: string[]): Pick<DiffFile, 'filePath' | 'status'> | undefined {
  let oldPath: string | undefined;
  let newPath: string | undefined;
  let status: DiffFile['status'] = 'modified';

  for (const line of lines.slice(1)) {
    if (line.startsWith('@@') || line === 'GIT binary patch') break;
    if (line.startsWith('new file mode ')) status = 'added';
    else if (line.startsWith('deleted file mode ')) status = 'deleted';
    else if (line.startsWith('rename to ')) {
      status = 'renamed';
      newPath = decodeGitPath(line.slice(10));
    } else if (line.startsWith('--- ')) {
      oldPath = stripPatchPrefix(decodeGitPath(line.slice(4)));
    } else if (line.startsWith('+++ ')) {
      newPath = stripPatchPrefix(decodeGitPath(line.slice(4)));
    }
  }

  const filePath = (status === 'deleted' ? oldPath : newPath) ?? headerPath(lines[0]);
  if (filePath) return { filePath: toPosix(filePath), status };
}

function parseDiffFile(chunk: string): DiffFile | undefined {
  const lines = chunk.split(/\r?\n/);
  const metadata = parseFileMetadata(lines);
  if (!metadata) return;

  const addedLines: number[] = [];
  const hunks: DiffFile['hunks'] = [];
  let nextLine: number | undefined;
  for (const line of lines.slice(1)) {
    if (line.startsWith('@@')) {
      const hunk = parseHunk(line);
      nextLine = hunk?.startLine;
      if (hunk) hunks.push(hunk);
      continue;
    }
    if (nextLine === undefined) continue;
    if (line.startsWith('+')) addedLines.push(nextLine++);
    else if (line.startsWith(' ')) nextLine++;
  }

  return { ...metadata, addedLines, hunks, patch: 'diff --git ' + chunk.trimEnd() };
}

function parseHunk(line: string): DiffFile['hunks'][number] | undefined {
  const match = line.match(/@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@/);
  if (!match) return;
  const lineCount = Number(match[2] ?? 1);
  if (lineCount > 0) return { startLine: Number(match[1]), lineCount };
}
