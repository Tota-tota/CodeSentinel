import { execFileSync } from 'node:child_process';
import type { DiffFile, SentinelConfig } from './types.js';
import { parseConfig, SUPPORTED_EXTENSIONS, toPosix } from './utils.js';
import * as path from 'node:path';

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
  return readGitDiff(repoDir, ['--cached', '--relative']);
}

export interface StagedRepository {
  diffFiles: DiffFile[];
  config: SentinelConfig;
  sources: ReadonlyMap<string, string>;
}

const BLOB_BATCH_BYTES = 8 * 1024 * 1024;
const GIT_INDEX_OPTIONS = ['ls-files', '--stage', '-z', '--', '.'];

export function readStagedRepository(repoDir: string): StagedRepository {
  // Capture object IDs around patch generation so both views refer to the same index.
  const index = runGit(repoDir, GIT_INDEX_OPTIONS);
  const diffFiles = getStagedDiff(repoDir);
  if (index !== runGit(repoDir, GIT_INDEX_OPTIONS)) {
    throw new Error('The Git index changed during the review. Retry with a stable index.');
  }

  const entries = readIndexEntries(index);
  const configEntry = entries.find((entry) => entry.filePath === '.codesentinel.json');
  const config = parseConfig(configEntry && runGit(repoDir, ['cat-file', 'blob', configEntry.oid]));
  const ignored = new Set(config.ignore);
  const candidates = entries.filter((entry) =>
    SUPPORTED_EXTENSIONS.has(path.posix.extname(entry.filePath).toLowerCase()) &&
    !entry.filePath.split('/').some((part) => ignored.has(part)),
  );
  const blobs = readSourceBlobs(repoDir, candidates.map((entry) => entry.oid), config.maxFileSizeBytes);
  const sources = new Map<string, string>();
  for (const { filePath, oid } of candidates) {
    const content = blobs.get(oid);
    if (content !== undefined) sources.set(filePath, content);
  }
  return { diffFiles, config, sources };
}

function readIndexEntries(index: string): { filePath: string; oid: string }[] {
  const entries = [];
  for (const entry of index.split('\0').filter(Boolean)) {
    const separator = entry.indexOf('\t');
    const [mode, oid, stage] = entry.slice(0, separator).split(' ');
    if (stage !== '0') throw new Error('Resolve unmerged Git index entries before running a staged review.');
    if (mode !== '100644' && mode !== '100755') continue;
    entries.push({ filePath: toPosix(entry.slice(separator + 1)), oid });
  }
  return entries;
}

function gitBatch(repoDir: string, args: string[], input: string, maxBuffer = 16 * 1024 * 1024): Buffer {
  return execFileSync('git', ['cat-file', ...args], {
    cwd: repoDir,
    input,
    maxBuffer,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function readSourceBlobs(repoDir: string, objectIds: string[], maxSize: number): Map<string, string> {
  const results = new Map<string, string>();
  if (objectIds.length === 0) return results;

  const requested = [...new Set(objectIds)].join('\n') + '\n';
  const rows = gitBatch(repoDir, ['--batch-check'], requested).toString('utf8').trimEnd().split('\n');
  let pending: string[] = [];
  let pendingBytes = 0;
  const flush = () => {
    if (pending.length === 0) return;
    const data = gitBatch(repoDir, ['--batch'], pending.join('\n') + '\n', pendingBytes);
    readBlobResponse(data, pending, results);
    pending = [];
    pendingBytes = 0;
  };

  for (const row of rows) {
    const [oid, type, bytes] = row.split(' ');
    if (type !== 'blob') throw new Error('Unable to read an indexed Git blob.');
    const size = Number(bytes);
    if (size > maxSize) continue;
    const expectedBytes = size + 100; // Object header and separators.
    if (pendingBytes + expectedBytes > BLOB_BATCH_BYTES) flush();
    pending.push(oid);
    pendingBytes += expectedBytes;
  }
  flush();
  return results;
}

function readBlobResponse(data: Buffer, objectIds: string[], results: Map<string, string>): void {
  let offset = 0;
  for (const expected of objectIds) {
    const headerEnd = data.indexOf(10, offset);
    const [oid, type, bytes] = data.toString('ascii', offset, headerEnd).split(' ');
    const end = headerEnd + 1 + Number(bytes);
    if (oid !== expected || type !== 'blob' || data[end] !== 10) {
      throw new Error('Unexpected response while reading an indexed Git blob.');
    }
    results.set(oid, data.toString('utf8', headerEnd + 1, end));
    offset = end + 1;
  }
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

function stripPatchPrefix(value: string | undefined): string | undefined {
  return value === '/dev/null' ? undefined : value?.replace(/^[ab]\//, '');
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

function readPathHeader(headers: string[], prefix: string): string | undefined {
  const line = headers.find((header) => header.startsWith(prefix));
  return line === undefined ? undefined : decodeGitPath(line.slice(prefix.length));
}

function parseFileMetadata(lines: string[]): Pick<DiffFile, 'filePath' | 'previousPath' | 'status'> | undefined {
  const end = lines.findIndex((line) => line.startsWith('@@') || line === 'GIT binary patch');
  const headers = lines.slice(1, end < 0 ? lines.length : end);
  const renamed = readPathHeader(headers, 'rename to ');
  const deleted = headers.some((line) => line.startsWith('deleted file mode '));
  const added = headers.some((line) => line.startsWith('new file mode '));
  const status = renamed ? 'renamed' : deleted ? 'deleted' : added ? 'added' : 'modified';
  const oldPath = renamed ? readPathHeader(headers, 'rename from ') : stripPatchPrefix(readPathHeader(headers, '--- '));
  const newPath = renamed ?? stripPatchPrefix(readPathHeader(headers, '+++ '));
  const filePath = (deleted ? oldPath : newPath) ?? headerPath(lines[0]);
  if (!filePath) return;
  const metadata: Pick<DiffFile, 'filePath' | 'previousPath' | 'status'> = { filePath: toPosix(filePath), status };
  if (renamed && oldPath) metadata.previousPath = toPosix(oldPath);
  return metadata;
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
