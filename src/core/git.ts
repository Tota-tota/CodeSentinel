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

export function getStagedDiff(repoDir: string): DiffFile[] {
  const raw = runGit(repoDir, ['diff', '--cached', '--unified=0', '--no-color']);
  return parseUnifiedDiff(raw);
}

export function getRefDiff(repoDir: string, diffRef: string): DiffFile[] {
  // Basic safety check against option injection (e.g. --output=...)
  if (diffRef.startsWith('-')) {
    throw new Error(`Invalid git diff ref: ${diffRef}`);
  }
  const raw = runGit(repoDir, ['diff', '--unified=0', '--no-color', diffRef]);
  return parseUnifiedDiff(raw);
}

export function getWorkingTreeDiff(repoDir: string): DiffFile[] {
  const raw = runGit(repoDir, ['diff', '--unified=0', '--no-color']);
  return parseUnifiedDiff(raw);
}

export function parseUnifiedDiff(rawDiff: string): DiffFile[] {
  const files: DiffFile[] = [];
  for (const chunk of rawDiff.split(/^diff --git /m).slice(1)) {
    const file = parseDiffFile(chunk);
    if (file) files.push(file);
  }
  return files;
}

function parseDiffFile(chunk: string): DiffFile | undefined {
  const lines = chunk.split('\n');
  const matchPaths = lines[0].match(/^a\/(.+?)\s+b\/(.+)$/);
  if (!matchPaths) return;

  let filePath = toPosix(matchPaths[2]);
  let status: DiffFile['status'] = 'modified';
  const addedLines: number[] = [];
  const hunks: DiffFile['hunks'] = [];

  for (const line of lines) {
    if (line.startsWith('new file mode')) status = 'added';
    else if (line.startsWith('deleted file mode')) {
      status = 'deleted';
      filePath = toPosix(matchPaths[1]);
    } else if (line.startsWith('rename to ')) {
      status = 'renamed';
      filePath = toPosix(line.slice('rename to '.length).trim());
    } else if (line.startsWith('@@')) {
      const hunk = parseHunk(line);
      if (!hunk) continue;
      hunks.push(hunk);
      for (let ln = hunk.startLine; ln < hunk.startLine + hunk.lineCount; ln++) {
        addedLines.push(ln);
      }
    }
  }

  return { filePath, status, addedLines, hunks, patch: 'diff --git ' + chunk.trimEnd() };
}

function parseHunk(line: string): DiffFile['hunks'][number] | undefined {
  const match = line.match(/@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@/);
  if (!match) return;
  const lineCount = Number(match[2] ?? 1);
  if (lineCount > 0) return { startLine: Number(match[1]), lineCount };
}
