import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { CodeGraph } from '../core/graph.js';

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-graph-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf-8');
  }
  return dir;
}

describe('CodeGraph', () => {
  it('supports incremental indexing, cross-file calls, blast radius, dead code, and cycles', () => {
    const repo = createTempRepo({
      'src/db.ts': `export function queryUser(id: string) { return 'SELECT * FROM users'; }`,
      'src/service.ts': `
import { queryUser } from './db.js';
import { cycleA } from './cycleA.js';
export function getProfile(id: string) {
  return queryUser(id) + cycleA();
}
function unusedHelper() {
  return 42;
}
`,
      'src/api.ts': `
import { getProfile } from './service.js';
export function handleRequest(id: string) {
  return getProfile(id);
}
`,
      'src/cycleA.ts': `
import { cycleB } from './cycleB.js';
export function cycleA() { return cycleB(); }
`,
      'src/cycleB.ts': `
import { cycleA } from './cycleA.js';
export function cycleB() { return 'ok' + (cycleA ? '' : ''); }
`,
      'db/schema.sql': `CREATE TABLE users (id INT PRIMARY KEY);`,
    });

    const graph = new CodeGraph(repo, ':memory:');
    try {
      const s1 = graph.indexRepository();
      assert.equal(s1.totalFiles, 6);
      assert.equal(s1.indexedFiles, 6);
      assert.equal(s1.skippedFiles, 0);

      // Second run skips unchanged files
      const s2 = graph.indexRepository();
      assert.equal(s2.indexedFiles, 0);
      assert.equal(s2.skippedFiles, 6);

      // Modify one file and remove another
      fs.writeFileSync(
        path.join(repo, 'src/db.ts'),
        `export function queryUser(id: string) { return 'SELECT id FROM users'; }\n`,
      );
      fs.unlinkSync(path.join(repo, 'db/schema.sql'));
      const s3 = graph.indexRepository();
      assert.equal(s3.indexedFiles, 1);
      assert.equal(s3.removedFiles, 1);
      assert.equal(s3.totalFiles, 5);

      // Blast radius from queryUser hits getProfile and handleRequest
      const blast = graph.analyzeBlastRadius('queryUser');
      assert.ok(blast.totalImpactCount >= 2);
      const hitNames = blast.affectedSymbols.map((a) => a.node.name);
      assert.ok(hitNames.includes('getProfile'));
      assert.ok(hitNames.includes('handleRequest'));
      const importer = graph.analyzeBlastRadius('queryUser', 1).affectedSymbols.find(
        ({ node }) => node.id === 'src/service.ts',
      );
      assert.equal(importer?.node.type, 'file');
      assert.deepEqual(importer?.edgeTypes, ['imports']);

      // Dead code detects unusedHelper
      const dead = graph.detectDeadCode();
      assert.ok(dead.some((d) => d.name === 'unusedHelper'));

      // Cycle detection catches cycleA <-> cycleB
      const cycles = graph.detectCircularDependencies();
      assert.equal(cycles.length, 1);
      assert.deepEqual(cycles[0], ['src/cycleA.ts', 'src/cycleB.ts']);

      // Search ranks exact name match first
      const hits = graph.searchSymbols('getProfile');
      assert.equal(hits[0]?.node.name, 'getProfile');

      // Mermaid diagram quotes labels cleanly
      const diagram = graph.generateMermaidDiagram();
      assert.ok(diagram.startsWith('flowchart LR'));
      assert.ok(diagram.includes('src/service.ts'));
      assert.ok(diagram.includes('-->'));
    } finally {
      graph.close();
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('refreshes a file edited without changing its mtime or length', () => {
    const repo = createTempRepo({ 'entry.ts': 'export function first() { return 1; }' });
    const file = path.join(repo, 'entry.ts');
    const stamp = new Date('2025-01-01T00:00:00Z');
    fs.utimesSync(file, stamp, stamp);
    const graph = new CodeGraph(repo);
    try {
      assert.equal(graph.indexRepository().indexedFiles, 1);
      const original = fs.statSync(file);
      fs.writeFileSync(file, 'export function next_() { return 2; }');
      fs.utimesSync(file, stamp, stamp);
      assert.equal(fs.statSync(file).mtimeMs, original.mtimeMs);
      assert.equal(fs.statSync(file).size, original.size);
      assert.equal(graph.indexRepository().indexedFiles, 1);
      assert.equal(graph.searchSymbols('next_')[0]?.node.name, 'next_');
      assert.equal(graph.searchSymbols('first').length, 0);
      assert.equal(graph.indexRepository().skippedFiles, 1);
    } finally {
      graph.close();
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
