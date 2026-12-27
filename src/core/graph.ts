import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import { CodeParser } from './parser.js';
import type {
  ArchitectureHealth,
  BlastRadiusImpact,
  BlastRadiusResult,
  CodeEdge,
  CodeNode,
  EdgeType,
  GraphStats,
  IndexSummary,
  ParsedFile,
  SearchHit,
  SentinelConfig,
} from './types.js';
import {
  detectLanguage,
  escapeMermaidLabel,
  isTestFile,
  loadConfig,
  sha256,
  toPosix,
  walkSourceFiles,
} from './utils.js';

const DEAD_CODE_EXEMPT_TYPES = new Set<CodeNode['type']>(['endpoint', 'table', 'interface', 'type_alias']);

const ENTRYPOINT_NAMES = new Set([
  'main',
  'init',
  'setup',
  'bootstrap',
  'handler',
  'default',
  'run',
  'start',
  'createApp',
  'createServer',
]);

interface IndexStatements {
  delNodes: StatementSync;
  delEdges: StatementSync;
  delFile: StatementSync;
  upsertFile: StatementSync;
  insNode: StatementSync;
  insEdge: StatementSync;
}

interface IndexedFile extends Record<string, string | number> {
  file_path: string;
  hash: string;
  mtime_ms: number;
}

interface IndexSource {
  relPath: string;
  read: () => { content: string; mtime: number } | undefined;
}

function readDiskSource(absPath: string): ReturnType<IndexSource['read']> {
  try {
    return { mtime: fs.statSync(absPath).mtimeMs, content: fs.readFileSync(absPath, 'utf-8') };
  } catch {
    return undefined;
  }
}

export class CodeGraph {
  private readonly db: DatabaseSync;
  private readonly rootDir: string;
  private readonly config: SentinelConfig;
  private readonly parser = new CodeParser();

  // Cached resolved view for fast graph queries
  private nodesById = new Map<string, CodeNode>();
  private filesSet = new Set<string>();
  private rawEdges: CodeEdge[] = [];
  private resolvedEdges: CodeEdge[] = [];
  private fileImportGraph = new Map<string, Set<string>>();
  private reverseEdges = new Map<string, CodeEdge[]>();
  private forwardEdges = new Map<string, CodeEdge[]>();
  private cacheDirty = true;

  constructor(rootDir: string, dbPath?: string, config?: SentinelConfig) {
    this.rootDir = path.resolve(rootDir);
    this.config = config ?? loadConfig(this.rootDir);

    const targetDb =
      dbPath ?? path.join(this.rootDir, '.codesentinel', 'graph.db');
    if (targetDb !== ':memory:') {
      fs.mkdirSync(path.dirname(targetDb), { recursive: true });
    }
    this.db = new DatabaseSync(targetDb);
    if (targetDb !== ':memory:') {
      this.db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;');
    }
    this.initSchema();
  }

  public getRootDir(): string {
    return this.rootDir;
  }

  public getConfig(): SentinelConfig {
    return this.config;
  }

  public close(): void {
    this.db.close();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS files (
        file_path TEXT PRIMARY KEY,
        hash TEXT NOT NULL,
        mtime_ms REAL NOT NULL,
        language TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS nodes (
        id TEXT PRIMARY KEY,
        file_path TEXT NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        exported INTEGER NOT NULL,
        complexity INTEGER NOT NULL,
        docstring TEXT
      );

      CREATE TABLE IF NOT EXISTS edges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path TEXT NOT NULL,
        source_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        type TEXT NOT NULL,
        line INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(file_path);
      CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
      CREATE INDEX IF NOT EXISTS idx_edges_file ON edges(file_path);
    `);
  }

  /**
   * Incrementally indexes all supported source files under rootDir.
   * Unchanged files (matching SHA-256 hash) are skipped; deleted files are pruned.
   */
  public indexRepository(force = false): IndexSummary {
    const start = Date.now();
    const files = walkSourceFiles(this.rootDir, this.config).map((absPath) => ({
      relPath: toPosix(path.relative(this.rootDir, absPath)),
      read: () => readDiskSource(absPath),
    }));
    return this.indexSources(files, force, start);
  }

  public indexSnapshot(sources: ReadonlyMap<string, string>): IndexSummary {
    const start = Date.now();
    const files = Array.from(sources, ([relPath, content]) => ({
      relPath,
      read: () => ({ content, mtime: 0 }),
    }));
    return this.indexSources(files, false, start);
  }

  private indexSources(files: IndexSource[], force: boolean, start: number): IndexSummary {
    const diskPaths = new Set(files.map(({ relPath }) => relPath));
    const statements = this.prepareIndexStatements();
    let indexedFiles = 0;
    let removedFiles = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existingRows = this.db.prepare('SELECT file_path, hash, mtime_ms FROM files').all() as IndexedFile[];
      const existing = new Map(existingRows.map((row) => [row.file_path, row]));
      for (const file of files) {
        if (this.indexFile(file, force ? undefined : existing.get(file.relPath), statements)) indexedFiles++;
      }

      for (const oldPath of existing.keys()) {
        if (diskPaths.has(oldPath)) continue;
        statements.delNodes.run(oldPath);
        statements.delEdges.run(oldPath);
        statements.delFile.run(oldPath);
        removedFiles++;
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    this.cacheDirty = true;
    this.ensureCache();

    return {
      rootDir: this.rootDir,
      indexedFiles,
      skippedFiles: files.length - indexedFiles,
      removedFiles,
      totalFiles: this.filesSet.size,
      totalNodes: this.nodesById.size,
      totalEdges: this.resolvedEdges.length,
      durationMs: Date.now() - start,
    };
  }

  private prepareIndexStatements(): IndexStatements {
    return {
      delNodes: this.db.prepare('DELETE FROM nodes WHERE file_path = ?'),
      delEdges: this.db.prepare('DELETE FROM edges WHERE file_path = ?'),
      delFile: this.db.prepare('DELETE FROM files WHERE file_path = ?'),
      upsertFile: this.db.prepare(
        'INSERT OR REPLACE INTO files (file_path, hash, mtime_ms, language) VALUES (?, ?, ?, ?)',
      ),
      insNode: this.db.prepare(
        `INSERT OR REPLACE INTO nodes
         (id, file_path, name, type, start_line, end_line, exported, complexity, docstring)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ),
      insEdge: this.db.prepare(
        'INSERT INTO edges (file_path, source_id, target_id, type, line) VALUES (?, ?, ?, ?, ?)',
      ),
    };
  }

  private indexFile(
    file: IndexSource,
    previous: IndexedFile | undefined,
    statements: IndexStatements,
  ): boolean {
    const input = file.read();
    if (!input) return false;
    const { content, mtime } = input;
    const { relPath } = file;
    const hash = sha256(content);
    const changed = previous?.hash !== hash;
    if (changed) this.replaceFileSymbols(relPath, this.parser.parseContent(relPath, content), statements);
    if (changed || previous?.mtime_ms !== mtime) {
      statements.upsertFile.run(relPath, hash, mtime, detectLanguage(relPath));
    }
    return changed;
  }

  private replaceFileSymbols(relPath: string, parsed: ParsedFile, statements: IndexStatements): void {
    statements.delNodes.run(relPath);
    statements.delEdges.run(relPath);
    for (const node of parsed.nodes) {
      statements.insNode.run(
        node.id, node.filePath, node.name, node.type, node.startLine, node.endLine,
        node.exported ? 1 : 0, node.complexity, node.docstring ?? null,
      );
    }
    for (const edge of parsed.edges) {
      statements.insEdge.run(relPath, edge.sourceId, edge.targetId, edge.type, edge.line);
    }
  }

  private ensureCache(): void {
    if (!this.cacheDirty) return;

    this.nodesById.clear();
    this.filesSet.clear();
    this.rawEdges = [];
    this.resolvedEdges = [];
    this.fileImportGraph.clear();
    this.reverseEdges.clear();
    this.forwardEdges.clear();

    const fileRows = this.db.prepare('SELECT file_path FROM files').all() as { file_path: string }[];
    for (const r of fileRows) {
      this.filesSet.add(r.file_path);
      this.fileImportGraph.set(r.file_path, new Set());
    }

    const { nodesBySimpleName, tablesByName } = this.loadIndexedNodes();
    this.loadEdgesAndResolveImports();
    this.resolveSymbolEdges(nodesBySimpleName, tablesByName);
    this.cacheDirty = false;
  }

  private loadIndexedNodes(): {
    nodesBySimpleName: Map<string, CodeNode[]>;
    tablesByName: Map<string, CodeNode[]>;
  } {
    const nodeRows = this.db
      .prepare(
        'SELECT id, file_path, name, type, start_line, end_line, exported, complexity, docstring FROM nodes',
      )
      .all() as {
      id: string;
      file_path: string;
      name: string;
      type: CodeNode['type'];
      start_line: number;
      end_line: number;
      exported: number;
      complexity: number;
      docstring: string | null;
    }[];

    const nodesBySimpleName = new Map<string, CodeNode[]>();
    const tablesByName = new Map<string, CodeNode[]>();

    for (const r of nodeRows) {
      const node: CodeNode = {
        id: r.id,
        filePath: r.file_path,
        name: r.name,
        type: r.type,
        startLine: r.start_line,
        endLine: r.end_line,
        exported: r.exported === 1,
        complexity: r.complexity,
        docstring: r.docstring ?? undefined,
      };
      this.nodesById.set(node.id, node);

      const simpleName = node.name.includes('.') ? node.name.split('.').pop()! : node.name;
      const byName = nodesBySimpleName.get(simpleName) ?? [];
      byName.push(node);
      nodesBySimpleName.set(simpleName, byName);

      if (node.type === 'table') {
        const tbls = tablesByName.get(node.name.toLowerCase()) ?? [];
        tbls.push(node);
        tablesByName.set(node.name.toLowerCase(), tbls);
      }
    }

    return { nodesBySimpleName, tablesByName };
  }

  private loadEdgesAndResolveImports(): void {
    const edgeRows = this.db
      .prepare('SELECT source_id, target_id, type, line FROM edges')
      .all() as { source_id: string; target_id: string; type: EdgeType; line: number }[];

    // Pass 1: Resolve file-level imports so cross-file call resolution can use them
    for (const e of edgeRows) {
      const edge: CodeEdge = {
        sourceId: e.source_id,
        targetId: e.target_id,
        type: e.type,
        line: e.line,
      };
      this.rawEdges.push(edge);

      if (edge.type === 'imports') {
        const resolvedFile = this.resolveImportPath(edge.sourceId, edge.targetId);
        if (resolvedFile && resolvedFile !== edge.sourceId) {
          this.fileImportGraph.get(edge.sourceId)?.add(resolvedFile);
          this.pushResolvedEdge({
            sourceId: edge.sourceId,
            targetId: resolvedFile,
            type: 'imports',
            line: edge.line,
          });
        }
      }
    }
  }

  private resolveSymbolEdges(
    nodesBySimpleName: Map<string, CodeNode[]>,
    tablesByName: Map<string, CodeNode[]>,
  ): void {
    const seenResolved = new Set<string>();
    for (const e of this.resolvedEdges) {
      seenResolved.add(`${e.sourceId}|${e.targetId}|${e.type}`);
    }

    const addUniqueEdge = (edge: CodeEdge): void => {
      if (edge.sourceId === edge.targetId) return;
      const key = `${edge.sourceId}|${edge.targetId}|${edge.type}`;
      if (seenResolved.has(key)) return;
      seenResolved.add(key);
      this.pushResolvedEdge(edge);
    };

    for (const edge of this.rawEdges) {
      for (const targetId of this.findEdgeTargets(edge, nodesBySimpleName, tablesByName)) {
        addUniqueEdge({ ...edge, targetId });
      }
    }
  }

  private findEdgeTargets(
    edge: CodeEdge,
    nodesBySimpleName: Map<string, CodeNode[]>,
    tablesByName: Map<string, CodeNode[]>,
  ): string[] {
    if (edge.type === 'imports') return [];
    if (edge.type === 'defines') {
      return this.nodesById.has(edge.sourceId) && this.nodesById.has(edge.targetId) ? [edge.targetId] : [];
    }
    if (edge.type === 'queries' && edge.targetId.startsWith('TABLE:')) {
      const tableName = edge.targetId.slice(6).toLowerCase();
      return (tablesByName.get(tableName) ?? []).map((table) => table.id);
    }
    if (edge.targetId.startsWith('CALL:') || edge.targetId.startsWith('TYPE:')) {
      const target = this.findSymbolTarget(edge, nodesBySimpleName);
      return target ? [target.id] : [];
    }
    return this.nodesById.has(edge.targetId) ? [edge.targetId] : [];
  }

  private findSymbolTarget(edge: CodeEdge, nodesBySimpleName: Map<string, CodeNode[]>): CodeNode | undefined {
    const candidates = nodesBySimpleName.get(edge.targetId.slice(5));
    if (!candidates) return;
    const sourceFile = this.nodesById.get(edge.sourceId)?.filePath ?? edge.sourceId;
    return this.pickBestTarget(sourceFile, candidates, edge.type === 'calls');
  }

  private pushResolvedEdge(edge: CodeEdge): void {
    this.resolvedEdges.push(edge);
    const rev = this.reverseEdges.get(edge.targetId) ?? [];
    rev.push(edge);
    this.reverseEdges.set(edge.targetId, rev);

    const fwd = this.forwardEdges.get(edge.sourceId) ?? [];
    fwd.push(edge);
    this.forwardEdges.set(edge.sourceId, fwd);
  }

  private pickBestTarget(
    sourceFile: string,
    candidates: CodeNode[],
    preferCallable: boolean,
  ): CodeNode | undefined {
    const filtered = preferCallable
      ? candidates.filter((c) => c.type === 'function' || c.type === 'method' || c.type === 'class')
      : candidates;
    const pool = filtered.length > 0 ? filtered : candidates;

    // 1. Same file
    const sameFile = pool.find((c) => c.filePath === sourceFile);
    if (sameFile) return sameFile;

    // 2. Imported file
    const importedFiles = this.fileImportGraph.get(sourceFile);
    if (importedFiles) {
      const imported = pool.find((c) => c.exported && importedFiles.has(c.filePath));
      if (imported) return imported;
    }

    // 3. Single unambiguous exported global match
    const exported = pool.filter((c) => c.exported);
    if (exported.length === 1) return exported[0];

    return undefined;
  }

  private resolveImportPath(sourceFile: string, importSpec: string): string | undefined {
    // Relative TS/JS imports
    if (importSpec.startsWith('.')) {
      const baseDir = path.posix.dirname(sourceFile);
      const joined = path.posix.normalize(path.posix.join(baseDir, importSpec));
      const noExt = joined.replace(/\.(js|jsx|mjs|cjs|ts|tsx)$/, '');
      const candidates = [
        joined,
        noExt + '.ts',
        noExt + '.tsx',
        noExt + '.js',
        noExt + '.jsx',
        noExt + '.mjs',
        noExt + '/index.ts',
        noExt + '/index.tsx',
        noExt + '/index.js',
      ];
      return candidates.find((c) => this.filesSet.has(c));
    }

    // Python dotted module imports (e.g. pkg.mod -> pkg/mod.py)
    if (sourceFile.endsWith('.py')) {
      const rel = importSpec.replace(/\./g, '/');
      const candidates = [`${rel}.py`, `${rel}/__init__.py`];
      const found = candidates.find((c) => this.filesSet.has(c));
      if (found) return found;
      const baseDir = path.posix.dirname(sourceFile);
      const localCandidates = [
        path.posix.normalize(path.posix.join(baseDir, `${rel}.py`)),
        path.posix.normalize(path.posix.join(baseDir, `${rel}/__init__.py`)),
      ];
      return localCandidates.find((c) => this.filesSet.has(c));
    }

    // Go package imports ending with a directory in the repo
    if (sourceFile.endsWith('.go')) {
      const pkg = path.posix.basename(importSpec);
      for (const f of this.filesSet) {
        if (f.endsWith('.go') && path.posix.basename(path.posix.dirname(f)) === pkg) {
          return f;
        }
      }
    }

    return undefined;
  }

  public getAllNodes(): CodeNode[] {
    this.ensureCache();
    return Array.from(this.nodesById.values());
  }

  public getAllFiles(): string[] {
    this.ensureCache();
    return Array.from(this.filesSet).sort();
  }

  public getAllEdges(): CodeEdge[] {
    this.ensureCache();
    return this.resolvedEdges;
  }

  public getNode(id: string): CodeNode | undefined {
    this.ensureCache();
    return this.nodesById.get(id);
  }

  public getNodesInFile(relFilePath: string): CodeNode[] {
    this.ensureCache();
    const norm = toPosix(relFilePath);
    return Array.from(this.nodesById.values()).filter((n) => n.filePath === norm);
  }

  public getStats(): GraphStats {
    this.ensureCache();
    const byLanguage: Record<string, number> = {};
    for (const f of this.filesSet) {
      const lang = detectLanguage(f);
      byLanguage[lang] = (byLanguage[lang] ?? 0) + 1;
    }

    const bySymbolType: Record<string, number> = {};
    let highComplexityCount = 0;
    for (const n of this.nodesById.values()) {
      bySymbolType[n.type] = (bySymbolType[n.type] ?? 0) + 1;
      if (n.complexity > this.config.complexityThreshold) highComplexityCount++;
    }

    return {
      totalFiles: this.filesSet.size,
      totalNodes: this.nodesById.size,
      totalEdges: this.resolvedEdges.length,
      deadNodesCount: this.detectDeadCode().length,
      highComplexityCount,
      cyclesCount: this.detectCircularDependencies().length,
      byLanguage,
      bySymbolType,
    };
  }

  /**
   * Computes reverse-dependency blast radius starting from a symbol id, symbol name, or file path.
   */
  public analyzeBlastRadius(targetQuery: string, maxDepth = 5): BlastRadiusResult {
    this.ensureCache();

    const { id: startId, name: targetSymbol, filePath } = this.resolveBlastTarget(targetQuery);
    if (!filePath) {
      return {
        targetId: startId,
        targetSymbol,
        filePath,
        affectedSymbols: [],
        affectedFiles: [],
        totalImpactCount: 0,
        riskLevel: 'LOW',
      };
    }

    const visited = new Set<string>([startId]);
    const queue: { id: string; distance: number; path: string[]; edgeTypes: EdgeType[] }[] = [
      { id: startId, distance: 0, path: [startId], edgeTypes: [] },
    ];

    const affectedSymbols: BlastRadiusImpact[] = [];
    const affectedFilesSet = new Set<string>();

    const startingImporters = filePath === startId
      ? []
      : (this.reverseEdges.get(filePath) ?? []).filter((edge) => edge.type === 'imports');
    for (let i = 0; i < queue.length; i++) {
      const current = queue[i];
      if (current.distance >= maxDepth) continue;

      const incoming = this.reverseEdges.get(current.id) ?? [];
      const edges = i === 0 ? [...incoming, ...startingImporters] : incoming;
      for (const edge of edges) {
        if (visited.has(edge.sourceId)) continue;
        visited.add(edge.sourceId);
        const next = {
          id: edge.sourceId,
          distance: current.distance + 1,
          path: [...current.path, edge.sourceId],
          edgeTypes: [...current.edgeTypes, edge.type],
        };
        queue.push(next);

        const node = this.getImpactNode(next.id);
        if (!node) continue;
        affectedSymbols.push({ node, distance: next.distance, path: next.path, edgeTypes: next.edgeTypes });
        affectedFilesSet.add(node.filePath);
      }
    }

    affectedFilesSet.delete(filePath);
    const totalImpactCount = affectedSymbols.length;

    return {
      targetId: startId,
      targetSymbol,
      filePath,
      affectedSymbols: affectedSymbols.sort((a, b) => a.distance - b.distance),
      affectedFiles: Array.from(affectedFilesSet).sort(),
      totalImpactCount,
      riskLevel: blastRiskLevel(totalImpactCount),
    };
  }

  private resolveBlastTarget(query: string): Pick<CodeNode, 'id' | 'name' | 'filePath'> {
    const exact = this.nodesById.get(query);
    if (exact) return exact;
    const relativePath = toPosix(query);
    if (this.filesSet.has(relativePath)) {
      return { id: relativePath, name: relativePath, filePath: relativePath };
    }

    const normalized = relativePath.toLowerCase();
    const named = Array.from(this.nodesById.values()).find(
      (node) => node.name.toLowerCase() === normalized || node.id.toLowerCase().endsWith(`:${normalized}`),
    );
    return named ?? this.searchSymbols(query, 1)[0]?.node ?? { id: query, name: query, filePath: '' };
  }

  private getImpactNode(id: string): BlastRadiusImpact['node'] | undefined {
    const node = this.nodesById.get(id);
    if (node) return node;
    if (!this.filesSet.has(id)) return;
    return {
      id,
      filePath: id,
      name: path.posix.basename(id),
      type: 'file',
      startLine: 1,
      endLine: 1,
      exported: true,
      complexity: 1,
    };
  }

  /**
   * Detects likely unreferenced symbols (excludes tests, endpoints, tables, entrypoints, and barrel exports).
   */
  public detectDeadCode(): CodeNode[] {
    this.ensureCache();
    return Array.from(this.nodesById.values())
      .filter((node) => this.isDeadCodeCandidate(node))
      .sort((a, b) => a.filePath.localeCompare(b.filePath) || a.startLine - b.startLine);
  }

  private isDeadCodeCandidate(node: CodeNode): boolean {
    if (isTestFile(node.filePath) || DEAD_CODE_EXEMPT_TYPES.has(node.type)) return false;
    const simpleName = node.name.split('.').at(-1)!;
    if (ENTRYPOINT_NAMES.has(simpleName) || simpleName.startsWith('test_') || simpleName.startsWith('Test')) {
      return false;
    }

    const incoming = this.reverseEdges.get(node.id) ?? [];
    if (incoming.some((edge) => edge.type !== 'defines')) return false;
    if (node.type === 'method') {
      const owner = incoming.find((edge) => edge.type === 'defines');
      if (owner && this.reverseEdges.get(owner.sourceId)?.length) return false;
    }

    return !node.exported || !this.isPublicExport(node.filePath);
  }

  private isPublicExport(filePath: string): boolean {
    const base = path.posix.basename(filePath);
    if (base.startsWith('index.') || base === 'cli.ts' || base === 'cli.js') return true;
    return this.reverseEdges.get(filePath)?.some((edge) => edge.type === 'imports') ?? false;
  }

  /**
   * Tarjan's strongly connected components algorithm to find circular file dependencies.
   */
  public detectCircularDependencies(): string[][] {
    this.ensureCache();
    let index = 0;
    const indices = new Map<string, number>();
    const lowlink = new Map<string, number>();
    const onStack = new Set<string>();
    const stack: string[] = [];
    const cycles: string[][] = [];

    const strongConnect = (v: string): void => {
      indices.set(v, index);
      lowlink.set(v, index);
      index++;
      stack.push(v);
      onStack.add(v);

      for (const w of this.fileImportGraph.get(v) ?? []) {
        if (!indices.has(w)) {
          strongConnect(w);
          lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
        } else if (onStack.has(w)) {
          lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
        }
      }

      if (lowlink.get(v) === indices.get(v)) {
        const component: string[] = [];
        let w: string;
        do {
          w = stack.pop()!;
          onStack.delete(w);
          component.push(w);
        } while (w !== v);
        if (component.length > 1) {
          cycles.push(component.sort());
        }
      }
    };

    for (const f of Array.from(this.filesSet).sort()) {
      if (!indices.has(f)) strongConnect(f);
    }

    return cycles;
  }

  public getArchitectureHealth(): ArchitectureHealth {
    this.ensureCache();
    const deadCode = this.detectDeadCode();
    const circularDependencies = this.detectCircularDependencies();
    const complexityHotspots = Array.from(this.nodesById.values())
      .filter((n) => n.complexity > this.config.complexityThreshold && !isTestFile(n.filePath))
      .sort((a, b) => b.complexity - a.complexity)
      .slice(0, 25);

    const symbolCountByFile = new Map<string, number>();
    for (const n of this.nodesById.values()) {
      symbolCountByFile.set(n.filePath, (symbolCountByFile.get(n.filePath) ?? 0) + 1);
    }

    const godModules = Array.from(this.filesSet)
      .map((filePath) => {
        const fanOut = this.fileImportGraph.get(filePath)?.size ?? 0;
        const fanIn = (this.reverseEdges.get(filePath) ?? []).filter((e) => e.type === 'imports').length;
        const symbols = symbolCountByFile.get(filePath) ?? 0;
        return { filePath, fanIn, fanOut, symbols };
      })
      .filter((m) => m.fanIn + m.fanOut >= 4 || m.symbols >= 10)
      .sort((a, b) => b.fanIn + b.fanOut + b.symbols - (a.fanIn + a.fanOut + a.symbols))
      .slice(0, 15);

    return {
      stats: this.getStats(),
      deadCode,
      circularDependencies,
      complexityHotspots,
      godModules,
    };
  }

  /**
   * BM25-inspired ranked search across symbol names, file paths, types, and docstrings.
   */
  public searchSymbols(query: string, limit = 20): SearchHit[] {
    this.ensureCache();
    const tokens = query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((t) => t.length > 0);
    if (tokens.length === 0) return [];

    const nodes = Array.from(this.nodesById.values());
    const documents = nodes.map((node) => (
      `${node.name} ${node.filePath} ${node.type} ${node.docstring ?? ''}`.toLowerCase()
    ));
    const terms = tokens.map((token) => {
      const frequency = documents.filter((document) => document.includes(token)).length;
      const weight = Math.log(1 + (nodes.length - frequency + 0.5) / (frequency + 0.5));
      return { token, weight };
    });

    const hits: SearchHit[] = [];
    for (const node of nodes) {
      const hit = scoreSymbol(node, terms);
      if (hit) hits.push(hit);
    }
    return hits.sort((a, b) => b.score - a.score).slice(0, limit);
  }

  /**
   * Generates a Mermaid flowchart for the repository module graph or focused around a file/symbol.
   */
  public generateMermaidDiagram(focus?: string, maxNodes = 40): string {
    this.ensureCache();
    return focus ? this.generateFocusedDiagram(focus, maxNodes) : this.generateModuleDiagram(maxNodes);
  }

  private generateFocusedDiagram(focus: string, maxNodes: number): string {
    const lines: string[] = ['flowchart LR'];
    const blast = this.analyzeBlastRadius(focus, 3);
    const nodeIds = new Set<string>([blast.targetId]);
    for (const a of blast.affectedSymbols.slice(0, maxNodes - 1)) {
      nodeIds.add(a.node.id);
    }

    const idMap = new Map<string, string>();
    let idx = 0;
    for (const id of nodeIds) {
      const safeId = `n${idx++}`;
      idMap.set(id, safeId);
      const node = this.nodesById.get(id);
      const label = escapeMermaidLabel(node ? `${node.name} (${path.posix.basename(node.filePath)})` : id);
      lines.push(`  ${safeId}["${label}"]`);
    }

    for (const a of blast.affectedSymbols) {
      if (a.path.length < 2) continue;
      const fromId = idMap.get(a.path[a.path.length - 1]);
      const toId = idMap.get(a.path[a.path.length - 2]);
      const edgeLabel = a.edgeTypes[a.edgeTypes.length - 1] ?? 'uses';
      if (fromId && toId) {
        lines.push(`  ${fromId} -->|${edgeLabel}| ${toId}`);
      }
    }

    return lines.join('\n');
  }

  private generateModuleDiagram(maxNodes: number): string {
    const lines: string[] = ['flowchart LR'];
    // Module-level import diagram
    const files = Array.from(this.filesSet).sort().slice(0, maxNodes);
    const allowed = new Set(files);
    const idMap = new Map<string, string>();
    files.forEach((f, idx) => {
      const safeId = `m${idx}`;
      idMap.set(f, safeId);
      lines.push(`  ${safeId}["${escapeMermaidLabel(f)}"]`);
    });

    for (const f of files) {
      const src = idMap.get(f)!;
      for (const target of this.fileImportGraph.get(f) ?? []) {
        if (!allowed.has(target)) continue;
        const dst = idMap.get(target)!;
        lines.push(`  ${src} --> ${dst}`);
      }
    }

    return lines.join('\n');
  }

  /**
   * Serializes graph data for the interactive Web Dashboard.
   */
  public exportVisualizationData(maxNodes = 200): {
    nodes: (CodeNode & { fanIn: number; fanOut: number; dead: boolean })[];
    edges: CodeEdge[];
    fileGraph: { files: string[]; links: { source: string; target: string }[] };
  } {
    this.ensureCache();
    const deadSet = new Set(this.detectDeadCode().map((d) => d.id));
    const allNodes = Array.from(this.nodesById.values())
      .map((n) => ({
        ...n,
        fanIn: (this.reverseEdges.get(n.id) ?? []).length,
        fanOut: (this.forwardEdges.get(n.id) ?? []).length,
        dead: deadSet.has(n.id),
      }))
      .sort((a, b) => b.fanIn + b.fanOut + b.complexity - (a.fanIn + a.fanOut + a.complexity))
      .slice(0, maxNodes);

    const includedIds = new Set(allNodes.map((n) => n.id));
    const edges = this.resolvedEdges.filter(
      (e) => includedIds.has(e.sourceId) && includedIds.has(e.targetId),
    );

    const files = Array.from(this.filesSet).sort();
    const links: { source: string; target: string }[] = [];
    for (const f of files) {
      for (const t of this.fileImportGraph.get(f) ?? []) {
        links.push({ source: f, target: t });
      }
    }

    return { nodes: allNodes, edges, fileGraph: { files, links } };
  }
}


function blastRiskLevel(count: number): BlastRadiusResult['riskLevel'] {
  if (count >= 12) return 'CRITICAL';
  if (count >= 6) return 'HIGH';
  return count >= 2 ? 'MEDIUM' : 'LOW';
}

function scoreSymbol(node: CodeNode, terms: { token: string; weight: number }[]): SearchHit | undefined {
  const name = node.name.toLowerCase();
  const file = node.filePath.toLowerCase();
  const doc = (node.docstring ?? '').toLowerCase();
  const matchedOn = new Set<string>();
  let score = 0;

  for (const { token, weight } of terms) {
    if (name === token || name.endsWith(`.${token}`)) {
      score += 8 * weight;
      matchedOn.add('name');
    } else if (name.includes(token)) {
      score += 4 * weight;
      matchedOn.add('name');
    }
    if (file.includes(token)) {
      score += 1.5 * weight;
      matchedOn.add('file');
    }
    if (node.type.toLowerCase() === token) {
      score += 1.5 * weight;
      matchedOn.add('type');
    }
    if (doc.includes(token)) {
      score += weight;
      matchedOn.add('doc');
    }
  }

  if (score === 0) return;
  if (node.exported) score *= 1.1;
  return { node, score: Number(score.toFixed(2)), matchedOn: Array.from(matchedOn) };
}
