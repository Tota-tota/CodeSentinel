import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import { CodeGraph } from './core/graph.js';
import {
  HybridReviewer,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
  hasFailingFinding,
} from './core/reviewer.js';
import type { FindingCategory, Severity } from './core/types.js';
import { startMcpServer } from './mcp/server.js';
import { startDashboardServer } from './server/dashboard.js';

const HELP_TEXT = `CodeSentinel — Local Codebase Knowledge Graph, MCP Server & Hybrid SAST/LLM Reviewer

Usage:
  codesentinel <command> [args] [options]

Commands:
  index [path]               Incrementally index repository into .codesentinel/graph.db [--force]
  search <query> [path]      Ranked search across symbols [--limit 15]
  blast <target> [path]      Reverse-dependency blast radius for a symbol or file [--depth 5]
  health [path]              Architecture health: dead code, cycles, complexity, god modules [--json]
  diagram [path]             Generate Mermaid dependency diagram [--focus <sym|file>] [--out <file>]
  review [path]              Hybrid SAST + graph review
                               --staged                 Review only staged git changes
                               --diff <base...head>     Review a git ref range
                               --format <fmt>           text | json | markdown | sarif (default: text)
                               --llm                    Enable optional LLM review (OPENAI/GEMINI/ANTHROPIC key)
                               --fail-on <sev>          Exit 1 on any finding at or above this severity
                               --fail-on-security <sev> Exit 1 on security findings at or above this severity
                               --fail-on-quality <sev>  Exit 1 on code-quality findings at or above this severity
                                                        Use INFO, WARNING, ERROR, or CRITICAL
                               --out <file>             Write output to file
  mcp [path]                 Run stdio MCP server for AI coding agents
  serve [path]               Start interactive Web Dashboard [--port 4321] [--host 127.0.0.1] [--in-memory]
  help                       Show this help text
`;

function parseFailOn(val?: string, flag = '--fail-on'): Severity | undefined {
  if (!val) return undefined;
  const up = val.toUpperCase();
  if (up === 'INFO' || up === 'WARNING' || up === 'ERROR' || up === 'CRITICAL') return up;
  throw new Error(`Invalid ${flag} value '${val}'. Expected INFO, WARNING, ERROR, or CRITICAL.`);
}

function parseCliArgs() {
  return parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    options: {
      force: { type: 'boolean', default: false },
      'in-memory': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      staged: { type: 'boolean', default: false },
      llm: { type: 'boolean', default: false },
      diff: { type: 'string' },
      format: { type: 'string', default: 'text' },
      'fail-on': { type: 'string' },
      'fail-on-security': { type: 'string' },
      'fail-on-quality': { type: 'string' },
      out: { type: 'string' },
      focus: { type: 'string' },
      limit: { type: 'string' },
      depth: { type: 'string' },
      port: { type: 'string' },
      host: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
}

type CliOptions = ReturnType<typeof parseCliArgs>['values'];

function indexCommand(positionals: string[], values: CliOptions): void {
  const repoDir = path.resolve(positionals[1] ?? '.');
  const graph = new CodeGraph(repoDir);
  try {
    const summary = graph.indexRepository(values.force);
    if (values.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(
        `Indexed ${summary.rootDir}\n` +
          `  Files: ${summary.totalFiles} (${summary.indexedFiles} updated, ${summary.skippedFiles} skipped, ${summary.removedFiles} removed)\n` +
          `  Symbols: ${summary.totalNodes} | Edges: ${summary.totalEdges} | Time: ${summary.durationMs}ms`,
      );
    }
  } finally {
    graph.close();
  }
}

function searchCommand(positionals: string[], values: CliOptions): void {
  const query = positionals[1];
  if (!query) throw new Error('Usage: codesentinel search <query> [path]');
  const repoDir = path.resolve(positionals[2] ?? '.');
  const limit = Number(values.limit) || 15;
  const graph = new CodeGraph(repoDir);
  try {
    graph.indexRepository();
    const hits = graph.searchSymbols(query, limit);
    if (values.json) {
      console.log(JSON.stringify(hits, null, 2));
    } else if (hits.length === 0) {
      console.log(`No symbols matched "${query}".`);
    } else {
      for (const h of hits) {
        console.log(
          `[${h.score.toFixed(1)}] ${h.node.name} (${h.node.type}) — ${h.node.filePath}:${h.node.startLine}`,
        );
      }
    }
  } finally {
    graph.close();
  }
}

function blastCommand(positionals: string[], values: CliOptions): void {
  const target = positionals[1];
  if (!target) throw new Error('Usage: codesentinel blast <symbol|file> [path]');
  const repoDir = path.resolve(positionals[2] ?? '.');
  const depth = Number(values.depth) || 5;
  const graph = new CodeGraph(repoDir);
  try {
    graph.indexRepository();
    const result = graph.analyzeBlastRadius(target, depth);
    if (values.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `Blast Radius: ${result.targetSymbol} (${result.filePath || 'unresolved'})\n` +
          `  Risk: ${result.riskLevel} | Impacted symbols: ${result.totalImpactCount} | Affected files: ${result.affectedFiles.length}`,
      );
      for (const a of result.affectedSymbols.slice(0, 30)) {
        console.log(
          `  [d=${a.distance}] ${a.node.name} (${a.node.filePath}:${a.node.startLine}) via ${a.edgeTypes[a.edgeTypes.length - 1] ?? 'ref'}`,
        );
      }
    }
  } finally {
    graph.close();
  }
}

function healthCommand(positionals: string[], values: CliOptions): void {
  const repoDir = path.resolve(positionals[1] ?? '.');
  const graph = new CodeGraph(repoDir);
  try {
    graph.indexRepository();
    const health = graph.getArchitectureHealth();
    if (values.json) {
      console.log(JSON.stringify(health, null, 2));
    } else {
      const s = health.stats;
      console.log(
        `Architecture Health (${repoDir})\n` +
          `  Files: ${s.totalFiles} | Symbols: ${s.totalNodes} | Edges: ${s.totalEdges}\n` +
          `  Dead candidates: ${s.deadNodesCount} | Cycles: ${s.cyclesCount} | High complexity: ${s.highComplexityCount}`,
      );
      if (health.circularDependencies.length > 0) {
        console.log('\nCircular Dependencies:');
        for (const c of health.circularDependencies) console.log(`  - ${c.join(' <-> ')}`);
      }
      if (health.complexityHotspots.length > 0) {
        console.log('\nComplexity Hotspots:');
        for (const n of health.complexityHotspots.slice(0, 10)) {
          console.log(`  - ${n.name} (complexity ${n.complexity}) — ${n.filePath}:${n.startLine}`);
        }
      }
      if (health.deadCode.length > 0) {
        console.log('\nDead-Code Candidates (first 15):');
        for (const n of health.deadCode.slice(0, 15)) {
          console.log(`  - ${n.name} [${n.type}] — ${n.filePath}:${n.startLine}`);
        }
      }
    }
  } finally {
    graph.close();
  }
}

function diagramCommand(positionals: string[], values: CliOptions): void {
  const repoDir = path.resolve(positionals[1] ?? '.');
  const graph = new CodeGraph(repoDir);
  try {
    graph.indexRepository();
    const mermaid = graph.generateMermaidDiagram(values.focus);
    if (values.out) {
      fs.writeFileSync(path.resolve(values.out), mermaid + '\n', 'utf-8');
      console.log(`Wrote Mermaid diagram to ${values.out}`);
    } else {
      console.log(mermaid);
    }
  } finally {
    graph.close();
  }
}

async function reviewCommand(positionals: string[], values: CliOptions): Promise<void> {
  const repoDir = path.resolve(positionals[1] ?? '.');
  const mode = values.staged ? 'staged' : values.diff ? 'diff' : 'full';
  const format = (values.format ?? 'text').toLowerCase();
  const gates: { threshold?: Severity; category?: FindingCategory }[] = [
    { threshold: parseFailOn(values['fail-on']) },
    { threshold: parseFailOn(values['fail-on-security'], '--fail-on-security'), category: 'security' },
    { threshold: parseFailOn(values['fail-on-quality'], '--fail-on-quality'), category: 'quality' },
  ];

  const reviewer = new HybridReviewer();
  const report = await reviewer.review(repoDir, {
    mode,
    diffRef: values.diff,
    useLLM: values.llm,
  });

  let output: string;
  if (format === 'json') output = JSON.stringify(report, null, 2);
  else if (format === 'markdown' || format === 'md') output = formatMarkdownReport(report);
  else if (format === 'sarif') output = formatSarifReport(report);
  else output = formatTextReport(report);

  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(path.resolve(values.out), output + '\n', 'utf-8');
    console.log(`Wrote ${format} report to ${values.out} (Score: ${report.overallScore}/100, Grade ${report.grade})`);
  } else {
    console.log(output);
  }

  if (gates.some(({ threshold, category }) => hasFailingFinding(report.findings, threshold, category))) {
    process.exitCode = 1;
  }
}

async function mcpCommand(positionals: string[]): Promise<void> {
  const repoDir = path.resolve(positionals[1] ?? '.');
  await startMcpServer(repoDir);
}

async function serveCommand(positionals: string[], values: CliOptions): Promise<void> {
  const repoDir = path.resolve(positionals[1] ?? '.');
  const port = Number(values.port) || 4321;
  const host = values.host ?? '127.0.0.1';
  const { server, url } = await startDashboardServer({
    rootDir: repoDir,
    port,
    host,
    inMemory: values['in-memory'],
  });
  console.log(`CodeSentinel dashboard running at ${url} (repo: ${repoDir})`);
  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const commands = new Map<string, (positionals: string[], values: CliOptions) => void | Promise<void>>([
  ['index', indexCommand],
  ['search', searchCommand],
  ['blast', blastCommand],
  ['health', healthCommand],
  ['diagram', diagramCommand],
  ['review', reviewCommand],
  ['mcp', mcpCommand],
  ['serve', serveCommand],
]);

async function main(): Promise<void> {
  const { values, positionals } = parseCliArgs();
  const command = positionals[0] ?? 'help';
  if (values.help || command === 'help') {
    process.stdout.write(HELP_TEXT);
    return;
  }

  const handler = commands.get(command);
  if (!handler) throw new Error(`Unknown command "${command}". Run "codesentinel help" for usage.`);
  await handler(positionals, values);
}

main().catch((err) => {
  console.error(`Error: ${(err as Error).message}`);
  process.exit(1);
});
