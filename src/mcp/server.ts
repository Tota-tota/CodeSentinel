import * as path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { getRefDiff, isGitRepository, readStagedRepository } from '../core/git.js';
import { CodeGraph } from '../core/graph.js';
import { HybridReviewer } from '../core/reviewer.js';
import { resolveSafePath } from '../core/utils.js';

function textResult(data: unknown) {
  return {
    content: [{ type: 'text' as const, text: typeof data === 'string' ? data : JSON.stringify(data, null, 2) }],
  };
}

function errorResult(message: string) {
  return {
    isError: true,
    content: [{ type: 'text' as const, text: message }],
  };
}

export function createMcpServer(defaultRootDir: string): McpServer {
  const lockedRoot = path.resolve(defaultRootDir);
  const server = new McpServer({
    name: 'code-sentinel',
    version: '1.1.2',
  });

  const resolveRepo = (requested?: string): string =>
    requested ? resolveSafePath(lockedRoot, requested) : lockedRoot;

  server.tool(
    'index_repo',
    'Incrementally index repository source files into the local SQLite knowledge graph.',
    {
      path: z.string().optional().describe('Subdirectory relative to server root.'),
      force: z.boolean().optional().describe('Force re-indexing even if files are unchanged.'),
    },
    async ({ path: subPath, force }) => {
      try {
        const repoDir = resolveRepo(subPath);
        const graph = new CodeGraph(repoDir);
        try {
          return textResult(graph.indexRepository(!!force));
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'search_symbols',
    'Ranked BM25-style search across functions, classes, methods, endpoints, interfaces, and SQL tables.',
    {
      query: z.string().min(1).describe('Symbol or concept search query.'),
      limit: z.number().int().min(1).max(100).optional().describe('Maximum number of hits (default 15).'),
    },
    async ({ query, limit }) => {
      try {
        const graph = new CodeGraph(lockedRoot);
        try {
          graph.indexRepository();
          return textResult(graph.searchSymbols(query, limit ?? 15));
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'get_blast_radius',
    'Compute reverse-dependency impact (callers, importers, dependents) for a symbol or file.',
    {
      target: z.string().min(1).describe('Symbol name, node id, or relative file path.'),
      maxDepth: z.number().int().min(1).max(10).optional().describe('BFS depth limit (default 5).'),
    },
    async ({ target, maxDepth }) => {
      try {
        const graph = new CodeGraph(lockedRoot);
        try {
          graph.indexRepository();
          return textResult(graph.analyzeBlastRadius(target, maxDepth ?? 5));
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'get_architecture_health',
    'Return repository graph stats, dead-code candidates, circular dependencies, complexity hotspots, and god modules.',
    {},
    async () => {
      try {
        const graph = new CodeGraph(lockedRoot);
        try {
          graph.indexRepository();
          return textResult(graph.getArchitectureHealth());
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'get_mermaid_diagram',
    'Generate a Mermaid flowchart for module dependencies or focused around a specific symbol/file.',
    {
      focus: z.string().optional().describe('Optional symbol or relative file path to focus on.'),
      maxNodes: z.number().int().min(2).max(100).optional().describe('Maximum nodes in diagram (default 40).'),
    },
    async ({ focus, maxNodes }) => {
      try {
        const graph = new CodeGraph(lockedRoot);
        try {
          graph.indexRepository();
          return textResult(graph.generateMermaidDiagram(focus, maxNodes ?? 40));
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'review_code',
    'Run deterministic SAST + graph blast-radius code review on the repo or git diff (optional LLM enrichment).',
    {
      mode: z.enum(['full', 'staged', 'diff']).optional().describe('Review mode (default full).'),
      diffRef: z.string().optional().describe('Git ref range when mode=diff (e.g. main...HEAD).'),
      useLLM: z.boolean().optional().describe('Use configured LLM API key for hybrid suggestions.'),
    },
    async ({ mode, diffRef, useLLM }) => {
      try {
        const reviewer = new HybridReviewer();
        const report = await reviewer.review(lockedRoot, {
          mode: mode ?? 'full',
          diffRef,
          useLLM: !!useLLM,
        });
        return textResult(report);
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  server.tool(
    'get_diff_context',
    'Return compact token-efficient symbol and blast-radius context for currently changed git files.',
    {
      mode: z.enum(['staged', 'diff']).optional().describe('staged (default) or diff.'),
      diffRef: z.string().optional().describe('Git ref range when mode=diff.'),
    },
    async ({ mode, diffRef }) => {
      try {
        if (!isGitRepository(lockedRoot)) {
          return errorResult(`Not a git repository: ${lockedRoot}`);
        }
        const staged = (mode ?? 'staged') === 'staged' ? readStagedRepository(lockedRoot) : undefined;
        const diffs = staged?.diffFiles ?? getRefDiff(lockedRoot, diffRef ?? 'HEAD~1...HEAD');
        const graph = staged ? new CodeGraph(lockedRoot, ':memory:', staged.config) : new CodeGraph(lockedRoot);
        try {
          if (staged) graph.indexSnapshot(staged.sources);
          else graph.indexRepository();
          const changed = diffs.map((d) => {
            const addedSet = new Set(d.addedLines);
            const touchedSymbols = graph
              .getNodesInFile(d.filePath)
              .filter((n) => {
                for (let ln = n.startLine; ln <= n.endLine; ln++) {
                  if (addedSet.has(ln)) return true;
                }
                return false;
              })
              .map((n) => ({ id: n.id, name: n.name, type: n.type, lines: [n.startLine, n.endLine] }));

            const blast = graph.analyzeBlastRadius(d.filePath, 2);
            return {
              filePath: d.filePath,
              status: d.status,
              addedLinesCount: d.addedLines.length,
              touchedSymbols,
              blastRisk: blast.riskLevel,
              affectedFiles: blast.affectedFiles,
            };
          });
          return textResult({ files: changed });
        } finally {
          graph.close();
        }
      } catch (err) {
        return errorResult((err as Error).message);
      }
    },
  );

  return server;
}

export async function startMcpServer(rootDir: string): Promise<void> {
  const server = createMcpServer(rootDir);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
