import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpServer } from '../mcp/server.js';
import { startDashboardServer } from '../server/dashboard.js';

function createFixtureRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-int-'));
  fs.writeFileSync(path.join(dir, 'util.ts'), 'export function add(a: number, b: number) { return a + b; }\n');
  fs.writeFileSync(
    path.join(dir, 'main.ts'),
    'import { add } from "./util.js";\nexport function run() { return add(1, 2); }\n',
  );
  return dir;
}

describe('Dashboard HTTP API & MCP Server integration', () => {
  it('serves dashboard HTML and REST API endpoints', async () => {
    const repo = createFixtureRepo();
    const { server, url } = await startDashboardServer({ rootDir: repo, port: 0, host: '127.0.0.1' });

    try {
      const htmlRes = await fetch(url + '/');
      assert.equal(htmlRes.status, 200);
      assert.ok((htmlRes.headers.get('content-security-policy') ?? '').includes("default-src 'self'"));
      const html = await htmlRes.text();
      assert.ok(html.includes('CodeSentinel'));

      const health = (await (await fetch(url + '/api/health')).json()) as { stats: { totalFiles: number } };
      assert.equal(health.stats.totalFiles, 2);

      const graphData = (await (await fetch(url + '/api/graph')).json()) as { nodes: unknown[]; edges: unknown[] };
      assert.ok(graphData.nodes.length >= 2);

      const searchData = (await (await fetch(url + '/api/search?q=add')).json()) as {
        hits: { node: { name: string } }[];
      };
      assert.equal(searchData.hits[0]?.node.name, 'add');

      const badBlast = await fetch(url + '/api/blast');
      assert.equal(badBlast.status, 400);

      const blastData = (await (await fetch(url + '/api/blast?target=add')).json()) as { totalImpactCount: number };
      assert.ok(blastData.totalImpactCount >= 1);

      const reviewData = (await (await fetch(url + '/api/review')).json()) as { overallScore: number };
      assert.equal(reviewData.overallScore, 100);

      const rescan = await fetch(url + '/api/rescan', { method: 'POST', headers: { Origin: url } });
      assert.equal(rescan.status, 200);

      const missing = await fetch(url + '/api/nope');
      assert.equal(missing.status, 404);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('exposes MCP tools and blocks path traversal', async () => {
    const repo = createFixtureRepo();
    const mcp = createMcpServer(repo);
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([mcp.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const list = await client.listTools();
      const toolNames = list.tools.map((t) => t.name);
      assert.ok(toolNames.includes('index_repo'));
      assert.ok(toolNames.includes('search_symbols'));
      assert.ok(toolNames.includes('get_blast_radius'));
      assert.ok(toolNames.includes('get_architecture_health'));
      assert.ok(toolNames.includes('get_mermaid_diagram'));
      assert.ok(toolNames.includes('review_code'));
      assert.ok(toolNames.includes('get_diff_context'));

      const searchRes = await client.callTool({ name: 'search_symbols', arguments: { query: 'add' } });
      assert.ok(JSON.stringify(searchRes).includes('add'));

      const escapeRes = await client.callTool({ name: 'index_repo', arguments: { path: '../../etc' } });
      assert.equal(escapeRes.isError, true);
    } finally {
      await Promise.all([client.close(), mcp.close()]);
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
