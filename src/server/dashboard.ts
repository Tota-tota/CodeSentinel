import * as http from 'node:http';
import * as path from 'node:path';
import { CodeGraph } from '../core/graph.js';
import { HybridReviewer } from '../core/reviewer.js';

export interface DashboardServerOptions {
  rootDir: string;
  port?: number;
  host?: string;
  inMemory?: boolean;
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

export function createDashboardServer(options: DashboardServerOptions): http.Server {
  const rootDir = path.resolve(options.rootDir);
  const graph = new CodeGraph(rootDir, options.inMemory ? ':memory:' : undefined);
  const reviewer = new HybridReviewer();
  graph.indexRepository();

  let cachedReviewPromise: Promise<Awaited<ReturnType<HybridReviewer['review']>>> | null = null;
  const getReview = (force = false) => {
    if (!cachedReviewPromise || force) {
      cachedReviewPromise = reviewer.review(rootDir, { mode: 'full', graph }).catch((error) => {
        cachedReviewPromise = null;
        throw error;
      });
    }
    return cachedReviewPromise;
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = reqUrl.pathname;

    try {
      if (req.method === 'GET' && pathname === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy':
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:",
        });
        res.end(DASHBOARD_HTML);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, graph.getArchitectureHealth());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/graph') {
        const maxNodes = Math.min(Math.max(Number(reqUrl.searchParams.get('maxNodes')) || 180, 10), 400);
        sendJson(res, 200, graph.exportVisualizationData(maxNodes));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/search') {
        const q = reqUrl.searchParams.get('q') ?? '';
        const limit = Math.min(Math.max(Number(reqUrl.searchParams.get('limit')) || 25, 1), 100);
        sendJson(res, 200, { query: q, hits: graph.searchSymbols(q, limit) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/blast') {
        const target = reqUrl.searchParams.get('target') ?? '';
        if (!target) {
          sendJson(res, 400, { error: 'Missing required query parameter: target' });
          return;
        }
        const depth = Math.min(Math.max(Number(reqUrl.searchParams.get('depth')) || 4, 1), 8);
        sendJson(res, 200, graph.analyzeBlastRadius(target, depth));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/diagram') {
        const focus = reqUrl.searchParams.get('focus') || undefined;
        sendJson(res, 200, { mermaid: graph.generateMermaidDiagram(focus, 40) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/review') {
        const report = await getReview(false);
        sendJson(res, 200, report);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/rescan') {
        const origin = req.headers.origin;
        const sameOrigin = origin === undefined || origin === `http://${req.headers.host}`;
        if (!sameOrigin || req.headers['sec-fetch-site'] === 'cross-site') {
          sendJson(res, 403, { error: 'Re-scan requires a same-origin request' });
          return;
        }
        const summary = graph.indexRepository(true);
        const review = await getReview(true);
        sendJson(res, 200, { index: summary, review });
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      sendJson(res, 500, { error: (err as Error).message || 'Internal server error' });
    }
  });

  server.on('close', () => {
    graph.close();
  });

  return server;
}

export async function startDashboardServer(options: DashboardServerOptions): Promise<{
  server: http.Server;
  url: string;
}> {
  const port = options.port ?? 4321;
  const host = options.host ?? '127.0.0.1';
  const server = createDashboardServer(options);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return { server, url: `http://${host}:${actualPort}` };
}

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CodeSentinel — Knowledge Graph & Review Dashboard</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #111827;
    --panel-2: #161f31;
    --border: #243047;
    --text: #e5ecf6;
    --muted: #8ea0b8;
    --accent: #38bdf8;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #f87171;
    --crit: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); }
  header {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
    padding: 14px 22px; background: var(--panel); border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 17px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 12px var(--accent); }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; }
  button {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    padding: 7px 14px; border-radius: 8px; cursor: pointer; font-size: 13px;
  }
  button:hover { border-color: var(--accent); }
  button.active { background: rgba(56,189,248,0.16); border-color: var(--accent); color: var(--accent); }
  button.primary { background: #0284c7; border-color: #0284c7; color: #fff; font-weight: 600; }
  main { padding: 18px 22px; max-width: 1500px; margin: 0 auto; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 160px), 1fr)); gap: 12px; margin-bottom: 16px; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .card .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .card .value { font-size: 24px; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
  .grid-2 { display: grid; grid-template-columns: 1fr 340px; gap: 16px; }
  @media (max-width: 980px) { .grid-2 { grid-template-columns: 1fr; } }
  #graphWrap { position: relative; height: 560px; background: #080c14; border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
  canvas { width: 100%; height: 100%; display: block; cursor: grab; }
  .legend {
    position: absolute; bottom: 10px; left: 10px; right: 10px; width: fit-content; display: flex; gap: 10px; flex-wrap: wrap;
    background: rgba(17,24,39,0.88); padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); font-size: 11px; color: var(--muted);
  }
  .legend span { display: inline-flex; align-items: center; gap: 5px; }
  .sw { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  input, select {
    width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    padding: 8px 10px; border-radius: 8px; font-size: 13px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .badge {
    display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; font-family: var(--mono);
  }
  .sev-CRITICAL { background: rgba(239,68,68,.2); color: #fca5a5; }
  .sev-ERROR { background: rgba(248,113,113,.2); color: #fecaca; }
  .sev-WARNING { background: rgba(251,191,36,.18); color: #fde68a; }
  .sev-INFO { background: rgba(56,189,248,.16); color: #bae6fd; }
  @media (max-width: 520px) {
    header, main { padding-left: 12px; padding-right: 12px; }
    button { min-height: 44px; }
    #graphWrap { height: 400px; }
  }
  #dashboardError { color: var(--err); }
  .mono { font-family: var(--mono); font-size: 12px; }
  pre {
    background: #080c14; border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; overflow: auto; font-family: var(--mono); font-size: 12px; line-height: 1.5; max-height: 540px;
  }
  .hidden { display: none; }
  .list { max-height: 410px; overflow: auto; margin-top: 10px; display: flex; flex-direction: column; gap: 6px; }
  .list-item {
    padding: 8px 10px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; cursor: pointer;
  }
  .list-item:hover { border-color: var(--accent); }
  .row { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
</style>
</head>
<body>
<header>
  <div class="brand"><span class="dot"></span> CodeSentinel <span style="color:var(--muted);font-weight:400;font-size:13px">CodeAtlas + SentinelReview</span></div>
  <div class="tabs">
    <button id="tabGraph" class="active" data-tab="graph">Knowledge Graph</button>
    <button id="tabReview" data-tab="review">Sentinel Review</button>
    <button id="tabHealth" data-tab="health">Architecture Health</button>
    <button id="tabDiagram" data-tab="diagram">Mermaid</button>
    <button id="btnRescan" class="primary">Re-scan</button>
  </div>
</header>
<main>
  <p id="dashboardError" role="alert" hidden></p>
  <section class="stats" id="statsBar"></section>

  <section id="viewGraph">
    <div class="grid-2">
      <div id="graphWrap">
        <canvas id="graphCanvas"></canvas>
        <div class="legend">
          <span><i class="sw" style="background:#38bdf8"></i>function</span>
          <span><i class="sw" style="background:#a78bfa"></i>class</span>
          <span><i class="sw" style="background:#34d399"></i>method</span>
          <span><i class="sw" style="background:#f59e0b"></i>endpoint</span>
          <span><i class="sw" style="background:#f472b6"></i>table</span>
          <span><i class="sw" style="background:#ef4444"></i>blast impact</span>
        </div>
      </div>
      <div class="card">
        <div class="label" style="margin-bottom:8px">Search & Blast Radius</div>
        <input id="searchBox" placeholder="Search symbol (click node for blast radius)..." />
        <div id="blastPanel" class="list"></div>
      </div>
    </div>
  </section>

  <section id="viewReview" class="hidden">
    <div class="card">
      <div class="row">
        <select id="categoryFilter" style="width:145px">
          <option value="">All categories</option>
          <option value="security">Security</option>
          <option value="quality">Code quality</option>
        </select>
        <select id="sevFilter" style="width:160px">
          <option value="">All severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="ERROR">ERROR</option>
          <option value="WARNING">WARNING</option>
          <option value="INFO">INFO</option>
        </select>
        <input id="ruleFilter" placeholder="Filter by file, rule, or message..." style="max-width:340px" />
        <span id="reviewMeta" class="mono" style="color:var(--muted)"></span>
      </div>
      <div style="overflow:auto">
        <table>
          <thead><tr><th>Category</th><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Fix</th></tr></thead>
          <tbody id="findingsBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="viewHealth" class="hidden">
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%, 320px), 1fr));gap:16px">
      <div class="card"><div class="label">Circular Dependencies</div><div id="cyclesList" class="list"></div></div>
      <div class="card"><div class="label">Complexity Hotspots</div><div id="complexityList" class="list"></div></div>
      <div class="card"><div class="label">Dead-Code Candidates</div><div id="deadList" class="list"></div></div>
      <div class="card"><div class="label">God Modules</div><div id="godList" class="list"></div></div>
    </div>
  </section>

  <section id="viewDiagram" class="hidden">
    <div class="card">
      <div class="row">
        <input id="diagramFocus" placeholder="Optional focus symbol or file path..." style="max-width:340px" />
        <button id="btnDiagram">Generate</button>
        <button id="btnCopyDiagram">Copy Mermaid</button>
      </div>
      <pre id="mermaidOut"></pre>
    </div>
  </section>
</main>
<script>
const COLORS = {
  function: '#38bdf8', class: '#a78bfa', method: '#34d399',
  interface: '#94a3b8', type_alias: '#64748b', endpoint: '#f59e0b', table: '#f472b6'
};
let state = { health: null, graph: null, review: null, selectedId: null, impactedIds: new Set() };
let simNodes = [], simEdges = [], cam = { x: 0, y: 0, scale: 1 };

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function setTab(name) {
  for (const t of ['graph', 'review', 'health', 'diagram']) {
    document.getElementById('view' + t[0].toUpperCase() + t.slice(1)).classList.toggle('hidden', t !== name);
    document.getElementById('tab' + t[0].toUpperCase() + t.slice(1)).classList.toggle('active', t === name);
  }
  if (name === 'graph') requestAnimationFrame(drawGraph);
}

document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click', () => setTab(b.dataset.tab)));

function renderStats() {
  const bar = document.getElementById('statsBar');
  bar.replaceChildren();
  const s = state.health.stats;
  const r = state.review;
  const items = [
    ['Combined score', r.overallScore + ' (' + r.grade + ')', r.overallScore >= 80 ? 'var(--ok)' : r.overallScore >= 60 ? 'var(--warn)' : 'var(--err)'],
    ['Files', s.totalFiles, 'var(--text)'],
    ['Symbols', s.totalNodes, 'var(--accent)'],
    ['Edges', s.totalEdges, 'var(--text)'],
    ['Security findings', countFindings(r.categorySummary.security), 'var(--text)'],
    ['Quality findings', countFindings(r.categorySummary.quality), 'var(--text)'],
    ['Cycles', s.cyclesCount, s.cyclesCount > 0 ? 'var(--warn)' : 'var(--ok)'],
  ];
  for (const [label, val, color] of items) {
    const c = el('div', { class: 'card' });
    c.appendChild(el('div', { class: 'label' }, label));
    const v = el('div', { class: 'value' }, val);
    v.style.color = color;
    c.appendChild(v);
    bar.appendChild(c);
  }
}

function countFindings(counts) {
  return Object.values(counts).reduce((total, count) => total + count, 0);
}

function renderFindings() {
  if (!state.review) return;
  const body = document.getElementById('findingsBody');
  body.replaceChildren();
  const category = document.getElementById('categoryFilter').value;
  const sev = document.getElementById('sevFilter').value;
  const q = document.getElementById('ruleFilter').value.trim().toLowerCase();
  const filtered = state.review.findings.filter(f =>
    (!category || f.category === category) &&
    (!sev || f.severity === sev) &&
    (!q || (f.filePath + ' ' + f.ruleId + ' ' + f.message).toLowerCase().includes(q))
  );
  document.getElementById('reviewMeta').textContent =
    filtered.length + ' / ' + state.review.findings.length + ' findings | LLM: ' +
    (state.review.llmUsed ? state.review.llmProvider : 'deterministic');
  for (const f of filtered) {
    const tr = el('tr');
    tr.appendChild(el('td', null, f.category === 'security' ? 'Security' : 'Code quality'));
    const tdSev = el('td');
    tdSev.appendChild(el('span', { class: 'badge sev-' + f.severity }, f.severity));
    tr.appendChild(tdSev);
    tr.appendChild(el('td', { class: 'mono' }, f.ruleId));
    tr.appendChild(el('td', { class: 'mono' }, f.filePath + ':' + f.line));
    const tdMsg = el('td');
    tdMsg.appendChild(el('div', null, f.message));
    if (f.snippet) {
      const sn = el('div', { class: 'mono' }, f.snippet);
      sn.style.color = 'var(--muted)'; sn.style.marginTop = '3px';
      tdMsg.appendChild(sn);
    }
    tr.appendChild(tdMsg);
    tr.appendChild(el('td', { style: 'color:var(--muted)' }, f.recommendation));
    body.appendChild(tr);
  }
}

document.getElementById('categoryFilter').addEventListener('change', renderFindings);
document.getElementById('sevFilter').addEventListener('change', renderFindings);
document.getElementById('ruleFilter').addEventListener('input', renderFindings);

function renderHealth() {
  const fill = (id, items, fmt) => {
    const box = document.getElementById(id);
    box.replaceChildren();
    if (!items.length) {
      const empty = el('div', { class: 'mono' }, 'None detected.');
      empty.style.color = 'var(--ok)';
      box.appendChild(empty);
      return;
    }
    for (const item of items) {
      const div = el('div', { class: 'list-item mono' }, fmt(item));
      box.appendChild(div);
    }
  };
  fill('cyclesList', state.health.circularDependencies, c => c.join(' -> '));
  fill('complexityList', state.health.complexityHotspots, n => n.name + ' (' + n.complexity + ') — ' + n.filePath + ':' + n.startLine);
  fill('deadList', state.health.deadCode.slice(0, 60), n => n.name + ' [' + n.type + '] — ' + n.filePath + ':' + n.startLine);
  fill('godList', state.health.godModules, m => m.filePath + ' (in:' + m.fanIn + ' out:' + m.fanOut + ' syms:' + m.symbols + ')');
}

async function selectBlast(target) {
  const res = await fetch('/api/blast?target=' + encodeURIComponent(target));
  const data = await res.json();
  state.selectedId = data.targetId;
  state.impactedIds = new Set(data.affectedSymbols.map(a => a.node.id));
  const panel = document.getElementById('blastPanel');
  panel.replaceChildren();
  const hdr = el('div', { class: 'list-item' });
  hdr.appendChild(el('div', { class: 'mono' }, data.targetSymbol));
  hdr.appendChild(el('div', { style: 'font-size:12px;color:var(--muted);margin-top:3px' },
    'Risk: ' + data.riskLevel + ' | ' + data.totalImpactCount + ' impacted across ' + data.affectedFiles.length + ' files'));
  panel.appendChild(hdr);
  for (const a of data.affectedSymbols.slice(0, 40)) {
    const it = el('div', { class: 'list-item' });
    it.appendChild(el('div', { class: 'mono' }, 'd=' + a.distance + ' ' + a.node.name));
    it.appendChild(el('div', { style: 'font-size:11px;color:var(--muted)' }, a.node.filePath + ':' + a.node.startLine));
    it.addEventListener('click', () => selectBlast(a.node.id));
    panel.appendChild(it);
  }
  drawGraph();
}

let searchTimer;
document.getElementById('searchBox').addEventListener('input', (e) => {
  clearTimeout(searchTimer);
  const q = e.target.value.trim();
  if (!q) return;
  searchTimer = setTimeout(async () => {
    const res = await fetch('/api/search?q=' + encodeURIComponent(q));
    const data = await res.json();
    const panel = document.getElementById('blastPanel');
    panel.replaceChildren();
    for (const h of data.hits) {
      const it = el('div', { class: 'list-item' });
      it.appendChild(el('div', { class: 'mono' }, h.node.name + ' [' + h.node.type + ']'));
      it.appendChild(el('div', { style: 'font-size:11px;color:var(--muted)' }, h.node.filePath + ':' + h.node.startLine));
      it.addEventListener('click', () => selectBlast(h.node.id));
      panel.appendChild(it);
    }
  }, 160);
});

async function loadDiagram() {
  const focus = document.getElementById('diagramFocus').value.trim();
  const res = await fetch('/api/diagram' + (focus ? '?focus=' + encodeURIComponent(focus) : ''));
  const data = await res.json();
  document.getElementById('mermaidOut').textContent = data.mermaid;
}
document.getElementById('btnDiagram').addEventListener('click', loadDiagram);
document.getElementById('btnCopyDiagram').addEventListener('click', () => {
  navigator.clipboard?.writeText(document.getElementById('mermaidOut').textContent);
});

function initSim() {
  const nodes = state.graph.nodes;
  const idxMap = new Map();
  simNodes = nodes.map((n, i) => {
    const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2;
    const rad = 120 + (i % 5) * 45;
    idxMap.set(n.id, i);
    return { ...n, x: Math.cos(angle) * rad, y: Math.sin(angle) * rad, vx: 0, vy: 0 };
  });
  simEdges = state.graph.edges
    .map(e => ({ s: idxMap.get(e.sourceId), t: idxMap.get(e.targetId), type: e.type }))
    .filter(e => e.s !== undefined && e.t !== undefined);
  for (let iter = 0; iter < 90; iter++) stepSim();
  drawGraph();
}

function stepSim() {
  const N = simNodes.length;
  for (let i = 0; i < N; i++) {
    const a = simNodes[i];
    a.vx *= 0.85; a.vy *= 0.85;
    a.vx -= a.x * 0.002; a.vy -= a.y * 0.002;
    for (let j = i + 1; j < N; j++) {
      const b = simNodes[j];
      const dx = b.x - a.x, dy = b.y - a.y;
      const d2 = dx * dx + dy * dy + 25;
      const f = 550 / d2;
      a.vx -= dx * f; a.vy -= dy * f;
      b.vx += dx * f; b.vy += dy * f;
    }
  }
  for (const e of simEdges) {
    const a = simNodes[e.s], b = simNodes[e.t];
    const dx = b.x - a.x, dy = b.y - a.y;
    const f = 0.015;
    a.vx += dx * f; a.vy += dy * f;
    b.vx -= dx * f; b.vy -= dy * f;
  }
  for (const n of simNodes) { n.x += n.vx; n.y += n.vy; }
}

const canvas = document.getElementById('graphCanvas');
const ctx = canvas.getContext('2d');
function drawGraph() {
  const rect = canvas.getBoundingClientRect();
  if (rect.width === 0) return;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, rect.width, rect.height);
  ctx.save();
  ctx.translate(rect.width / 2 + cam.x, rect.height / 2 + cam.y);
  ctx.scale(cam.scale, cam.scale);

  ctx.lineWidth = 1;
  for (const e of simEdges) {
    const a = simNodes[e.s], b = simNodes[e.t];
    const hi = state.selectedId && (
      a.id === state.selectedId || b.id === state.selectedId ||
      (state.impactedIds.has(a.id) && state.impactedIds.has(b.id))
    );
    ctx.strokeStyle = hi ? 'rgba(239,68,68,0.65)' : 'rgba(148,163,184,0.16)';
    ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
  }

  for (const n of simNodes) {
    const isSel = n.id === state.selectedId;
    const isImp = state.impactedIds.has(n.id);
    const r = Math.min(4 + Math.sqrt(n.fanIn + n.fanOut) * 1.4, 12);
    ctx.beginPath();
    ctx.arc(n.x, n.y, isSel ? r + 3 : r, 0, Math.PI * 2);
    ctx.fillStyle = isSel ? '#fff' : isImp ? '#ef4444' : (COLORS[n.type] || '#64748b');
    ctx.fill();
    if (isSel || isImp || r >= 7 || cam.scale > 1.2) {
      ctx.fillStyle = isSel ? '#fff' : '#cbd5e1';
      ctx.font = '10px ui-monospace, monospace';
      ctx.fillText(n.name, n.x + r + 4, n.y + 3);
    }
  }
  ctx.restore();
}

let dragging = false, lastX = 0, lastY = 0, moved = false;
canvas.addEventListener('mousedown', e => { dragging = true; moved = false; lastX = e.clientX; lastY = e.clientY; });
window.addEventListener('mousemove', e => {
  if (!dragging) return;
  const dx = e.clientX - lastX, dy = e.clientY - lastY;
  if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
  cam.x += dx; cam.y += dy; lastX = e.clientX; lastY = e.clientY; drawGraph();
});
window.addEventListener('mouseup', () => { dragging = false; });
canvas.addEventListener('wheel', e => {
  e.preventDefault();
  cam.scale = Math.max(0.25, Math.min(4, cam.scale * (e.deltaY > 0 ? 0.9 : 1.1)));
  drawGraph();
}, { passive: false });
canvas.addEventListener('click', e => {
  if (moved) return;
  const rect = canvas.getBoundingClientRect();
  const wx = (e.clientX - rect.left - rect.width / 2 - cam.x) / cam.scale;
  const wy = (e.clientY - rect.top - rect.height / 2 - cam.y) / cam.scale;
  let best = null, bestD = 18;
  for (const n of simNodes) {
    const d = Math.hypot(n.x - wx, n.y - wy);
    if (d < bestD) { best = n; bestD = d; }
  }
  if (best) selectBlast(best.id);
});
window.addEventListener('resize', drawGraph);

async function requestJson(url, options) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request failed (' + response.status + ')');
  return data;
}

function showError(error) {
  const status = document.getElementById('dashboardError');
  status.textContent = error ? error.message : '';
  status.hidden = !error;
}

async function loadAll() {
  const [health, graph, review] = await Promise.all([
    requestJson('/api/health'),
    requestJson('/api/graph'),
    requestJson('/api/review'),
  ]);
  state.health = health; state.graph = graph; state.review = review;
  renderStats(); renderFindings(); renderHealth(); initSim(); loadDiagram();
}

document.getElementById('btnRescan').addEventListener('click', async () => {
  const btn = document.getElementById('btnRescan');
  btn.textContent = 'Scanning...'; btn.disabled = true;
  showError();
  try {
    await requestJson('/api/rescan', { method: 'POST' });
    await loadAll();
  } catch (error) {
    showError(error);
  } finally {
    btn.textContent = 'Re-scan'; btn.disabled = false;
  }
});

loadAll().catch(showError);
</script>
</body>
</html>`;
