# CodeSentinel

**Local Codebase Knowledge Graph (`CodeAtlas`) + Hybrid SAST/LLM Code Reviewer (`SentinelReview`) + MCP Server**

CodeSentinel indexes your repository into a lightweight local SQLite knowledge graph (`node:sqlite`), computes reverse-dependency **blast radius**, detects **dead code**, **circular dependencies**, and **cyclomatic complexity hotspots**, runs deterministic **SAST** checks scoped to git diffs, optionally enriches reviews via an LLM using only graph-relevant context, and exposes everything through a **CLI**, **interactive offline Web Dashboard**, **SARIF 2.1.0**, and an **MCP Server** for AI coding agents.

## Architecture

```mermaid
flowchart LR
    Repo["Target Repository"] --> Parser["Multi-Language Parser\n(TS Compiler API, Python, Go, SQL)"]
    Repo --> Git["Git Diff Reader\n(execFileSync, no shell)"]
    Parser --> Graph["SQLite Knowledge Graph\n(node:sqlite, incremental SHA-256)"]
    Git --> SAST["Deterministic SAST\n(12 rules + inline ignore + custom)"]
    Graph --> Health["Blast Radius / Cycles\nDead Code / Complexity"]
    SAST --> Reviewer["Hybrid Reviewer\n(Score A-F, MD, JSON, SARIF 2.1.0)"]
    Health --> Reviewer
    Reviewer -.-> LLM["Optional LLM via fetch\n(OpenAI / Gemini / Anthropic)"]
    Graph --> MCP["MCP Server (stdio, 7 tools)"]
    Reviewer --> MCP
    Graph --> CLI["CLI (codesentinel)"]
    Reviewer --> CLI
    Graph --> Web["Web Dashboard\n(node:http + offline Canvas)"]
    Reviewer --> Web
```

## Key Features

- **Multi-language AST & symbol graph**: Exact TypeScript/JavaScript AST parsing via the TypeScript Compiler API, plus comment/string-aware parsers for Python, Go, and SQL (`CREATE TABLE` + `REFERENCES` foreign keys).
- **Incremental SQLite indexing**: Uses Node's built-in `node:sqlite` (`DatabaseSync`), tracks file modification time and SHA-256 hashes, skips unchanged files, and prunes deleted ones.
- **Architecture intelligence**:
  - Cross-file import & call resolution.
  - Reverse-dependency **Blast Radius** (BFS with shortest path & risk level `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`).
  - **Circular dependency** detection via Tarjan's SCC algorithm.
  - **Dead-code** candidate finder & **god module** ranking.
  - **Cyclomatic complexity** calculation per function/method.
  - **BM25-inspired ranked search** across symbols, file paths, types, and docstrings.
  - **Mermaid** flowchart export (whole repo or focused around a symbol/file).
- **Hybrid Code Review (`SentinelReview`)**:
  - 12 built-in security & quality rules (`SEC-001`–`SEC-008`, `QUAL-001`–`QUAL-004`).
  - Inline suppression: `// codesentinel-ignore RULE-ID` and `// codesentinel-ignore-next-line RULE-ID`.
  - Custom regex rules & thresholds via `.codesentinel.json`.
  - Diff-only reviews (`--staged` or `--diff base...head`) that flag only changed lines.
  - Optional LLM enrichment (`--llm`) using compact graph-scoped prompts via native `fetch` (OpenAI-compatible / Ollama, Gemini, or Anthropic).
  - Separate security and code-quality summaries with independent CI gates and **SARIF 2.1.0** export.
- **Interactive offline Web Dashboard (`codesentinel serve`)**:
  - Force-directed HTML5 Canvas graph (zoom, pan, search, click node to highlight blast radius).
  - Filterable SAST findings table, architecture health panels, Mermaid exporter, and one-click Re-scan.
  - Zero frontend build step, zero external CDN dependencies, CSP-protected, XSS-safe DOM rendering.
- **Spec-compliant MCP Server (`codesentinel mcp`)**:
  - 7 tools: `index_repo`, `search_symbols`, `get_blast_radius`, `get_architecture_health`, `get_mermaid_diagram`, `review_code`, `get_diff_context`.

## Quick Start

> Requires **Node.js 22.5+** (built-in `node:sqlite`; tested on Node 24).

```bash
git clone https://github.com/Tota-tota/CodeSentinel.git code-sentinel
cd code-sentinel
npm ci
npm run build
npm test
```

## CLI Usage

```bash
# Index a repository (incremental, persisted to .codesentinel/graph.db)
node dist/cli.js index .

# Ranked symbol search
node dist/cli.js search analyzeBlastRadius .

# Blast radius impact analysis
node dist/cli.js blast analyzeBlastRadius .

# Architecture health report (dead code, cycles, complexity, god modules)
node dist/cli.js health .

# Export Mermaid dependency diagram (whole repo or focused)
node dist/cli.js diagram . --out architecture.mmd
node dist/cli.js diagram . --focus src/core/graph.ts

# Full repository review (text | json | markdown | sarif)
node dist/cli.js review . --format text
node dist/cli.js review . --format sarif --out codesentinel.sarif --fail-on critical

# Review only staged git changes (fast pre-commit check)
node dist/cli.js review . --staged --fail-on error

# Review a PR/branch diff with optional LLM suggestions
OPENAI_API_KEY=sk-... node dist/cli.js review . --diff main...HEAD --llm --format markdown

# Launch interactive Web Dashboard (http://127.0.0.1:4321)
node dist/cli.js serve . --port 4321

# Launch stdio MCP server for AI coding agents
node dist/cli.js mcp .
```

## MCP Configuration (Cursor / Claude Code / Antigravity)

```json
{
  "mcpServers": {
    "code-sentinel": {
      "command": "node",
      "args": ["/absolute/path/to/code-sentinel/dist/cli.js", "mcp", "/absolute/path/to/your-repo"]
    }
  }
}
```

## Built-in SAST Rules

| Rule ID | Name | Severity | CWE |
| --- | --- | --- | --- |
| `SEC-001` | Hardcoded Secret or Credential | CRITICAL | CWE-798 |
| `SEC-002` | SQL Injection Risk | CRITICAL | CWE-89 |
| `SEC-003` | Command / Code Injection Risk | ERROR | CWE-78 |
| `SEC-004` | DOM XSS Sink | ERROR | CWE-79 |
| `SEC-005` | Weak Crypto / Insecure Randomness | WARNING | CWE-327 |
| `SEC-006` | Path Traversal Risk | WARNING | CWE-22 |
| `SEC-007` | Disabled TLS Verification | ERROR | CWE-295 |
| `SEC-008` | Unsafe Deserialization | ERROR | CWE-502 |
| `QUAL-001` | Empty Catch / Swallowed Exception | WARNING | CWE-396 |
| `QUAL-002` | High Cyclomatic Complexity (AST) | WARNING/ERROR | — |
| `QUAL-003` | Technical Debt Marker (TODO/FIXME/HACK) | INFO | — |
| `QUAL-004` | Debug Statement Leftover | INFO | — |

Copy `.codesentinel.example.json` to `.codesentinel.json` in your repository root to customize ignored paths, complexity threshold, disabled rules, or custom regex rules. Set a custom rule's `category` to `security` or `quality`. If omitted, rules with IDs starting with `SEC-` count as security and other rules count as quality.

## Engineering Trade-offs

- **Why `node:sqlite` instead of `better-sqlite3`?** Zero native C++ compilation across Windows/macOS/Linux and one fewer heavy dependency. Trade-off: requires Node 22.5+.
- **Why TypeScript Compiler API + lightweight Python/Go/SQL parsers instead of native `tree-sitter`?** Exact AST fidelity for TS/JS with zero native bindings (`typescript` is already a dependency). Trade-off: Python/Go parsing uses comment/string-stripped heuristics rather than full grammar ASTs.
- **Why `node:http` + `node:util` `parseArgs` instead of `express` + `commander`?** Eliminates unnecessary runtime dependencies and Express 4/5 type mismatches while keeping startup fast.
- **Why a zero-bundler HTML5 Canvas dashboard?** Works 100% offline with zero build pipeline or CDN requests.

## Review a change locally

Run these commands from the built CodeSentinel repository in Bash or Git Bash. The example creates a disposable repository with a changed module and a dependent.

```bash
SENTINEL="$PWD"
demo="$(mktemp -d)"
cd "$demo"
git init -b main
git config user.name 'CodeSentinel Demo'
git config user.email demo@example.com
mkdir src
printf 'export const score = 1;\n' > src/ratings.ts
printf "import { score } from './ratings.js';\nexport const label = String(score);\n" > src/consumer.ts
git add src
git commit -m "Add ratings and its consumer"
git switch -c demo/review
printf 'export const score = 2;\n// TODO: document the scoring scale\n' > src/ratings.ts
git add src/ratings.ts
git commit -m "Adjust rating score"
node "$SENTINEL/dist/cli.js" review . --diff main...HEAD --format markdown --out review.md --fail-on-security error
node "$SENTINEL/dist/cli.js" diagram . --focus src/ratings.ts --out impact.mmd
```

`review.md` reports the TODO as a code-quality finding and lists `src/consumer.ts` in the blast radius. `impact.mmd` shows the same dependency as a Mermaid diagram. For a pull request, use the workflow below to generate and download the equivalent SARIF report.

## GitHub Actions

The included workflows test on Windows and Linux, check the Docker dashboard, and save SARIF reports as workflow artifacts. To review a pull request in another repository, add a workflow such as `.github/workflows/codesentinel.yml`.

```yaml
name: CodeSentinel PR review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: Tota-tota/CodeSentinel@v1.1.2
        id: sentinel
        with:
          diff: ${{ github.event.pull_request.base.sha }}...HEAD
          out: reports/codesentinel.sarif
          fail-on: ''
          fail-on-security: error
      - uses: actions/upload-artifact@v4
        if: ${{ !cancelled() && steps.sentinel.outputs.report-path != '' }}
        with:
          name: codesentinel-review
          path: ${{ steps.sentinel.outputs.report-path }}
```

The workflow blocks security findings at `ERROR` or `CRITICAL`; code-quality findings appear in the artifact. Add `fail-on-quality: warning` to also block quality findings at `WARNING` or higher. Set `fail-on` to apply a shared threshold across both categories. When multiple thresholds are set, findings that meet any threshold fail the step.

Staged review reads source files and configuration from the Git index. The staged dependency graph is built in memory, so it leaves the working-tree graph available for regular scans.

Repository analysis runs locally by default. When you opt in to LLM review, CodeSentinel sends a compact prompt containing findings, relevant code snippets, and diff context to the configured provider. CodeSentinel redacts recognized credentials before sending the prompt and omits diffs for credential files such as .env and private-key files. Enable LLM review only for repositories you can share with that provider.

## Docker

```bash
docker build -t code-sentinel .
docker run --rm -p 127.0.0.1:4321:4321 -v "$(pwd):/repo:ro" code-sentinel
```

Open http://127.0.0.1:4321. The container keeps its graph in memory so the mounted repository can stay read-only. The dashboard is designed for local use and has no user authentication.

## License

MIT
