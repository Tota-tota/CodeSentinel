import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { getStagedDiff, getWorkingTreeDiff, parseUnifiedDiff } from '../core/git.js';
import {
  HybridReviewer,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
  hasFailingFinding,
  parseLLMSuggestions,
} from '../core/reviewer.js';

function initGit(repo: string): void {
  execFileSync('git', ['init'], { cwd: repo });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: repo });
  execFileSync('git', ['config', 'core.autocrlf', 'false'], { cwd: repo });
}

describe('Git diff & HybridReviewer', () => {
  it('parses unified diff hunks into added lines', () => {
    const raw = `diff --git a/src/app.ts b/src/app.ts
index 1111111..2222222 100644
--- a/src/app.ts
+++ b/src/app.ts
@@ -1,0 +5,2 @@
+line5
+line6
`;
    const files = parseUnifiedDiff(raw);
    assert.equal(files.length, 1);
    assert.equal(files[0].filePath, 'src/app.ts');
    assert.deepEqual(files[0].addedLines, [5, 6]);
  });

  it('reviews staged git changes, computes score, and emits Markdown & SARIF 2.1.0', async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-rev-'));
    try {
      initGit(repo);

      fs.writeFileSync(path.join(repo, 'app.ts'), 'export function safe() { return 1; }\n');
      execFileSync('git', ['add', '.'], { cwd: repo });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: repo });

      // Stage a vulnerable line
      fs.writeFileSync(
        path.join(repo, 'app.ts'),
        'export function safe() { return 1; }\nexport function bad(x: string) { return eval(x); }\n',
      );
      execFileSync('git', ['add', 'app.ts'], { cwd: repo });

      const reviewer = new HybridReviewer();
      const report = await reviewer.review(repo, { mode: 'staged', useLLM: false });

      assert.equal(report.mode, 'staged');
      assert.equal(report.llmUsed, false);
      assert.ok(report.findings.some((f) => f.ruleId === 'SEC-003' && f.line === 2));
      assert.ok(report.overallScore < 100);
      assert.ok(hasFailingFinding(report.findings, 'ERROR'));
      assert.ok(hasFailingFinding(report.findings, 'ERROR', 'security'));
      assert.ok(!hasFailingFinding(report.findings, 'ERROR', 'quality'));
      assert.equal(report.categorySummary?.security.error, 1);
      assert.match(formatTextReport(report), /Security: 0 critical, 1 error/);
      assert.ok(!hasFailingFinding(report.findings, 'CRITICAL'));

      const md = formatMarkdownReport(report);
      assert.ok(md.includes('CodeSentinel Review'));
      assert.ok(md.includes('SEC-003'));

      const sarif = JSON.parse(formatSarifReport(report));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(
        sarif.$schema,
        'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json',
      );
      assert.equal(sarif.runs[0].tool.driver.name, 'CodeSentinel');
      assert.ok(sarif.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'SEC-003'));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('finds real Git changes for Cyrillic names, spaces, renames and deletions', async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-paths-'));
    const original = 'старое имя.ts';
    const moved = 'новое имя.ts';
    const changed = 'отчёт текущий.ts';
    const removed = 'удалённый файл.ts';
    try {
      initGit(repo);
      execFileSync('git', ['config', 'core.quotePath', 'true'], { cwd: repo });
      fs.writeFileSync(path.join(repo, original), 'export const archived = 1;\n');
      fs.writeFileSync(path.join(repo, changed), 'export const sample = 2;\n');
      fs.writeFileSync(path.join(repo, removed), 'export const removed = 3;\n');
      execFileSync('git', ['add', '.'], { cwd: repo });
      execFileSync('git', ['commit', '-m', 'initial'], { cwd: repo });

      fs.renameSync(path.join(repo, original), path.join(repo, moved));
      fs.unlinkSync(path.join(repo, removed));
      fs.appendFileSync(path.join(repo, changed), '// TODO: finish report\n');
      assert.ok(getWorkingTreeDiff(repo).some((file) => file.filePath === changed && file.addedLines[0] === 2));

      execFileSync('git', ['add', '-A'], { cwd: repo });
      const files = getStagedDiff(repo);
      assert.equal(files.length, 3);
      assert.ok(files.some((file) => file.filePath === moved && file.status === 'renamed'));
      assert.ok(files.some((file) => file.filePath === removed && file.status === 'deleted'));
      assert.deepEqual(files.find((file) => file.filePath === changed)?.addedLines, [2]);

      const report = await new HybridReviewer().review(repo, { mode: 'staged' });
      assert.equal(report.findings.find((f) => f.ruleId === 'QUAL-003')?.filePath, changed);
      const [result] = JSON.parse(formatSarifReport(report)).runs[0].results;
      assert.equal(decodeURIComponent(result.locations[0].physicalLocation.artifactLocation.uri), changed);
      assert.equal(result.properties.category, 'quality');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('keeps unmodified context lines out of addedLines', () => {
    const patch = [
      'diff --git a/main.ts b/main.ts',
      '--- a/main.ts',
      '+++ b/main.ts',
      '@@ -4,3 +4,3 @@',
      ' context before',
      '-old',
      '+new',
      ' context after',
    ].join('\n');
    assert.deepEqual(parseUnifiedDiff(patch)[0].addedLines, [5]);
  });

  it('applies independent security and quality gates at the CLI', () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-gates-'));
    const cli = fileURLToPath(new URL('../cli.js', import.meta.url));
    try {
      fs.writeFileSync(path.join(repo, 'src.ts'), '// TODO: finish report\n');
      const run = (flag: string, threshold: string) => spawnSync(
        process.execPath, [cli, 'review', repo, '--format', 'json', flag, threshold], { encoding: 'utf8' },
      );

      const security = run('--fail-on-security', 'INFO');
      const quality = run('--fail-on-quality', 'INFO');
      assert.equal(security.status, 0, security.stderr);
      assert.equal(quality.status, 1, quality.stderr);
      assert.equal(run('--fail-on', 'INFO').status, 1);
      assert.equal(run('--fail-on-quality', 'WARNING').status, 0);
      const report = JSON.parse(quality.stdout);
      assert.equal(report.categorySummary.security.info, 0);
      assert.equal(report.categorySummary.quality.info, 1);
      assert.equal(report.riskSummary.info, 1);

      fs.writeFileSync(path.join(repo, '.codesentinel.json'), JSON.stringify({
        customRules: [{
          id: 'CUSTOM-001',
          category: 'security',
          name: 'Policy marker',
          pattern: 'REVIEW_MARKER',
          severity: 'WARNING',
          message: 'Review marker found',
          recommendation: 'Remove the marker.',
        }],
      }));
      fs.writeFileSync(path.join(repo, 'src.ts'), 'export const label = "REVIEW_MARKER";\n');
      const custom = run('--fail-on-security', 'WARNING');
      assert.equal(custom.status, 1, custom.stderr);
      assert.equal(JSON.parse(custom.stdout).categorySummary.security.warning, 1);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('parses LLM JSON suggestions cleanly and rejects malformed text', () => {
    const valid = 'Here you go:\n[{"filePath":"a.ts","lineRange":[1,3],"title":"Fix","problem":"Bug","suggestedPatch":"return 0;","severity":"ERROR"}]';
    const parsed = parseLLMSuggestions(valid);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].source, 'HYBRID');
    assert.equal(parsed[0].severity, 'ERROR');

    assert.deepEqual(parseLLMSuggestions('no json here'), []);
  });
});
