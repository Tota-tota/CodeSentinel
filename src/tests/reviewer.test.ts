import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { parseUnifiedDiff } from '../core/git.js';
import {
  HybridReviewer,
  formatMarkdownReport,
  formatSarifReport,
  hasFailingFinding,
  parseLLMSuggestions,
} from '../core/reviewer.js';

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
      execFileSync('git', ['init'], { cwd: repo });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo });
      execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: repo });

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
      assert.ok(!hasFailingFinding(report.findings, 'CRITICAL'));

      const md = formatMarkdownReport(report);
      assert.ok(md.includes('CodeSentinel Review'));
      assert.ok(md.includes('SEC-003'));

      const sarif = JSON.parse(formatSarifReport(report));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].tool.driver.name, 'CodeSentinel');
      assert.ok(sarif.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'SEC-003'));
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
