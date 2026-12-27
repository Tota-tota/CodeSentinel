import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { SASTEngine } from '../core/sast.js';
import { DEFAULT_CONFIG } from '../core/utils.js';

describe('SASTEngine', () => {
  const engine = new SASTEngine();

  it('detects security and quality findings accurately', () => {
    const fakeAwsKey = 'AKIA' + '1234567890ABCDEF';
    const sample = [
      `const awsKey = "${fakeAwsKey}";`,
      'const sql = `SELECT * FROM users WHERE id = ${userId}`;',
      'const out = eval(userInput);',
      'el.innerHTML = userInput;',
      'const h = crypto.createHash("md5");',
      'const t = { rejectUnauthorized: false };',
      'try { run(); } catch (e) {}',
      '// TODO: refactor this module',
      'console.log("debug");',
    ].join('\n');

    const findings = engine.scanContent('src/vuln.ts', sample);
    const ids = new Set(findings.map((f) => f.ruleId));

    assert.ok(ids.has('SEC-001'));
    assert.ok(ids.has('SEC-002'));
    assert.ok(ids.has('SEC-003'));
    assert.ok(ids.has('SEC-004'));
    assert.ok(ids.has('SEC-005'));
    assert.ok(ids.has('SEC-007'));
    assert.ok(ids.has('QUAL-001'));
    assert.ok(ids.has('QUAL-003'));
    assert.ok(ids.has('QUAL-004'));
  });

  it('supports Python unsafe deserialization and bare except/pass', () => {
    const py = [
      'import pickle',
      'data = pickle.loads(raw)',
      'try:',
      '    do_work()',
      'except Exception:',
      '    pass',
    ].join('\n');

    const findings = engine.scanContent('app/loader.py', py);
    const ids = new Set(findings.map((f) => f.ruleId));
    assert.ok(ids.has('SEC-008'));
    assert.ok(ids.has('QUAL-001'));
  });

  it('respects inline codesentinel-ignore suppressions and skips comments', () => {
    const clean = [
      '// eval(userInput) in comment must not trigger',
      'const x = eval(input); // codesentinel-ignore SEC-003',
      '// codesentinel-ignore-next-line SEC-004',
      'el.innerHTML = safe;',
    ].join('\n');

    const findings = engine.scanContent('src/clean.ts', clean);
    assert.equal(findings.length, 0);

    // Ensure substring "all" inside another word (e.g. "call") does not suppress unrelated rules
    const notSuppressed = 'const y = eval(input); // codesentinel-ignore SEC-001 recall reason';
    assert.equal(engine.scanContent('src/check.ts', notSuppressed).some((f) => f.ruleId === 'SEC-003'), true);
  });

  it('supports diff-only line filtering, custom rules, and bad regex resilience', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'codesentinel-sast-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'a.ts'),
        ['const a = eval(x);', 'const b = eval(y);', 'Atomics.wait(buf, 0, 0);'].join('\n'),
      );
      const onlyLines = new Map([['a.ts', new Set([2, 3])]]);
      const findings = engine.scanRepository(dir, {
        onlyLines,
        config: {
          ...DEFAULT_CONFIG,
          customRules: [
            {
              id: 'CUST-1',
              name: 'No Atomics.wait',
              pattern: 'Atomics\\.wait\\s*\\(',
              severity: 'WARNING',
              message: 'Blocked thread',
              recommendation: 'Use async',
            },
            {
              id: 'BAD-RE',
              name: 'Invalid regex',
              pattern: '[unclosed',
              severity: 'INFO',
              message: 'bad',
              recommendation: 'fix',
            },
          ],
        },
        nodes: [
          {
            id: 'a.ts:bigFn',
            filePath: 'a.ts',
            name: 'bigFn',
            type: 'function',
            startLine: 1,
            endLine: 3,
            exported: true,
            complexity: 18,
          },
        ],
      });

      assert.ok(findings.some((f) => f.ruleId === 'SEC-003' && f.line === 2));
      assert.ok(!findings.some((f) => f.ruleId === 'SEC-003' && f.line === 1));
      assert.ok(findings.some((f) => f.ruleId === 'CUST-1' && f.line === 3));
      assert.ok(findings.some((f) => f.ruleId === 'QUAL-002'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
