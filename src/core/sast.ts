import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CodeNode, CustomRuleConfig, FindingCategory, SASTFinding, SentinelConfig, Severity } from './types.js';
import { REDACTED_CREDENTIAL, SECRET_PATTERNS } from './secrets.js';
import {
  DEFAULT_CONFIG,
  findingCategory,
  isTestFile,
  lineNumberAt,
  loadConfig,
  severityRank,
  stripCommentsAndStrings,
  toPosix,
  truncate,
  walkSourceFiles,
} from './utils.js';

interface BuiltInRule {
  category?: FindingCategory;
  id: string;
  name: string;
  severity: Severity;
  cwe?: string;
  recommendation: string;
  check: (ctx: FileScanContext) => Omit<SASTFinding, 'ruleId' | 'ruleName' | 'severity' | 'cwe' | 'recommendation'>[];
}

interface FileScanContext {
  filePath: string;
  ext: string;
  rawLines: string[];
  codeLines: string[]; // comments stripped (strings kept)
  strippedLines: string[]; // comments AND strings stripped
  isTest: boolean;
  isCli: boolean;
}

function regexLineFindings(
  lines: string[],
  filePath: string,
  regex: RegExp,
  message: string,
  predicate?: (line: string) => boolean,
): Omit<SASTFinding, 'ruleId' | 'ruleName' | 'severity' | 'cwe' | 'recommendation'>[] {
  const out: Omit<SASTFinding, 'ruleId' | 'ruleName' | 'severity' | 'cwe' | 'recommendation'>[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || (predicate && !predicate(line))) continue;
    const m = regex.exec(line);
    if (m) {
      out.push({
        filePath,
        line: i + 1,
        column: (m.index ?? 0) + 1,
        message,
        snippet: truncate(line.trim(), 140),
      });
    }
  }
  return out;
}

const SQL_STATEMENT_START = /^\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH)\b/i;
const SQL_INTERPOLATION_MESSAGE = 'SQL statement appears to interpolate or concatenate dynamic input.';

function pythonSqlFindings(ctx: FileScanContext): ReturnType<typeof regexLineFindings> {
  const source = ctx.codeLines.join('\n');
  const literals = /(?:(?<prefix>fr|rf|f|r|u|b|br|rb))?(?<quote>"""|'''|"|')(?<value>(?:\\[\s\S]|(?!\k<quote>)[^\\])*?)\k<quote>/gi;
  const findings: ReturnType<typeof regexLineFindings> = [];
  for (const match of source.matchAll(literals)) {
    const { prefix, value } = match.groups!;
    if (!SQL_STATEMENT_START.test(value)) continue;

    const suffix = source.slice(match.index + match[0].length);
    const interpolated = prefix?.toLowerCase().includes('f') && value.replace(/\{\{/g, '').includes('{');
    // DB-API placeholders inside a literal are data. Python formatting operators occur after it.
    if (!interpolated && !/^[ \t]*(?:%(?!=)|\+(?!=)|\.format(?:_map)?\s*\()/.test(suffix)) continue;

    const line = lineNumberAt(source, match.index);
    findings.push({
      filePath: ctx.filePath,
      line,
      column: match.index - source.lastIndexOf('\n', match.index - 1),
      message: SQL_INTERPOLATION_MESSAGE,
      snippet: truncate(ctx.codeLines[line - 1].trim(), 140),
    });
  }
  return findings;
}

const BUILT_IN_RULES: BuiltInRule[] = [
  {
    id: 'SEC-001',
    name: 'Hardcoded Secret or Credential',
    severity: 'CRITICAL',
    cwe: 'CWE-798',
    recommendation: 'Move secrets into environment variables or a secret manager and rotate exposed credentials.',
    check: (ctx) => {
      if (ctx.isTest || /(?:^|\/)tests\.py$/i.test(ctx.filePath)) return [];
      const hits: Omit<SASTFinding, 'ruleId' | 'ruleName' | 'severity' | 'cwe' | 'recommendation'>[] = [];
      for (let i = 0; i < ctx.rawLines.length; i++) {
        const line = ctx.rawLines[i];
        if (/\b(?:example|placeholder|your[_-]|changeme|dummy|fake|sample|test_secret)\b/i.test(line)) {
          continue;
        }
        for (const p of SECRET_PATTERNS) {
          const m = p.regex.exec(line);
          if (m) {
            hits.push({
              filePath: ctx.filePath,
              line: i + 1,
              column: (m.index ?? 0) + 1,
              message: `Possible ${p.label} committed in source code.`,
              snippet: REDACTED_CREDENTIAL,
            });
            break;
          }
        }
      }
      return hits;
    },
  },
  {
    id: 'SEC-002',
    name: 'SQL Injection Risk',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    recommendation: 'Use parameterized queries / prepared statements instead of string interpolation or concatenation.',
    check: (ctx) => ctx.ext === '.py'
      ? pythonSqlFindings(ctx)
      : regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*?(?:\$\{|%\s*s|\+\s*[a-zA-Z_]|f['"])/i,
        SQL_INTERPOLATION_MESSAGE,
        (line) => !line.includes('prepare(') && /['"`f]/.test(line),
      ),
  },
  {
    id: 'SEC-003',
    name: 'Command / Code Injection Risk',
    severity: 'ERROR',
    cwe: 'CWE-78',
    recommendation: 'Avoid shell execution and dynamic eval; use execFile/spawn with argument arrays and strict validation.',
    check: (ctx) =>
      regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /\b(?:eval\s*\(|new\s+Function\s*\(|child_process\.exec\s*\(|\bexecSync\s*\(|os\.system\s*\(|subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True)/,
        'Potentially dangerous dynamic code or shell command execution detected.',
        (line) => !/execFileSync?\s*\(/.test(line) && !/\.exec\s*\(/.test(line.replace(/child_process\.exec/, '')),
      ),
  },
  {
    id: 'SEC-004',
    name: 'DOM XSS Sink',
    severity: 'ERROR',
    cwe: 'CWE-79',
    recommendation: 'Use textContent, DOM APIs, or sanitize HTML with a trusted sanitizer before rendering.',
    check: (ctx) =>
      regexLineFindings(
        ctx.strippedLines,
        ctx.filePath,
        /\b(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|\bdangerouslySetInnerHTML\s*[:=]/,
        'Direct HTML injection sink can lead to Cross-Site Scripting (XSS).',
      ),
  },
  {
    id: 'SEC-005',
    name: 'Weak Cryptography or Insecure Randomness',
    severity: 'WARNING',
    cwe: 'CWE-327',
    recommendation: 'Use SHA-256/SHA-512 (or bcrypt/scrypt/argon2 for passwords) and crypto.randomBytes/randomUUID for tokens.',
    check: (ctx) => {
      const hits = regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /createHash\s*\(\s*['"](?:md5|sha1)['"]\)|hashlib\.(?:md5|sha1)\s*\(/i,
        'Weak hash algorithm (MD5/SHA-1) used.',
      );
      const randHits = regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /(?:token|secret|password|nonce|otp|session|id)\w*\s*[:=].*Math\.random\s*\(/i,
        'Math.random() is not cryptographically secure for tokens or identifiers.',
      );
      return [...hits, ...randHits];
    },
  },
  {
    id: 'SEC-006',
    name: 'Path Traversal Risk',
    severity: 'WARNING',
    cwe: 'CWE-22',
    recommendation: 'Resolve and verify that user-supplied paths remain within the intended base directory.',
    check: (ctx) =>
      regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /(?:fs\.(?:readFile|writeFile|unlink|rm|open)|path\.join)\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form))/,
        'Request input passed directly into filesystem or path operation.',
      ),
  },
  {
    id: 'SEC-007',
    name: 'Disabled TLS Verification',
    severity: 'ERROR',
    cwe: 'CWE-295',
    recommendation: 'Keep TLS certificate verification enabled; configure trusted CA bundles instead of disabling checks.',
    check: (ctx) =>
      regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
        'TLS certificate validation is explicitly disabled.',
      ),
  },
  {
    id: 'SEC-008',
    name: 'Unsafe Deserialization',
    severity: 'ERROR',
    cwe: 'CWE-502',
    recommendation: 'Use safe formats (JSON) or yaml.safe_load() instead of pickle/unsafe YAML deserialization.',
    check: (ctx) =>
      regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)/,
        'Unsafe deserialization can allow arbitrary code execution on untrusted input.',
      ),
  },
  {
    id: 'QUAL-001',
    name: 'Empty Catch / Swallowed Exception',
    severity: 'WARNING',
    cwe: 'CWE-396',
    recommendation: 'Handle, log, or explicitly comment why the exception is intentionally ignored.',
    check: (ctx) => {
      const hits: Omit<SASTFinding, 'ruleId' | 'ruleName' | 'severity' | 'cwe' | 'recommendation'>[] = [];
      const text = ctx.strippedLines.join('\n');
      const emptyJs = /catch\s*(?:\([^)]*\))?\s*\{\s*\}/g; // empty catch blocks with no statements or comments
      let m: RegExpExecArray | null;
      while ((m = emptyJs.exec(text)) !== null) {
        const line = text.slice(0, m.index).split('\n').length;
        hits.push({
          filePath: ctx.filePath,
          line,
          column: 1,
          message: 'Empty catch block silently swallows errors.',
          snippet: truncate(ctx.rawLines[line - 1]?.trim() ?? 'catch {}', 120),
        });
      }
      if (ctx.ext === '.py') {
        for (let i = 0; i < ctx.strippedLines.length - 1; i++) {
          if (/^\s*except\b.*:\s*$/.test(ctx.strippedLines[i]) && /^\s*pass\s*$/.test(ctx.strippedLines[i + 1])) {
            hits.push({
              filePath: ctx.filePath,
              line: i + 1,
              column: 1,
              message: 'Bare except/pass block silently swallows errors.',
              snippet: truncate(`${ctx.rawLines[i].trim()} / pass`, 120),
            });
          }
        }
      }
      return hits;
    },
  },
  {
    id: 'QUAL-003',
    name: 'Pending Technical Debt Marker',
    severity: 'INFO',
    recommendation: 'Track actionable TODO/FIXME/HACK items in issues or resolve before merging.',
    check: (ctx) =>
      regexLineFindings(
        ctx.rawLines,
        ctx.filePath,
        /(?:\/\/|#|\/\*|--)\s*(?:TODO|FIXME|HACK|XXX)\b[:\s]*.*/i,
        'Unresolved technical debt marker found.',
      ),
  },
  {
    id: 'QUAL-004',
    name: 'Debug Statement Leftover',
    severity: 'INFO',
    recommendation: 'Remove debugger statements and replace ad-hoc debug prints with a structured logger.',
    check: (ctx) => {
      if (ctx.isTest || ctx.isCli) return [];
      const hits = regexLineFindings(
        ctx.codeLines,
        ctx.filePath,
        /\bdebugger\s*;/,
        'Leftover debugger statement.',
      );
      if (ctx.ext === '.ts' || ctx.ext === '.tsx' || ctx.ext === '.js' || ctx.ext === '.jsx') {
        hits.push(
          ...regexLineFindings(
            ctx.codeLines,
            ctx.filePath,
            /\bconsole\.log\s*\(/,
            'console.log found in non-CLI module.',
          ),
        );
      }
      return hits;
    },
  },
];

export interface ScanOptions {
  config?: SentinelConfig;
  /** Optional map of posix rel path -> set of changed line numbers for diff-only reviews. */
  onlyLines?: Map<string, Set<number>>;
  /** Optional repository snapshot supplying file contents instead of the working tree. */
  sources?: ReadonlyMap<string, string>;
  /** Optional AST nodes to emit QUAL-002 complexity findings. */
  nodes?: CodeNode[];
}

export class SASTEngine {
  public scanRepository(rootDir: string, options: ScanOptions = {}): SASTFinding[] {
    const config = options.config ?? loadConfig(rootDir);
    const disabled = new Set(config.disabledRules);
    const files = options.sources
      ? Array.from(options.sources, ([relPath, content]) => ({ relPath, read: () => content }))
      : walkSourceFiles(rootDir, config).map((absPath) => ({
          relPath: toPosix(path.relative(rootDir, absPath)),
          read: () => fs.readFileSync(absPath, 'utf-8'),
        }));
    const findings = files.flatMap(({ relPath, read }) =>
      this.scanFile(relPath, read, config, disabled, options.onlyLines),
    );

    if (options.nodes && !disabled.has('QUAL-002')) {
      findings.push(...this.findComplexityIssues(options.nodes, config.complexityThreshold, options.onlyLines));
    }

    return findings.sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        a.filePath.localeCompare(b.filePath) ||
        a.line - b.line,
    );
  }

  private scanFile(
    relPath: string,
    read: () => string,
    config: SentinelConfig,
    disabled: Set<string>,
    onlyLines?: Map<string, Set<number>>,
  ): SASTFinding[] {
    const allowedLines = onlyLines?.get(relPath);
    if ((onlyLines && !allowedLines) || isTestFile(relPath)) return [];
    let content: string;
    try {
      content = read();
    } catch {
      return [];
    }
    return this.scanContent(relPath, content, config, disabled)
      .filter((finding) => !allowedLines || allowedLines.has(finding.line));
  }

  private findComplexityIssues(
    nodes: CodeNode[],
    threshold: number,
    onlyLines?: Map<string, Set<number>>,
  ): SASTFinding[] {
    return nodes
      .filter((node) => node.complexity > threshold && !isTestFile(node.filePath))
      .filter((node) => !onlyLines || this.touchesChangedLine(node, onlyLines.get(node.filePath)))
      .map((node) => ({
        category: 'quality',
        ruleId: 'QUAL-002',
        ruleName: 'High Cyclomatic Complexity',
        filePath: node.filePath,
        line: node.startLine,
        column: 1,
        severity: node.complexity >= threshold * 2 ? 'ERROR' : 'WARNING',
        message: `Symbol '${node.name}' has cyclomatic complexity ${node.complexity} (threshold ${threshold}).`,
        snippet: `${node.type} ${node.name} (lines ${node.startLine}-${node.endLine})`,
        recommendation: 'Split branching logic into smaller focused helpers with early returns.',
      }));
  }

  private touchesChangedLine(node: CodeNode, changed?: Set<number>): boolean {
    if (!changed) return false;
    for (let line = node.startLine; line <= node.endLine; line++) {
      if (changed.has(line)) return true;
    }
    return false;
  }

  public scanContent(
    relPath: string,
    rawContent: string,
    config: SentinelConfig = DEFAULT_CONFIG,
    disabled: Set<string> = new Set(config.disabledRules),
  ): SASTFinding[] {
    const ext = path.extname(relPath).toLowerCase();
    const lang = ext === '.py' ? 'python' : ext === '.sql' ? 'sql' : 'c-like';
    const rawLines = rawContent.split('\n');
    const codeLines = stripCommentsAndStrings(rawContent, lang, true).split('\n');
    const strippedLines = stripCommentsAndStrings(rawContent, lang, false).split('\n');
    const normalized = toPosix(relPath).toLowerCase();
    const ctx: FileScanContext = {
      filePath: toPosix(relPath),
      ext,
      rawLines,
      codeLines,
      strippedLines,
      isTest: isTestFile(relPath),
      isCli: normalized.endsWith('/cli.ts') || normalized.endsWith('/cli.js') || normalized.includes('/bin/'),
    };

    const findings: SASTFinding[] = [];
    for (const rule of BUILT_IN_RULES) {
      if (!disabled.has(rule.id)) findings.push(...this.scanRule(ctx, rule));
    }
    for (const rule of config.customRules) {
      if (disabled.has(rule.id)) continue;
      const compiled = this.compileCustomRule(rule, ext);
      if (compiled) findings.push(...this.scanRule(ctx, compiled));
    }
    return findings;
  }

  private scanRule(ctx: FileScanContext, rule: BuiltInRule): SASTFinding[] {
    return rule.check(ctx)
      .filter((hit) => !this.isSuppressed(ctx.rawLines, hit.line, rule.id))
      .map((hit) => ({
        category: findingCategory({ ruleId: rule.id, category: rule.category }),
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        cwe: rule.cwe,
        recommendation: rule.recommendation,
        ...hit,
      }));
  }

  private compileCustomRule(rule: CustomRuleConfig, ext: string): BuiltInRule | undefined {
    if (rule.extensions?.length && !rule.extensions.includes(ext)) return;
    try {
      const regex = new RegExp(rule.pattern);
      return { ...rule, check: (ctx) => regexLineFindings(ctx.codeLines, ctx.filePath, regex, rule.message) };
    } catch {
      return;
    }
  }

  private isSuppressed(rawLines: string[], lineNum: number, ruleId: string): boolean {
    const current = rawLines[lineNum - 1] ?? '';
    const prev = rawLines[lineNum - 2] ?? '';
    const check = (line: string, marker: string): boolean => {
      const idx = line.indexOf(marker);
      if (idx === -1) return false;
      const tail = line.slice(idx + marker.length);
      return tail.trim() === '' || new RegExp(`\\b${ruleId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(tail) || /\ball\b/.test(tail);
    };
    return check(current, 'codesentinel-ignore') || check(prev, 'codesentinel-ignore-next-line');
  }
}
