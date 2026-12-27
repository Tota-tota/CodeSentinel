import { getRefDiff, getStagedDiff, isGitRepository } from './git.js';
import { CodeGraph } from './graph.js';
import { SASTEngine } from './sast.js';
import type {
  BlastRadiusResult,
  CodeReviewSuggestion,
  DiffFile,
  PromptContextStats,
  ReviewReport,
  SASTFinding,
  Severity,
} from './types.js';
import { severityRank, truncate } from './utils.js';

export interface ReviewOptions {
  mode?: 'full' | 'staged' | 'diff';
  diffRef?: string;
  useLLM?: boolean;
  /** Optional graph instance to reuse an already indexed CodeGraph. */
  graph?: CodeGraph;
}

export interface CompactPromptBundle {
  prompt: string;
  stats: PromptContextStats;
}

export class HybridReviewer {
  private readonly sast = new SASTEngine();

  public async review(rootDir: string, options: ReviewOptions = {}): Promise<ReviewReport> {
    const mode = options.mode ?? 'full';
    const ownsGraph = !options.graph;
    const graph = options.graph ?? new CodeGraph(rootDir);

    try {
      graph.indexRepository();
      const health = graph.getArchitectureHealth();

      let diffFiles: DiffFile[] = [];
      let onlyLines: Map<string, Set<number>> | undefined;

      if (mode === 'staged' || mode === 'diff') {
        if (!isGitRepository(rootDir)) {
          throw new Error(`Not a git repository: ${rootDir}`);
        }
        diffFiles = mode === 'staged' ? getStagedDiff(rootDir) : getRefDiff(rootDir, options.diffRef ?? 'HEAD~1...HEAD');
        onlyLines = new Map<string, Set<number>>();
        for (const df of diffFiles) {
          if (df.status === 'deleted') continue;
          onlyLines.set(df.filePath, new Set(df.addedLines));
        }
      }

      const findings = this.sast.scanRepository(rootDir, {
        config: graph.getConfig(),
        onlyLines,
        nodes: graph.getAllNodes(),
      });

      const blastRadiusSummary = this.computeBlastSummary(graph, mode, diffFiles, findings);

      const riskSummary = {
        critical: findings.filter((f) => f.severity === 'CRITICAL').length,
        error: findings.filter((f) => f.severity === 'ERROR').length,
        warning: findings.filter((f) => f.severity === 'WARNING').length,
        info: findings.filter((f) => f.severity === 'INFO').length,
      };

      const overallScore = this.computeScore(riskSummary, blastRadiusSummary, health.circularDependencies.length);
      const grade = this.scoreToGrade(overallScore);

      const suggestions: CodeReviewSuggestion[] = findings.slice(0, 20).map((f) => ({
        filePath: f.filePath,
        lineRange: [f.line, f.line],
        title: `${f.ruleId}: ${f.ruleName}`,
        problem: f.message,
        suggestedPatch: f.recommendation,
        severity: f.severity,
        source: 'SAST',
      }));

      const contextBundle = this.buildCompactPrompt(findings, blastRadiusSummary, diffFiles);
      let llmUsed = false;
      let llmProvider: string | undefined;

      if (options.useLLM) {
        const llmResult = await this.runOptionalLLM(contextBundle.prompt);
        if (llmResult) {
          llmUsed = true;
          llmProvider = llmResult.provider;
          suggestions.push(...llmResult.suggestions);
        }
      }

      return {
        timestamp: new Date().toISOString(),
        repositoryPath: rootDir,
        mode,
        diffRef: options.diffRef,
        overallScore,
        grade,
        riskSummary,
        findings,
        suggestions,
        blastRadiusSummary,
        healthSummary: {
          deadNodesCount: health.deadCode.length,
          cyclesCount: health.circularDependencies.length,
          highComplexityCount: health.complexityHotspots.length,
        },
        llmUsed,
        llmProvider,
        promptContext: contextBundle.stats,
      };
    } finally {
      if (ownsGraph) graph.close();
    }
  }

  private computeBlastSummary(
    graph: CodeGraph,
    mode: 'full' | 'staged' | 'diff',
    diffFiles: DiffFile[],
    findings: SASTFinding[],
  ): BlastRadiusResult[] {
    const targetFiles = new Set<string>();
    if (mode !== 'full') {
      for (const df of diffFiles) targetFiles.add(df.filePath);
    } else {
      for (const f of findings.slice(0, 10)) targetFiles.add(f.filePath);
      for (const gm of graph.getArchitectureHealth().godModules.slice(0, 5)) {
        targetFiles.add(gm.filePath);
      }
    }

    const results: BlastRadiusResult[] = [];
    for (const file of Array.from(targetFiles).slice(0, 10)) {
      results.push(graph.analyzeBlastRadius(file, 3));
    }
    return results.sort((a, b) => b.totalImpactCount - a.totalImpactCount);
  }

  public computeScore(
    risk: { critical: number; error: number; warning: number; info: number },
    blast: BlastRadiusResult[],
    cyclesCount: number,
  ): number {
    let score = 100;
    score -= risk.critical * 20;
    score -= risk.error * 10;
    score -= Math.min(risk.warning * 2, 24);
    score -= Math.min(risk.info * 0.5, 6);
    score -= Math.min(cyclesCount * 4, 12);
    const highBlast = blast.filter((b) => b.riskLevel === 'CRITICAL' || b.riskLevel === 'HIGH').length;
    score -= Math.min(highBlast * 2, 8);
    return Math.max(0, Math.min(100, Math.round(score)));
  }

  private scoreToGrade(score: number): ReviewReport['grade'] {
    if (score >= 90) return 'A';
    if (score >= 80) return 'B';
    if (score >= 65) return 'C';
    if (score >= 50) return 'D';
    return 'F';
  }

  /**
   * Builds a token-efficient review prompt containing ONLY findings, changed hunks,
   * and graph blast-radius summaries rather than dumping whole files.
   */
  public buildCompactPrompt(
    findings: SASTFinding[],
    blast: BlastRadiusResult[],
    diffFiles: DiffFile[],
  ): CompactPromptBundle {
    const sections: string[] = [
      'Review the following targeted code changes, SAST findings, and dependency blast radius.',
      'Return JSON array of suggestions: [{"filePath","lineRange":[start,end],"title","problem","suggestedPatch","severity":"INFO|WARNING|ERROR|CRITICAL"}].',
    ];

    const files = new Set<string>();
    const symbols = new Set<string>();

    if (findings.length > 0) {
      sections.push('## SAST Findings');
      for (const f of findings.slice(0, 25)) {
        files.add(f.filePath);
        sections.push(`- [${f.severity}] ${f.ruleId} ${f.filePath}:${f.line} — ${f.message}\n  ${f.snippet}`);
      }
    }

    if (blast.length > 0) {
      sections.push('## Blast Radius');
      for (const b of blast.slice(0, 10)) {
        files.add(b.filePath);
        symbols.add(b.targetSymbol);
        for (const a of b.affectedSymbols.slice(0, 5)) symbols.add(a.node.name);
        sections.push(
          `- ${b.targetSymbol} (${b.riskLevel}, ${b.totalImpactCount} impacted across ${b.affectedFiles.length} files)`,
        );
      }
    }

    if (diffFiles.length > 0) {
      sections.push('## Diff Hunks');
      for (const df of diffFiles.slice(0, 10)) {
        files.add(df.filePath);
        sections.push(`### ${df.filePath} (${df.status})\n${truncate(df.patch, 1500)}`);
      }
    }

    const prompt = sections.join('\n\n');
    return {
      prompt,
      stats: {
        includedFiles: files.size,
        includedSymbols: symbols.size,
        promptChars: prompt.length,
        estimatedTokens: Math.ceil(prompt.length / 4),
      },
    };
  }

  private async runOptionalLLM(
    prompt: string,
  ): Promise<{ provider: string; suggestions: CodeReviewSuggestion[] } | null> {
    const openaiKey = process.env.OPENAI_API_KEY;
    const geminiKey = process.env.GEMINI_API_KEY;
    const anthropicKey = process.env.ANTHROPIC_API_KEY;

    try {
      if (openaiKey) {
        const baseUrl = (process.env.OPENAI_BASE_URL ?? 'https://api.openai.com/v1').replace(/\/$/, '');
        const model = process.env.OPENAI_MODEL ?? 'gpt-4o-mini';
        const res = await fetch(`${baseUrl}/chat/completions`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${openaiKey}`,
          },
          body: JSON.stringify({
            model,
            messages: [{ role: 'user', content: prompt }],
            temperature: 0.1,
          }),
          signal: AbortSignal.timeout(25_000),
        });
        if (!res.ok) return null;
        const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
        const text = data.choices?.[0]?.message?.content ?? '';
        return { provider: `openai:${model}`, suggestions: parseLLMSuggestions(text) };
      }

      if (geminiKey) {
        const model = process.env.GEMINI_MODEL ?? 'gemini-2.5-flash';
        const res = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(geminiKey)}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              contents: [{ parts: [{ text: prompt }] }],
              generationConfig: { temperature: 0.1 },
            }),
            signal: AbortSignal.timeout(25_000),
          },
        );
        if (!res.ok) return null;
        const data = (await res.json()) as {
          candidates?: { content?: { parts?: { text?: string }[] } }[];
        };
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
        return { provider: `gemini:${model}`, suggestions: parseLLMSuggestions(text) };
      }

      if (anthropicKey) {
        const model = process.env.ANTHROPIC_MODEL ?? 'claude-3-5-sonnet-latest';
        const res = await fetch('https://api.anthropic.com/v1/messages', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-api-key': anthropicKey,
            'anthropic-version': '2023-06-01',
          },
          body: JSON.stringify({
            model,
            max_tokens: 1200,
            messages: [{ role: 'user', content: prompt }],
          }),
          signal: AbortSignal.timeout(25_000),
        });
        if (!res.ok) return null;
        const data = (await res.json()) as { content?: { text?: string }[] };
        const text = data.content?.[0]?.text ?? '';
        return { provider: `anthropic:${model}`, suggestions: parseLLMSuggestions(text) };
      }
    } catch {
      return null;
    }
    return null;
  }
}

export function parseLLMSuggestions(text: string): CodeReviewSuggestion[] {
  const jsonMatch = text.match(/\[[\s\S]*\]/);
  if (!jsonMatch) return [];
  try {
    const arr = JSON.parse(jsonMatch[0]) as Partial<CodeReviewSuggestion>[];
    if (!Array.isArray(arr)) return [];
    const validSev = new Set<Severity>(['INFO', 'WARNING', 'ERROR', 'CRITICAL']);
    return arr
      .filter((s) => typeof s.filePath === 'string' && typeof s.title === 'string' && typeof s.problem === 'string')
      .map((s) => ({
        filePath: s.filePath!,
        lineRange:
          Array.isArray(s.lineRange) && s.lineRange.length === 2
            ? [Number(s.lineRange[0]) || 1, Number(s.lineRange[1]) || 1]
            : [1, 1],
        title: s.title!,
        problem: s.problem!,
        suggestedPatch: typeof s.suggestedPatch === 'string' ? s.suggestedPatch : '',
        severity: s.severity && validSev.has(s.severity) ? s.severity : 'WARNING',
        source: 'HYBRID' as const,
      }));
  } catch {
    return [];
  }
}

export function hasFailingFinding(findings: SASTFinding[], threshold?: Severity): boolean {
  if (!threshold) return false;
  const minRank = severityRank(threshold);
  return findings.some((f) => severityRank(f.severity) >= minRank);
}

export function formatTextReport(report: ReviewReport): string {
  const lines: string[] = [
    `CodeSentinel Review — Score: ${report.overallScore}/100 (Grade ${report.grade})`,
    `Mode: ${report.mode}${report.diffRef ? ` (${report.diffRef})` : ''} | LLM: ${report.llmUsed ? report.llmProvider : 'off (deterministic SAST + graph)'}`,
    `Summary: ${report.riskSummary.critical} critical, ${report.riskSummary.error} error, ${report.riskSummary.warning} warning, ${report.riskSummary.info} info`,
  ];

  if (report.healthSummary) {
    lines.push(
      `Architecture: ${report.healthSummary.deadNodesCount} dead candidates, ${report.healthSummary.cyclesCount} circular deps, ${report.healthSummary.highComplexityCount} high-complexity symbols`,
    );
  }
  if (report.promptContext) {
    lines.push(
      `Compact context: ${report.promptContext.includedFiles} files, ${report.promptContext.includedSymbols} symbols (~${report.promptContext.estimatedTokens} tokens)`,
    );
  }

  if (report.findings.length === 0) {
    lines.push('\nNo findings detected.');
  } else {
    lines.push('\nFindings:');
    for (const f of report.findings) {
      lines.push(`  [${f.severity}] ${f.ruleId} ${f.filePath}:${f.line} — ${f.message}`);
      lines.push(`    Fix: ${f.recommendation}`);
    }
  }

  if (report.blastRadiusSummary.length > 0) {
    lines.push('\nTop Blast Radius:');
    for (const b of report.blastRadiusSummary.slice(0, 5)) {
      lines.push(
        `  [${b.riskLevel}] ${b.targetSymbol} — ${b.totalImpactCount} impacted across ${b.affectedFiles.length} file(s)`,
      );
    }
  }

  return lines.join('\n');
}

export function formatMarkdownReport(report: ReviewReport): string {
  const lines: string[] = [
    `## CodeSentinel Review — **${report.overallScore}/100 (Grade ${report.grade})**`,
    '',
    `| Critical | Error | Warning | Info | Mode | LLM |`,
    `| :---: | :---: | :---: | :---: | :---: | :---: |`,
    `| ${report.riskSummary.critical} | ${report.riskSummary.error} | ${report.riskSummary.warning} | ${report.riskSummary.info} | \`${report.mode}\` | ${report.llmUsed ? report.llmProvider : 'SAST + Graph'} |`,
    '',
  ];

  if (report.findings.length > 0) {
    lines.push('### Findings', '', '| Severity | Rule | Location | Message |', '| --- | --- | --- | --- |');
    for (const f of report.findings) {
      const msg = f.message.replace(/\|/g, '\\|');
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${f.filePath}:${f.line}\` | ${msg} |`);
    }
    lines.push('');
  } else {
    lines.push('No SAST findings detected.', '');
  }

  if (report.blastRadiusSummary.length > 0) {
    lines.push('### Blast Radius', '', '| Risk | Target | Impacted Symbols | Impacted Files |', '| --- | --- | ---: | ---: |');
    for (const b of report.blastRadiusSummary.slice(0, 8)) {
      lines.push(`| ${b.riskLevel} | \`${b.targetSymbol}\` | ${b.totalImpactCount} | ${b.affectedFiles.length} |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Emits SARIF 2.1.0 JSON compatible with GitHub Code Scanning / Security tab.
 */
export function formatSarifReport(report: ReviewReport): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: 'error' | 'warning' | 'note' };
    }
  >();

  const toLevel = (s: Severity): 'error' | 'warning' | 'note' =>
    s === 'CRITICAL' || s === 'ERROR' ? 'error' : s === 'WARNING' ? 'warning' : 'note';

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleName,
        shortDescription: { text: f.ruleName },
        help: { text: f.recommendation },
        defaultConfiguration: { level: toLevel(f.severity) },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CodeSentinel',
            version: '1.0.0',
            informationUri: 'https://github.com/codesentinel/code-sentinel',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toLevel(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: { startLine: f.line, startColumn: f.column || 1 },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
