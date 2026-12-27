export type SymbolType =
  | 'function'
  | 'class'
  | 'interface'
  | 'method'
  | 'type_alias'
  | 'endpoint'
  | 'table';

export type EdgeType =
  | 'calls'
  | 'imports'
  | 'extends'
  | 'implements'
  | 'defines'
  | 'queries';

export interface CodeNode {
  id: string; // e.g. "src/core/parser.ts:parseFile"
  filePath: string;
  name: string;
  type: SymbolType;
  startLine: number;
  endLine: number;
  exported: boolean;
  complexity: number;
  docstring?: string;
}

export interface CodeEdge {
  sourceId: string;
  targetId: string;
  type: EdgeType;
  line: number;
}

export interface ParsedFile {
  nodes: CodeNode[];
  edges: CodeEdge[];
}

export interface FileRecord {
  filePath: string;
  hash: string;
  mtimeMs: number;
  language: string;
}

export interface IndexSummary {
  rootDir: string;
  indexedFiles: number;
  skippedFiles: number;
  removedFiles: number;
  totalFiles: number;
  totalNodes: number;
  totalEdges: number;
  durationMs: number;
}

export interface GraphStats {
  totalFiles: number;
  totalNodes: number;
  totalEdges: number;
  deadNodesCount: number;
  highComplexityCount: number;
  cyclesCount: number;
  byLanguage: Record<string, number>;
  bySymbolType: Record<string, number>;
}

export interface BlastRadiusImpact {
  node: Omit<CodeNode, 'type'> & { type: SymbolType | 'file' };
  distance: number;
  path: string[];
  edgeTypes: EdgeType[];
}

export interface BlastRadiusResult {
  targetId: string;
  targetSymbol: string;
  filePath: string;
  affectedSymbols: BlastRadiusImpact[];
  affectedFiles: string[];
  totalImpactCount: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface ArchitectureHealth {
  stats: GraphStats;
  deadCode: CodeNode[];
  circularDependencies: string[][];
  complexityHotspots: CodeNode[];
  godModules: { filePath: string; fanIn: number; fanOut: number; symbols: number }[];
}

export interface SearchHit {
  node: CodeNode;
  score: number;
  matchedOn: string[];
}

export type Severity = 'INFO' | 'WARNING' | 'ERROR' | 'CRITICAL';

export type FindingCategory = 'security' | 'quality';

export interface FindingCounts {
  critical: number;
  error: number;
  warning: number;
  info: number;
}

export interface SASTFinding {
  category?: FindingCategory;
  ruleId: string;
  ruleName: string;
  filePath: string;
  line: number;
  column: number;
  severity: Severity;
  cwe?: string;
  message: string;
  snippet: string;
  recommendation: string;
}

export interface CodeReviewSuggestion {
  filePath: string;
  lineRange: [number, number];
  title: string;
  problem: string;
  suggestedPatch: string;
  severity: Severity;
  source: 'SAST' | 'LLM' | 'HYBRID';
}

export interface DiffFile {
  filePath: string;
  previousPath?: string;
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  addedLines: number[];
  hunks: { startLine: number; lineCount: number }[];
  patch: string;
}

export interface PromptContextStats {
  includedFiles: number;
  includedSymbols: number;
  promptChars: number;
  estimatedTokens: number;
}

export interface ReviewReport {
  timestamp: string;
  repositoryPath: string;
  mode: 'full' | 'staged' | 'diff';
  diffRef?: string;
  overallScore: number; // 0 - 100
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  riskSummary: FindingCounts;
  categorySummary?: Record<FindingCategory, FindingCounts>;
  findings: SASTFinding[];
  suggestions: CodeReviewSuggestion[];
  blastRadiusSummary: BlastRadiusResult[];
  healthSummary?: {
    deadNodesCount: number;
    cyclesCount: number;
    highComplexityCount: number;
  };
  llmUsed: boolean;
  llmProvider?: string;
  promptContext?: PromptContextStats;
}

export interface CustomRuleConfig {
  category?: FindingCategory;
  id: string;
  name: string;
  pattern: string;
  severity: Severity;
  message: string;
  recommendation: string;
  cwe?: string;
  extensions?: string[];
}

export interface SentinelConfig {
  ignore: string[];
  maxFileSizeBytes: number;
  complexityThreshold: number;
  disabledRules: string[];
  customRules: CustomRuleConfig[];
}
