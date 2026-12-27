import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import type { CodeEdge, CodeNode, ParsedFile } from './types.js';
import { lineNumberAt, stripCommentsAndStrings, toPosix, truncate } from './utils.js';

type AddEdge = (sourceId: string, targetId: string, type: CodeEdge['type'], line: number) => void;
type PythonClass = { id: string; name: string; indent: number };

function pythonImports(line: string): string[] | undefined {
  const fromImport = line.match(/^\s*from\s+([a-zA-Z0-9_.]+)\s+import\s+/);
  if (fromImport) return [fromImport[1]];
  const plainImport = line.match(/^\s*import\s+([a-zA-Z0-9_.,\s]+)/);
  return plainImport?.[1].split(',').map((module) => module.trim().split(/\s+as\s+/)[0].trim()).filter(Boolean);
}

const SQL_TABLE_REF_REGEX =
  /\b(?:FROM|JOIN|INTO|UPDATE)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b/gi;
const SQL_KEYWORDS = new Set([
  'select',
  'where',
  'set',
  'values',
  'inner',
  'left',
  'right',
  'outer',
  'cross',
  'on',
  'as',
  'lateral',
  'unnest',
  'each',
  'dual',
  'only',
]);

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all']);
const NOISE_CALLS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'typeof',
  'sizeof',
  'new',
  'super',
  'require',
  'print',
  'len',
  'range',
  'make',
  'append',
  'delete',
  'close',
  'panic',
  'recover',
  'cap',
  'int',
  'str',
  'float',
  'bool',
  'list',
  'dict',
  'set',
  'tuple',
  'isinstance',
  'enumerate',
  'zip',
  'map',
  'filter',
  'sum',
  'min',
  'max',
  'sorted',
  'String',
  'Number',
  'Boolean',
  'Array',
  'Object',
  'Promise',
  'Error',
  'Map',
  'Set',
  'RegExp',
  'Date',
  'JSON',
  'Math',
  'console',
]);

export class CodeParser {
  public parseFile(filePath: string, rootDir: string): ParsedFile {
    const relativePath = toPosix(path.relative(rootDir, filePath));
    if (!fs.existsSync(filePath)) {
      return { nodes: [], edges: [] };
    }
    const content = fs.readFileSync(filePath, 'utf-8');
    return this.parseContent(relativePath, content);
  }

  public parseContent(relativePath: string, content: string): ParsedFile {
    const ext = path.extname(relativePath).toLowerCase();
    if (ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs') {
      return this.parseTypeScript(relativePath, content, ext);
    }
    if (ext === '.py') return this.parsePython(relativePath, content);
    if (ext === '.go') return this.parseGo(relativePath, content);
    if (ext === '.sql') return this.parseSQL(relativePath, content);
    return { nodes: [], edges: [] };
  }

  private parseTypeScript(filePath: string, content: string, ext: string): ParsedFile {
    const scriptKind =
      ext === '.tsx'
        ? ts.ScriptKind.TSX
        : ext === '.jsx'
          ? ts.ScriptKind.JSX
          : ext === '.js' || ext === '.mjs' || ext === '.cjs'
            ? ts.ScriptKind.JS
            : ts.ScriptKind.TS;

    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKind);
    const nodes: CodeNode[] = [];
    const edges: CodeEdge[] = [];
    const seenEdges = new Set<string>();

    const addEdge = (sourceId: string, targetId: string, type: CodeEdge['type'], line: number): void => {
      if (!targetId || sourceId === targetId) return;
      const key = `${sourceId}|${targetId}|${type}`;
      if (seenEdges.has(key)) return;
      seenEdges.add(key);
      edges.push({ sourceId, targetId, type, line });
    };

    const getLine = (node: ts.Node): number =>
      sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
    const getEndLine = (node: ts.Node): number =>
      sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;

    const isExported = (node: ts.Node): boolean => {
      if (!ts.canHaveModifiers(node)) return false;
      const mods = ts.getModifiers(node);
      return !!mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    };

    const getDocstring = (node: ts.Node): string | undefined => {
      const jsDocs = (node as { jsDoc?: ts.JSDoc[] }).jsDoc;
      if (!jsDocs?.length) return undefined;
      const comment = jsDocs[jsDocs.length - 1].comment;
      if (typeof comment === 'string' && comment.trim()) return truncate(comment.trim(), 200);
      return undefined;
    };

    const visitCallsAndSql = (scopeNode: ts.Node, ownerId: string): void => {
      const walk = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) {
          const line = getLine(n);
          // Dynamic import('...')
          if (n.expression.kind === ts.SyntaxKind.ImportKeyword && n.arguments.length > 0) {
            const arg = n.arguments[0];
            if (ts.isStringLiteralLike(arg)) {
              addEdge(filePath, arg.text, 'imports', line);
            }
          } else if (ts.isIdentifier(n.expression)) {
            const callee = n.expression.text;
            if (callee === 'require' && n.arguments.length > 0 && ts.isStringLiteralLike(n.arguments[0])) {
              addEdge(filePath, n.arguments[0].text, 'imports', line);
            } else if (!NOISE_CALLS.has(callee)) {
              addEdge(ownerId, `CALL:${callee}`, 'calls', line);
            }
          } else if (ts.isPropertyAccessExpression(n.expression)) {
            const method = n.expression.name.text;
            const objText = n.expression.expression.getText(sf);
            // Express/Fastify/Hono route registration
            if (
              HTTP_METHODS.has(method.toLowerCase()) &&
              n.arguments.length >= 2 &&
              ts.isStringLiteralLike(n.arguments[0]) &&
              n.arguments[0].text.startsWith('/')
            ) {
              const verb = method.toUpperCase();
              const route = n.arguments[0].text;
              nodes.push({
                id: `${filePath}:ENDPOINT:${verb}:${route}`,
                filePath,
                name: `${verb} ${route}`,
                type: 'endpoint',
                startLine: line,
                endLine: getEndLine(n),
                exported: true,
                complexity: 1,
              });
            } else if (!NOISE_CALLS.has(method) && objText !== 'console' && objText !== 'Math' && objText !== 'JSON') {
              addEdge(ownerId, `CALL:${method}`, 'calls', line);
            }
          }
        } else if (ts.isStringLiteralLike(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
          this.extractSqlRefs(n.text, ownerId, getLine(n), addEdge);
        } else if (ts.isTemplateExpression(n)) {
          const text = [n.head.text, ...n.templateSpans.map((s) => s.literal.text)].join(' ? ');
          this.extractSqlRefs(text, ownerId, getLine(n), addEdge);
        }
        ts.forEachChild(n, walk);
      };
      walk(scopeNode);
    };

    const visit = (node: ts.Node, currentClassId?: string): void => {
      // Static imports
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        addEdge(filePath, node.moduleSpecifier.text, 'imports', getLine(node));
        return;
      }
      // Re-exports: export { x } from './y'
      if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        addEdge(filePath, node.moduleSpecifier.text, 'imports', getLine(node));
        return;
      }

      // Functions
      if (ts.isFunctionDeclaration(node) && node.name) {
        const name = node.name.text;
        const id = `${filePath}:${name}`;
        nodes.push({
          id,
          filePath,
          name,
          type: 'function',
          startLine: getLine(node),
          endLine: getEndLine(node),
          exported: isExported(node),
          complexity: this.computeTsComplexity(node.body),
          docstring: getDocstring(node),
        });
        if (node.body) visitCallsAndSql(node.body, id);
        return;
      }

      // Arrow / function expressions bound to const/let/var
      if (ts.isVariableStatement(node)) {
        const exported = isExported(node);
        for (const decl of node.declarationList.declarations) {
          if (
            ts.isIdentifier(decl.name) &&
            decl.initializer &&
            (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
          ) {
            const name = decl.name.text;
            const id = `${filePath}:${name}`;
            nodes.push({
              id,
              filePath,
              name,
              type: 'function',
              startLine: getLine(decl),
              endLine: getEndLine(decl),
              exported,
              complexity: this.computeTsComplexity(decl.initializer.body),
              docstring: getDocstring(node),
            });
            visitCallsAndSql(decl.initializer.body, id);
          }
        }
        return;
      }

      // Classes
      if (ts.isClassDeclaration(node) && node.name) {
        const name = node.name.text;
        const classId = `${filePath}:${name}`;
        nodes.push({
          id: classId,
          filePath,
          name,
          type: 'class',
          startLine: getLine(node),
          endLine: getEndLine(node),
          exported: isExported(node),
          complexity: 1,
          docstring: getDocstring(node),
        });

        for (const hc of node.heritageClauses ?? []) {
          const edgeType = hc.token === ts.SyntaxKind.ExtendsKeyword ? 'extends' : 'implements';
          for (const t of hc.types) {
            const targetName = t.expression.getText(sf);
            addEdge(classId, `TYPE:${targetName}`, edgeType, getLine(t));
          }
        }

        for (const member of node.members) {
          if (ts.isMethodDeclaration(member) && member.name) {
            const mName = member.name.getText(sf);
            const mId = `${classId}.${mName}`;
            nodes.push({
              id: mId,
              filePath,
              name: `${name}.${mName}`,
              type: 'method',
              startLine: getLine(member),
              endLine: getEndLine(member),
              exported: isExported(node),
              complexity: this.computeTsComplexity(member.body),
              docstring: getDocstring(member),
            });
            addEdge(classId, mId, 'defines', getLine(member));
            if (member.body) visitCallsAndSql(member.body, mId);
          } else if (ts.isConstructorDeclaration(member) && member.body) {
            visitCallsAndSql(member.body, classId);
          }
        }
        return;
      }

      // Interfaces
      if (ts.isInterfaceDeclaration(node)) {
        const name = node.name.text;
        const id = `${filePath}:${name}`;
        nodes.push({
          id,
          filePath,
          name,
          type: 'interface',
          startLine: getLine(node),
          endLine: getEndLine(node),
          exported: isExported(node),
          complexity: 1,
          docstring: getDocstring(node),
        });
        for (const hc of node.heritageClauses ?? []) {
          for (const t of hc.types) {
            addEdge(id, `TYPE:${t.expression.getText(sf)}`, 'extends', getLine(t));
          }
        }
        return;
      }

      // Type aliases
      if (ts.isTypeAliasDeclaration(node)) {
        const name = node.name.text;
        nodes.push({
          id: `${filePath}:${name}`,
          filePath,
          name,
          type: 'type_alias',
          startLine: getLine(node),
          endLine: getEndLine(node),
          exported: isExported(node),
          complexity: 1,
          docstring: getDocstring(node),
        });
        return;
      }

      // Top-level calls (e.g. app.get('/health', ...))
      if (!currentClassId && ts.isExpressionStatement(node)) {
        visitCallsAndSql(node, filePath);
        return;
      }

      ts.forEachChild(node, (child) => visit(child, currentClassId));
    };

    visit(sf);
    return { nodes, edges };
  }

  private computeTsComplexity(root?: ts.Node): number {
    if (!root) return 1;
    let complexity = 1;
    const walk = (n: ts.Node): void => {
      // Do not fold nested function/method bodies into the enclosing function's complexity.
      if (
        n !== root &&
        (ts.isFunctionDeclaration(n) ||
          ts.isFunctionExpression(n) ||
          ts.isArrowFunction(n) ||
          ts.isMethodDeclaration(n))
      ) {
        return;
      }
      switch (n.kind) {
        case ts.SyntaxKind.IfStatement:
        case ts.SyntaxKind.ForStatement:
        case ts.SyntaxKind.ForInStatement:
        case ts.SyntaxKind.ForOfStatement:
        case ts.SyntaxKind.WhileStatement:
        case ts.SyntaxKind.DoStatement:
        case ts.SyntaxKind.CaseClause:
        case ts.SyntaxKind.CatchClause:
        case ts.SyntaxKind.ConditionalExpression:
          complexity++;
          break;
        case ts.SyntaxKind.BinaryExpression: {
          const op = (n as ts.BinaryExpression).operatorToken.kind;
          if (
            op === ts.SyntaxKind.AmpersandAmpersandToken ||
            op === ts.SyntaxKind.BarBarToken ||
            op === ts.SyntaxKind.QuestionQuestionToken
          ) {
            complexity++;
          }
          break;
        }
      }
      ts.forEachChild(n, walk);
    };
    walk(root);
    return complexity;
  }

  private parsePython(filePath: string, content: string): ParsedFile {
    const nodes: CodeNode[] = [];
    const edges: CodeEdge[] = [];
    const seenEdges = new Set<string>();
    const rawLines = content.split('\n');
    const cleanContent = stripCommentsAndStrings(content, 'python');
    const cleanLines = cleanContent.split('\n');

    const addEdge = (sourceId: string, targetId: string, type: CodeEdge['type'], line: number): void => {
      if (!targetId || sourceId === targetId) return;
      const key = `${sourceId}|${targetId}|${type}`;
      if (seenEdges.has(key)) return;
      seenEdges.add(key);
      edges.push({ sourceId, targetId, type, line });
    };

    let currentClass: PythonClass | undefined;

    for (let i = 0; i < rawLines.length; i++) {
      const line = rawLines[i];
      const lineNum = i + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = line.search(/\S/);

      if (currentClass && indent <= currentClass.indent && !trimmed.startsWith('@')) {
        currentClass = undefined;
      }

      const imports = pythonImports(line);
      if (imports) {
        for (const module of imports) addEdge(filePath, module, 'imports', lineNum);
        continue;
      }

      // FastAPI / Flask route decorators
      const routeMatch = line.match(/^\s*@[a-zA-Z0-9_]+\.(get|post|put|delete|patch|route)\s*\(\s*['"]([^'"]+)['"]/i);
      if (routeMatch) {
        const verb = routeMatch[1].toUpperCase();
        const route = routeMatch[2];
        nodes.push({
          id: `${filePath}:ENDPOINT:${verb}:${route}`,
          filePath,
          name: `${verb} ${route}`,
          type: 'endpoint',
          startLine: lineNum,
          endLine: lineNum,
          exported: true,
          complexity: 1,
        });
        continue;
      }

      const classNode = this.parsePythonClass(filePath, rawLines, i, addEdge);
      if (classNode) {
        nodes.push(classNode);
        currentClass = { id: classNode.id, name: classNode.name, indent };
        continue;
      }

      // Function / method definition
      const defMatch = line.match(/^(\s*)(?:async\s+)?def\s+([a-zA-Z0-9_]+)\s*\(/);
      if (defMatch) {
        nodes.push(this.parsePythonFunction(filePath, defMatch[2], rawLines, cleanLines, i, currentClass, addEdge));
      }
    }

    return { nodes, edges };
  }

  private parsePythonClass(filePath: string, rawLines: string[], index: number, addEdge: AddEdge): CodeNode | undefined {
    const match = rawLines[index].match(/^\s*class\s+([a-zA-Z0-9_]+)(?:\(([^)]*)\))?\s*:/);
    if (!match) return;
    const name = match[1];
    const bases = match[2]?.split(',').map((base) => base.trim()).filter(Boolean) ?? [];
    const id = `${filePath}:${name}`;
    const startLine = index + 1;
    for (const base of bases) addEdge(id, `TYPE:${base}`, 'extends', startLine);
    return {
      id,
      filePath,
      name,
      type: 'class',
      startLine,
      endLine: this.estimateIndentedEndLine(rawLines, index),
      exported: !name.startsWith('_'),
      complexity: 1,
    };
  }

  private parsePythonFunction(
    filePath: string,
    name: string,
    rawLines: string[],
    cleanLines: string[],
    index: number,
    owner: PythonClass | undefined,
    addEdge: AddEdge,
  ): CodeNode {
    const lineNum = index + 1;
    const endLine = this.estimateIndentedEndLine(rawLines, index);
    const bodyClean = cleanLines.slice(lineNum, endLine).join('\n');
    const bodyRaw = rawLines.slice(lineNum, endLine).join('\n');
    const id = owner ? `${owner.id}.${name}` : `${filePath}:${name}`;

    if (owner) addEdge(owner.id, id, 'defines', lineNum);
    this.extractTextCalls(bodyClean, id, lineNum, addEdge);
    this.extractSqlRefs(bodyRaw, id, lineNum, addEdge);

    return {
      id,
      filePath,
      name: owner ? `${owner.name}.${name}` : name,
      type: owner ? 'method' : 'function',
      startLine: lineNum,
      endLine,
      exported: !name.startsWith('_'),
      complexity: this.computeBranchComplexity(bodyClean, 'python'),
    };
  }

  private parseGo(filePath: string, content: string): ParsedFile {
    const nodes: CodeNode[] = [];
    const edges: CodeEdge[] = [];
    const seenEdges = new Set<string>();
    const rawLines = content.split('\n');
    const cleanContent = stripCommentsAndStrings(content, 'c-like');
    const cleanLines = cleanContent.split('\n');

    const addEdge = (sourceId: string, targetId: string, type: CodeEdge['type'], line: number): void => {
      if (!targetId || sourceId === targetId) return;
      const key = `${sourceId}|${targetId}|${type}`;
      if (seenEdges.has(key)) return;
      seenEdges.add(key);
      edges.push({ sourceId, targetId, type, line });
    };

    // Single and block imports
    const singleImport = /^import\s+(?:[a-zA-Z0-9_]+\s+)?["`]([^"`]+)["`]/gm;
    let match: RegExpExecArray | null;
    while ((match = singleImport.exec(content)) !== null) {
      addEdge(filePath, match[1], 'imports', lineNumberAt(content, match.index));
    }
    const blockImport = /import\s*\(([\s\S]*?)\)/g;
    while ((match = blockImport.exec(content)) !== null) {
      const baseLine = lineNumberAt(content, match.index);
      const innerLines = match[1].split('\n');
      innerLines.forEach((il, idx) => {
        const m = il.match(/["`]([^"`]+)["`]/);
        if (m) addEdge(filePath, m[1], 'imports', baseLine + idx);
      });
    }

    for (let i = 0; i < cleanLines.length; i++) {
      const line = cleanLines[i];
      const lineNum = i + 1;

      const funcMatch = line.match(/^func\s+(?:\([^)]*\)\s+)?([a-zA-Z0-9_]+)\s*\(/);
      if (funcMatch) {
        const name = funcMatch[1];
        const endLine = this.estimateBraceEndLine(cleanLines, i);
        const bodyClean = cleanLines.slice(i + 1, endLine).join('\n');
        const bodyRaw = rawLines.slice(i + 1, endLine).join('\n');
        const id = `${filePath}:${name}`;
        nodes.push({
          id,
          filePath,
          name,
          type: 'function',
          startLine: lineNum,
          endLine,
          exported: /^[A-Z]/.test(name),
          complexity: this.computeBranchComplexity(bodyClean, 'go'),
        });
        this.extractTextCalls(bodyClean, id, lineNum, addEdge);
        this.extractSqlRefs(bodyRaw, id, lineNum, addEdge);
        continue;
      }

      const typeMatch = line.match(/^type\s+([a-zA-Z0-9_]+)\s+(struct|interface)\b/);
      if (typeMatch) {
        const name = typeMatch[1];
        const kind = typeMatch[2];
        const endLine = this.estimateBraceEndLine(cleanLines, i);
        nodes.push({
          id: `${filePath}:${name}`,
          filePath,
          name,
          type: kind === 'struct' ? 'class' : 'interface',
          startLine: lineNum,
          endLine,
          exported: /^[A-Z]/.test(name),
          complexity: 1,
        });
      }
    }

    return { nodes, edges };
  }

  private parseSQL(filePath: string, content: string): ParsedFile {
    const nodes: CodeNode[] = [];
    const edges: CodeEdge[] = [];
    const clean = stripCommentsAndStrings(content, 'sql', true);

    const tableRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-zA-Z0-9_"`]+\.)?([a-zA-Z0-9_"`]+)\s*\(([\s\S]*?)\);/gi;
    let match: RegExpExecArray | null;
    while ((match = tableRegex.exec(clean)) !== null) {
      const tableName = match[1].replace(/["`]/g, '');
      const startLine = lineNumberAt(clean, match.index);
      const endLine = lineNumberAt(clean, match.index + match[0].length);
      const tableId = `${filePath}:TABLE:${tableName}`;
      nodes.push({
        id: tableId,
        filePath,
        name: tableName,
        type: 'table',
        startLine,
        endLine,
        exported: true,
        complexity: 1,
      });

      const refRegex = /REFERENCES\s+(?:[a-zA-Z0-9_"`]+\.)?([a-zA-Z0-9_"`]+)/gi;
      let refMatch: RegExpExecArray | null;
      while ((refMatch = refRegex.exec(match[2])) !== null) {
        const refTable = refMatch[1].replace(/["`]/g, '');
        if (refTable !== tableName) {
          edges.push({
            sourceId: tableId,
            targetId: `TABLE:${refTable}`,
            type: 'queries',
            line: startLine,
          });
        }
      }
    }

    return { nodes, edges };
  }

  private extractTextCalls(
    cleanBody: string,
    ownerId: string,
    baseLine: number,
    addEdge: AddEdge,
  ): void {
    const callRegex = /\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = callRegex.exec(cleanBody)) !== null) {
      const callee = m[1];
      if (NOISE_CALLS.has(callee)) continue;
      const line = baseLine + lineNumberAt(cleanBody, m.index) - 1;
      addEdge(ownerId, `CALL:${callee}`, 'calls', line);
    }
  }

  private extractSqlRefs(
    text: string,
    ownerId: string,
    line: number,
    addEdge: AddEdge,
  ): void {
    if (!/\b(SELECT|INSERT|UPDATE|DELETE)\b/i.test(text)) return;
    SQL_TABLE_REF_REGEX.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SQL_TABLE_REF_REGEX.exec(text)) !== null) {
      const tbl = m[1];
      if (!SQL_KEYWORDS.has(tbl.toLowerCase()) && tbl.length > 1) {
        addEdge(ownerId, `TABLE:${tbl}`, 'queries', line);
      }
    }
  }

  private computeBranchComplexity(cleanBody: string, lang: 'python' | 'go'): number {
    const pattern =
      lang === 'python'
        ? /\b(if|elif|for|while|except|and|or)\b/g
        : /\b(if|for|case|select)\b|&&|\|\|/g;
    const matches = cleanBody.match(pattern);
    return 1 + (matches?.length ?? 0);
  }

  private estimateBraceEndLine(cleanLines: string[], startIndex: number): number {
    let braceCount = 0;
    let started = false;
    for (let i = startIndex; i < cleanLines.length; i++) {
      const line = cleanLines[i];
      for (const ch of line) {
        if (ch === '{') {
          braceCount++;
          started = true;
        } else if (ch === '}') {
          braceCount--;
        }
      }
      if (started && braceCount <= 0) return i + 1;
    }
    return Math.min(startIndex + 25, cleanLines.length);
  }

  private estimateIndentedEndLine(lines: string[], startIndex: number): number {
    const initialIndent = lines[startIndex].search(/\S/);
    for (let i = startIndex + 1; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (lines[i].search(/\S/) <= initialIndent) return i;
    }
    return lines.length;
  }
}
