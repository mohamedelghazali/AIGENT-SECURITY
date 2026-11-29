import {
  createConnection,
  TextDocuments,
  Diagnostic,
  DiagnosticSeverity,
  ProposedFeatures,
  TextDocumentSyncKind,
} from 'vscode-languageserver/node';
import { TextDocument } from 'vscode-languageserver-textdocument';
import * as fs from 'fs';
import * as path from 'path';

export type RawRule = {
  name: string;
  pattern: string;
  severity: 'error' | 'warning';
  message: string;
};

export type Rule = {
  name: string;
  pattern: RegExp;
  severity: 'error' | 'warning';
  message: string;
};

const MAX_LINE_LENGTH = 20000;
const MAX_MATCHES_PER_LINE = 256;

function isSafeRegularFile(candidate: string): boolean {
  try {
    const lstat = fs.lstatSync(candidate);
    if (lstat.isSymbolicLink() || !lstat.isFile()) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function isRawRule(entry: unknown): entry is RawRule {
  if (typeof entry !== 'object' || entry === null) {
    return false;
  }
  const record = entry as Record<string, unknown>;
  return (
    typeof record.name === 'string' &&
    typeof record.pattern === 'string' &&
    (record.severity === 'error' || record.severity === 'warning') &&
    typeof record.message === 'string'
  );
}

export function resolveRulesPath(baseDir: string = __dirname, explicitPath?: string): string {
  const configured = explicitPath ?? process.env.AIGENT_SEC_LSP_RULES_PATH;
  const candidates: string[] = [];
  if (configured && configured.trim().length > 0) {
    candidates.push(path.resolve(configured.trim()));
  }
  candidates.push(path.resolve(baseDir, '..', 'rules.json'));
  candidates.push(path.resolve(baseDir, 'rules.json'));
  candidates.push(path.resolve(baseDir, '..', '..', '..', 'tools', 'aigent-sec-lsp', 'rules.json'));

  for (const candidate of candidates) {
    if (isSafeRegularFile(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Unable to locate regular non-symlinked AIGENT-SEC LSP rules.json (checked: ${candidates.join(', ')})`
  );
}

export function compileRules(
  entries: unknown,
  onError: (message: string) => void = (msg: string) => console.error(msg)
): Rule[] {
  if (!Array.isArray(entries)) {
    onError('AIGENT-SEC LSP rules payload must be a JSON array.');
    return [];
  }
  const compiled: Rule[] = [];
  for (const entry of entries) {
    if (!isRawRule(entry)) {
      onError('Skipping malformed AIGENT-SEC LSP rule entry.');
      continue;
    }
    try {
      compiled.push({
        name: entry.name,
        pattern: new RegExp(entry.pattern, 'g'),
        severity: entry.severity,
        message: entry.message,
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      onError(`Skipping invalid regex in rule '${entry.name}': ${detail}`);
    }
  }
  return compiled;
}

export function loadRules(
  baseDir: string = __dirname,
  explicitPath?: string,
  onError: (message: string) => void = (msg: string) => console.error(msg)
): Rule[] {
  try {
    const rulesFile = resolveRulesPath(baseDir, explicitPath);
    const rawText = fs.readFileSync(rulesFile, 'utf-8');
    const parsed: unknown = JSON.parse(rawText);
    return compileRules(parsed, onError);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    onError(`Failed to load AIGENT-SEC LSP rules: ${detail}`);
    return [];
  }
}

export function validate(text: string, activeRules: Rule[]): Diagnostic[] {
  const diags: Diagnostic[] = [];
  const lines = text.split(/\r?\n/);
  for (const rule of activeRules) {
    for (let i = 0; i < lines.length; i++) {
      const fullLine = lines[i];
      const line = fullLine.length > MAX_LINE_LENGTH ? fullLine.slice(0, MAX_LINE_LENGTH) : fullLine;
      rule.pattern.lastIndex = 0;
      let matchCount = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(line)) !== null) {
        if (match[0].length === 0) {
          if (match.index >= line.length) {
            break;
          }
          rule.pattern.lastIndex = match.index + 1;
          continue;
        }
        diags.push({
          severity: rule.severity === 'error' ? DiagnosticSeverity.Error : DiagnosticSeverity.Warning,
          range: {
            start: { line: i, character: match.index },
            end: { line: i, character: match.index + match[0].length },
          },
          message: `[AIGENT-SEC ${rule.name}] ${rule.message}`,
          source: 'aigent-sec',
        });
        matchCount++;
        if (matchCount >= MAX_MATCHES_PER_LINE) {
          break;
        }
      }
    }
  }
  return diags;
}

export function runSelfCheck(baseDir: string = __dirname): { ok: boolean; ruleCount: number; diagnostics: number } {
  const errors: string[] = [];
  const loaded = loadRules(baseDir, undefined, (msg: string) => errors.push(msg));
  if (errors.length > 0 || loaded.length === 0) {
    throw new Error(`LSP self-check failed to load rules: ${errors.join('; ') || '0 rules loaded'}`);
  }
  const sampleDiags = validate('const out = eval(userInput);\n', loaded);
  if (!sampleDiags.some((d) => typeof d.message === 'string' && d.message.includes('eval_usage'))) {
    throw new Error('LSP self-check failed to detect eval_usage diagnostic.');
  }
  const zeroWidthRules = compileRules([
    { name: 'zero_width', pattern: '(?=eval)|a*', severity: 'warning', message: 'Zero-width test.' },
  ]);
  validate('eval(x)', zeroWidthRules);
  return { ok: true, ruleCount: loaded.length, diagnostics: sampleDiags.length };
}

export function startServer(): void {
  const connection = createConnection(ProposedFeatures.all);
  const documents = new TextDocuments(TextDocument);
  const startupErrors: string[] = [];
  const rules = loadRules(__dirname, undefined, (msg: string) => startupErrors.push(msg));

  connection.onInitialize(() => {
    for (const err of startupErrors) {
      connection.console.error(err);
    }
    return {
      capabilities: {
        textDocumentSync: TextDocumentSyncKind.Incremental,
      },
    };
  });

  documents.onDidChangeContent((change) => {
    try {
      const diags = validate(change.document.getText(), rules);
      connection.sendDiagnostics({ uri: change.document.uri, diagnostics: diags });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      connection.console.error(`AIGENT-SEC LSP validation error: ${detail}`);
    }
  });

  documents.listen(connection);
  connection.listen();
}

if (require.main === module) {
  if (process.argv.includes('--self-check')) {
    try {
      const report = runSelfCheck(__dirname);
      process.stdout.write(`${JSON.stringify(report)}\n`);
      process.exit(0);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      process.stderr.write(`AIGENT-SEC LSP self-check FAILED: ${detail}\n`);
      process.exit(1);
    }
  } else if (process.env.AIGENT_SEC_LSP_NO_LISTEN !== '1') {
    startServer();
  }
}
