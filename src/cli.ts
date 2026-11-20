#!/usr/bin/env node
import { appendFileSync, writeFileSync } from 'node:fs';
import { EOL } from 'node:os';
import { styleText } from 'node:util';
import { Command, Option } from 'commander';
import { effectiveSeverity, scanWithContext, severityAtLeast, VERSION } from './scanner.js';
import { defaultCacheDir, fileCache } from './ai/cache.js';
import { AiConfigError, createChatClient, resolveAiConfig } from './ai/client.js';
import { DEFAULT_TOKEN_BUDGET, triage } from './ai/triage.js';
import { renderMarkdown } from './report/markdown.js';
import { ExpoProjectError } from './ingest/project.js';
import { RULES } from './rules.js';
import { SEVERITIES, type Finding, type ScanResult, type Severity } from './types.js';

type Style = Parameters<typeof styleText>[0];

const SEVERITY_STYLE: Record<Severity, Style> = {
  critical: ['bgRed', 'white', 'bold'],
  high: ['red', 'bold'],
  medium: 'yellow',
  low: 'cyan',
  info: 'gray',
};

function paint(style: Style, text: string): string {
  return process.stdout.isTTY ? styleText(style, text) : text;
}

const VERDICT_TEXT = { true_positive: 'confirmado', false_positive: 'descartado', uncertain: 'revisar a mano' } as const;

function printFinding(f: Finding): void {
  const shownSeverity = effectiveSeverity(f);
  // eslint-disable-next-line security/detect-object-injection -- clave de tipo Severity
  const sev = paint(SEVERITY_STYLE[shownSeverity], `[${shownSeverity.toUpperCase()}]`.padEnd(10));
  console.log(`${sev} ${f.id}  ${f.title}`);
  console.log(`           ${f.location.file}:${f.location.line}  (${f.ruleId} · ${f.masvs} · ${f.owasp})`);
  console.log(`           ${f.message}`);
  if (f.snippet) console.log(paint('gray', `           > ${f.snippet}`));
  if (f.ai) {
    const changed = shownSeverity !== f.severity ? ` (la regla decía ${f.severity})` : '';
    console.log(paint('magenta', `           IA: ${VERDICT_TEXT[f.ai.verdict]}${changed}. ${f.ai.error ?? f.ai.justification}`));
    for (const g of f.ai.guards ?? []) console.log(paint('magenta', `           Protección: ${g}`));
  }
  console.log();
}

function printHuman(result: ScanResult, minSeverity: Severity): void {
  const p = result.project;
  console.log(paint('bold', `ExpoGuard AI v${result.tool.version}`) + `  ·  ${p.name} (expo ${p.expoVersion}, ${p.workflow})`);
  console.log(
    `Ficheros: ${result.stats.files} (${result.stats.sourceFiles} de código, ${result.stats.parsedFiles} parseados) · ${result.stats.durationMs} ms\n`,
  );

  const shown = result.findings.filter((f) => severityAtLeast(effectiveSeverity(f), minSeverity));
  for (const f of shown) printFinding(f);

  if (result.ai?.summary) {
    console.log(paint('bold', 'Resumen de la IA'));
    console.log(`  ${result.ai.summary}`);
    for (const item of result.ai.priorities ?? []) console.log(`  - ${item}`);
    console.log();
  }

  if (result.warnings.length > 0) {
    console.log(paint('gray', `Avisos (${result.warnings.length}):`));
    for (const w of result.warnings) console.log(paint('gray', `  - ${w.file ? `${w.file}: ` : ''}${w.message}`));
    console.log();
  }

  // eslint-disable-next-line security/detect-object-injection -- s recorre SEVERITIES
  const summary = SEVERITIES.map((s) => `${s}: ${result.stats.bySeverity[s]}`).join('  ');
  console.log(paint('bold', `Total: ${result.findings.length} hallazgos`) + `  (${summary})`);
  if (result.ai) {
    const a = result.ai;
    const count = (v: string) => result.findings.filter((f) => f.ai?.verdict === v).length;
    const cost = a.costUsd !== undefined ? `, ${a.costUsd.toFixed(4)} USD` : '';
    console.log(
      paint('magenta', `IA (${a.model}): ${count('true_positive')} confirmados, ${count('false_positive')} descartados, ${count('uncertain')} para revisar`) +
        paint('gray', `  ·  ${a.calls} llamadas, ${a.cached} de caché, ${a.promptTokens + a.completionTokens} tokens${cost}`),
    );
  } else {
    console.log(paint('gray', 'IA no utilizada (sin OPENROUTER_API_KEY o con --no-ai): análisis solo determinista.'));
  }
  if (shown.length < result.findings.length) {
    console.log(paint('gray', `Se ocultan ${result.findings.length - shown.length} por debajo de "${minSeverity}".`));
  }
}

interface ScanCliOptions {
  json?: boolean;
  output?: string;
  skipDeps?: boolean;
  failOn: Severity;
  minSeverity: Severity;
  ai: boolean;
  model?: string;
  report?: string;
  aiLog?: string;
  cache: boolean;
  aiBudget: string;
}

const program = new Command();
program
  .name('expoguard')
  .description('Audita la seguridad del código fuente de apps React Native con Expo')
  .version(VERSION);

program
  .command('scan')
  .description('Analiza un proyecto Expo')
  .argument('[path]', 'ruta del proyecto', '.')
  .option('--json', 'escribe el resultado en JSON por la salida estándar')
  .option('-o, --output <file>', 'guarda el resultado JSON en un fichero')
  .option('--skip-deps', 'no ejecuta npm audit (análisis sin red)')
  .option('--no-ai', 'análisis solo determinista: no se envía nada a ningún modelo')
  .option('--model <id>', 'modelo de OpenRouter para el triaje (por defecto, EXPOGUARD_MODEL o deepseek/deepseek-v4-flash)')
  .option('--report <file>', 'guarda el informe en Markdown')
  .option('--ai-log <file>', 'guarda en un fichero JSONL todo lo que se envía al modelo')
  .option('--no-cache', 'no usa la caché de respuestas del modelo')
  .option('--ai-budget <tokens>', 'tope de tokens por análisis', String(DEFAULT_TOKEN_BUDGET))
  .addOption(new Option('--fail-on <severity>', 'código de salida 1 si hay hallazgos de esta severidad o más').choices(SEVERITIES).default('high'))
  .addOption(new Option('--min-severity <severity>', 'oculta en consola los hallazgos por debajo').choices(SEVERITIES).default('info'))
  .action(async (path: string, opts: ScanCliOptions) => {
    try {
      const scanned = await scanWithContext(path, { skipDependencies: opts.skipDeps ?? false });
      let result = scanned.result;

      const aiConfig = opts.ai ? resolveAiConfig(process.env, opts.model) : null;
      if (aiConfig && result.findings.length > 0) {
        const budget = Number.parseInt(opts.aiBudget, 10);
        const logFile = opts.aiLog;
        result = await triage(result, scanned.ctx, {
          client: createChatClient(aiConfig),
          cache: opts.cache ? fileCache(defaultCacheDir()) : undefined,
          tokenBudget: Number.isFinite(budget) && budget > 0 ? budget : DEFAULT_TOKEN_BUDGET,
          // Un servidor local atiende las peticiones de una en una.
          concurrency: aiConfig.baseUrl.includes('openrouter.ai') ? 4 : 1,
          // eslint-disable-next-line security/detect-non-literal-fs-filename -- ruta elegida por el usuario
          onSend: logFile ? (entry) => appendFileSync(logFile, `${JSON.stringify(entry)}${EOL}`, 'utf8') : undefined,
        });
      }

      // eslint-disable-next-line security/detect-non-literal-fs-filename -- ruta de salida elegida por el usuario
      if (opts.report) writeFileSync(opts.report, renderMarkdown(result), 'utf8');
      const json = JSON.stringify(result, null, 2);
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- ruta de salida elegida por el usuario
      if (opts.output) writeFileSync(opts.output, json + '\n', 'utf8');
      if (opts.json) console.log(json);
      else printHuman(result, opts.minSeverity);
      process.exitCode = result.findings.some((f) => severityAtLeast(effectiveSeverity(f), opts.failOn)) ? 1 : 0;
    } catch (err) {
      if (err instanceof ExpoProjectError || err instanceof AiConfigError) {
        console.error(`Error: ${err.message}`);
      } else {
        console.error(`Error inesperado: ${(err as Error).stack ?? String(err)}`);
      }
      process.exitCode = 2;
    }
  });

program
  .command('rules')
  .description('Lista las reglas deterministas disponibles')
  .action(() => {
    for (const r of RULES) {
      console.log(`${r.id.padEnd(38)} ${r.severity.padEnd(8)} ${r.masvs.padEnd(19)} ${r.owasp.padEnd(4)} ${r.title}`);
    }
  });

await program.parseAsync();
