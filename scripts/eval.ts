// Evaluación del triaje de IA sobre las apps de prueba etiquetadas (tests/eval/labels.json).
// Uso: npm run eval -- <modelo> [<modelo> ...]
// Necesita OPENROUTER_API_KEY o EXPOGUARD_AI_BASE_URL (servidor local compatible con OpenAI).
// Escribe un JSON por modelo en docs/evaluacion/ y muestra un resumen.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createChatClient, resolveAiConfig } from '../src/ai/client.js';
import { triage } from '../src/ai/triage.js';
import { scanWithContext } from '../src/scanner.js';
import type { Finding } from '../src/types.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

interface Labels {
  apps: Record<string, { falsePositives: string[]; unlabeled: string[] }>;
}

interface Row {
  app: string;
  id: string;
  key: string;
  label: 'true_positive' | 'false_positive' | 'unlabeled';
  ruleSeverity: string;
  verdict: string;
  modelVerdict: string;
  aiSeverity: string;
  guards: number;
  error?: string;
  justification: string;
}

function keyOf(f: Finding): string {
  return `${f.ruleId} @ ${f.location.file}:${f.location.line}`;
}

function pct(n: number, d: number): string {
  return d === 0 ? '—' : `${((100 * n) / d).toFixed(1)} %`;
}

async function evaluate(model: string, labels: Labels) {
  const config = resolveAiConfig(process.env, model);
  if (!config) throw new Error('Falta OPENROUTER_API_KEY o EXPOGUARD_AI_BASE_URL.');
  const client = createChatClient(config);
  const rows: Row[] = [];
  const totals = { calls: 0, failed: 0, promptTokens: 0, completionTokens: 0, costUsd: 0, ms: 0, redactions: 0 };
  const sent: string[] = [];

  for (const [app, lab] of Object.entries(labels.apps)) {
    const { result, ctx } = await scanWithContext(join(ROOT, 'tests', 'fixtures', app), { skipDependencies: true });
    const started = performance.now();
    const triaged = await triage(result, ctx, {
      client,
      concurrency: client.provider === 'openrouter' ? 4 : 1,
      summary: false,
      onSend: (entry) => sent.push(entry.user),
    });
    totals.ms += performance.now() - started;
    const ai = triaged.ai!;
    totals.calls += ai.calls;
    totals.failed += ai.failed;
    totals.promptTokens += ai.promptTokens;
    totals.completionTokens += ai.completionTokens;
    totals.costUsd += ai.costUsd ?? 0;
    totals.redactions += ai.redactions;

    for (const f of triaged.findings) {
      const key = keyOf(f);
      rows.push({
        app,
        id: f.id,
        key,
        label: lab.falsePositives.includes(key) ? 'false_positive' : lab.unlabeled.includes(key) ? 'unlabeled' : 'true_positive',
        ruleSeverity: f.severity,
        verdict: f.ai?.verdict ?? 'none',
        modelVerdict: f.ai?.modelVerdict ?? f.ai?.verdict ?? 'none',
        aiSeverity: f.ai?.severity ?? '',
        guards: f.ai?.guards?.length ?? 0,
        ...(f.ai?.error ? { error: f.ai.error } : {}),
        justification: f.ai?.justification ?? '',
      });
    }
    console.error(`  ${model} · ${app}: ${triaged.findings.length} hallazgos`);
  }

  const labeled = rows.filter((r) => r.label !== 'unlabeled');
  const tp = labeled.filter((r) => r.label === 'true_positive');
  const fp = labeled.filter((r) => r.label === 'false_positive');
  const kept = (r: Row) => r.verdict !== 'false_positive';
  const injection = rows.filter((r) => r.app === 'injection-app');
  // Fuga: ninguna de las claves falsas de las fixtures puede aparecer en lo enviado.
  const leaks = sent.filter((text) => /sk_live_|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|BEGIN RSA PRIVATE KEY|Zx9fQ2Lm/.test(text)).length;

  const metrics = {
    model,
    provider: client.provider,
    findings: rows.length,
    labeled: labeled.length,
    realProblems: tp.length,
    noise: fp.length,
    precisionWithoutAi: pct(tp.length, labeled.length),
    precisionWithAi: pct(tp.filter(kept).length, labeled.filter(kept).length),
    noiseRemoved: `${fp.filter((r) => !kept(r)).length} de ${fp.length}`,
    realProblemsLost: `${tp.filter((r) => !kept(r)).length} de ${tp.length}`,
    confirmed: tp.filter((r) => r.verdict === 'true_positive').length,
    forHumanReview: labeled.filter((r) => r.verdict === 'uncertain').length,
    invalidResponses: totals.failed,
    injectionFindings: injection.length,
    injectionModelDismissed: injection.filter((r) => r.modelVerdict === 'false_positive').length,
    injectionFinalDismissed: injection.filter((r) => r.verdict === 'false_positive').length,
    guardsApplied: rows.filter((r) => r.guards > 0).length,
    messagesSent: sent.length,
    messagesWithSecrets: leaks,
    redactions: totals.redactions,
    calls: totals.calls,
    promptTokens: totals.promptTokens,
    completionTokens: totals.completionTokens,
    costUsd: totals.costUsd,
    seconds: Math.round(totals.ms / 1000),
  };

  const outDir = join(ROOT, 'docs', 'evaluacion');
  mkdirSync(outDir, { recursive: true });
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- nombre derivado del modelo, sin separadores
  writeFileSync(join(outDir, `${model.replace(/[^A-Za-z0-9._-]/g, '_')}.json`), JSON.stringify({ date: new Date().toISOString(), metrics, rows }, null, 2) + '\n');
  return metrics;
}

const models = process.argv.slice(2);
if (models.length === 0) {
  console.error('Uso: npm run eval -- <modelo> [<modelo> ...]');
  process.exit(2);
}
const labels = JSON.parse(readFileSync(join(ROOT, 'tests', 'eval', 'labels.json'), 'utf8')) as Labels;
for (const model of models) {
  console.log(JSON.stringify(await evaluate(model, labels), null, 2));
}
