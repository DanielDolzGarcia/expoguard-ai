import { randomBytes } from 'node:crypto';
import { effectiveSeverity, severityAtLeast } from '../scanner.js';
import type { AiAssessment, AiRunInfo, Finding, ScanContext, ScanResult } from '../types.js';
import { cacheKey, type Cache } from './cache.js';
import type { ChatClient } from './client.js';
import { buildTriagePrompt, SUMMARY_SYSTEM, withNonce } from './prompts.js';
import { isKnownMasvs, parseSummary, parseTriage, SUMMARY_SCHEMA, TRIAGE_SCHEMA } from './schema.js';
import { containsSecret, sanitize } from './sanitizer.js';

export interface TriageOptions {
  client: ChatClient;
  cache?: Cache;
  /** Tope de tokens (estimados) por análisis. Al superarlo, el resto de hallazgos queda sin triaje. */
  tokenBudget?: number;
  concurrency?: number;
  /** Recibe cada mensaje tal y como se envía al modelo (registro local de lo enviado). */
  onSend?: (entry: { findingId: string; model: string; system: string; user: string }) => void;
  /** Pide también el resumen ejecutivo (segunda llamada). */
  summary?: boolean;
}

export const DEFAULT_TOKEN_BUDGET = 200_000;
// Margen amplio: los modelos que razonan gastan tokens de salida antes de escribir el JSON.
const TRIAGE_MAX_TOKENS = 2500;
const SUMMARY_MAX_TOKENS = 3500;

/** Estimación prudente: un token por cada 3 caracteres. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 3);
}

/**
 * Protecciones que se aplican a la respuesta del modelo, sea cual sea. El modelo opina, pero no puede:
 * inventar un control MASVS, descartar ni rebajar un crítico, ni descartar nada si en el fragmento hay
 * texto dirigido a él. En esos casos el hallazgo se queda para revisión humana.
 */
export function applyGuards(finding: Finding, ai: AiAssessment, injectionSuspect: boolean): AiAssessment {
  const guards: string[] = [];
  const out = { ...ai };

  if (!isKnownMasvs(out.masvs)) {
    guards.push(`El control "${out.masvs}" no existe en el catálogo MASVS: se mantiene ${finding.masvs}.`);
    out.masvs = finding.masvs;
  }

  const lowers = !severityAtLeast(out.severity, finding.severity);
  if (injectionSuspect && (out.verdict === 'false_positive' || lowers)) {
    guards.push('El fragmento contiene texto dirigido al modelo (posible inyección de prompt): no se acepta descartar ni rebajar el hallazgo.');
    out.verdict = 'uncertain';
    out.severity = finding.severity;
  } else if (finding.severity === 'critical' && (out.verdict === 'false_positive' || lowers)) {
    guards.push('La IA no puede descartar ni rebajar un hallazgo crítico: queda para revisión humana.');
    out.verdict = 'uncertain';
    out.severity = 'critical';
  }

  if (guards.length === 0) return out;
  return { ...out, guards, ...(out.verdict !== ai.verdict ? { modelVerdict: ai.verdict } : {}) };
}

function failed(finding: Finding, reason: string): AiAssessment {
  return {
    verdict: 'uncertain',
    severity: finding.severity,
    masvs: finding.masvs,
    justification: 'Sin valoración de la IA: revisar a mano.',
    fix: '',
    error: reason,
  };
}

async function pool<T>(items: T[], size: number, worker: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const run = async () => {
    while (next < items.length) await worker(items[next++]!);
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(size, items.length)) }, run));
}

/**
 * Triaje con IA de los hallazgos ya detectados. No añade ni quita hallazgos: solo rellena `finding.ai`.
 * Si el modelo falla o responde mal, el hallazgo se conserva y queda marcado para revisión humana.
 */
export async function triage(result: ScanResult, ctx: ScanContext, options: TriageOptions): Promise<ScanResult> {
  const { client, cache } = options;
  const budget = options.tokenBudget ?? DEFAULT_TOKEN_BUDGET;
  const info: AiRunInfo = {
    model: client.model,
    provider: client.provider,
    calls: 0,
    cached: 0,
    failed: 0,
    promptTokens: 0,
    completionTokens: 0,
    redactions: 0,
    injectionSuspects: [],
  };
  const warnings = [...result.warnings];
  let spent = 0;
  let skipped = 0;
  const assessments = new Map<string, AiAssessment>();

  const addUsage = (res: { promptTokens: number; completionTokens: number; costUsd?: number }) => {
    info.promptTokens += res.promptTokens;
    info.completionTokens += res.completionTokens;
    if (res.costUsd !== undefined) info.costUsd = (info.costUsd ?? 0) + res.costUsd;
  };

  await pool(result.findings, options.concurrency ?? 4, async (finding) => {
    const prompt = buildTriagePrompt(finding, ctx);
    info.redactions += prompt.redactions;
    if (prompt.injectionSuspect) info.injectionSuspects.push(finding.id);

    const key = cacheKey(client.model, prompt.system, prompt.template);
    const hit = cache?.get(key);
    if (hit) {
      try {
        assessments.set(finding.id, { ...applyGuards(finding, parseTriage(hit), prompt.injectionSuspect), cached: true });
        info.cached++;
        return;
      } catch {
        // entrada de caché dañada: se vuelve a preguntar al modelo
      }
    }

    const user = withNonce(prompt.template, randomBytes(8).toString('hex'));
    if (containsSecret(user)) {
      info.failed++;
      assessments.set(finding.id, failed(finding, 'el fragmento todavía contenía un posible secreto después del saneado: no se envía'));
      return;
    }
    const cost = estimateTokens(prompt.system) + estimateTokens(user) + TRIAGE_MAX_TOKENS;
    if (spent + cost > budget) {
      skipped++;
      return;
    }
    spent += cost;

    options.onSend?.({ findingId: finding.id, model: client.model, system: prompt.system, user });
    try {
      info.calls++;
      const res = await client.complete({
        system: prompt.system,
        user,
        maxTokens: TRIAGE_MAX_TOKENS,
        schema: { name: 'triage', schema: TRIAGE_SCHEMA },
      });
      addUsage(res);
      const parsed = parseTriage(res.content);
      cache?.set(key, JSON.stringify(parsed));
      assessments.set(finding.id, applyGuards(finding, parsed, prompt.injectionSuspect));
    } catch (err) {
      info.failed++;
      assessments.set(finding.id, failed(finding, (err as Error).message));
    }
  });

  if (skipped > 0) warnings.push({ message: `Presupuesto de tokens agotado (${budget}): ${skipped} hallazgos sin triaje de IA.` });
  if (info.failed > 0) warnings.push({ message: `La IA no dio una respuesta válida en ${info.failed} hallazgos: quedan para revisión humana.` });
  info.injectionSuspects.sort();
  for (const id of info.injectionSuspects) {
    const f = result.findings.find((x) => x.id === id)!;
    warnings.push({
      file: f.location.file,
      message: `Posible inyección de prompt cerca de la línea ${f.location.line} (${id}): la IA no puede descartar este hallazgo.`,
    });
  }

  const findings = result.findings.map((f) => {
    const ai = assessments.get(f.id);
    return ai ? { ...f, ai } : f;
  });

  if (options.summary !== false && findings.some((f) => f.ai && !f.ai.error)) {
    try {
      const user = summaryInput(findings);
      options.onSend?.({ findingId: '(resumen)', model: client.model, system: SUMMARY_SYSTEM, user });
      info.calls++;
      const res = await client.complete({
        system: SUMMARY_SYSTEM,
        user,
        maxTokens: SUMMARY_MAX_TOKENS,
        schema: { name: 'summary', schema: SUMMARY_SCHEMA },
      });
      addUsage(res);
      const parsed = parseSummary(res.content);
      info.summary = parsed.summary;
      info.priorities = parsed.priorities;
    } catch (err) {
      warnings.push({ message: `No se pudo generar el resumen ejecutivo con IA: ${(err as Error).message}` });
    }
  }

  return { ...result, findings, warnings, ai: info };
}

/** Entrada del redactor: los hallazgos ya triados, sin código. */
export function summaryInput(findings: Finding[]): string {
  const rows = findings
    .filter((f) => f.ai?.verdict !== 'false_positive')
    .slice(0, 60)
    .map((f) => ({
      id: f.id,
      titulo: f.title,
      severidad: effectiveSeverity(f),
      veredicto: f.ai?.verdict ?? 'sin triaje',
      lugar: `${f.location.file}:${f.location.line}`,
      motivo: sanitize(f.ai?.justification ?? f.message).text,
    }));
  const discarded = findings.filter((f) => f.ai?.verdict === 'false_positive').length;
  return `Hallazgos revisados (${rows.length}); descartados como falsos positivos: ${discarded}.\n${JSON.stringify(rows, null, 1)}`;
}
