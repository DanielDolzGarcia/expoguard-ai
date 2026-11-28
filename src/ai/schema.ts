import { readFileSync } from 'node:fs';
import { SEVERITIES, VERDICTS, type AiAssessment, type Severity, type Verdict } from '../types.js';

// La entrega 1 preveía Zod. Para dos objetos pequeños no compensa añadir una dependencia:
// la validación se hace a mano y es igual de estricta (tipos, valores permitidos y longitudes).

// eslint-disable-next-line security/detect-non-literal-fs-filename -- fichero del propio paquete
const catalog = JSON.parse(readFileSync(new URL('../../data/masvs.json', import.meta.url), 'utf8')) as {
  masvs: Record<string, string>;
};

export function isKnownMasvs(id: string): boolean {
  return Object.hasOwn(catalog.masvs, id);
}

export const TRIAGE_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict', 'severity', 'masvs', 'justification', 'fix'],
  properties: {
    verdict: { type: 'string', enum: [...VERDICTS] },
    severity: { type: 'string', enum: [...SEVERITIES] },
    masvs: { type: 'string' },
    justification: { type: 'string' },
    fix: { type: 'string' },
  },
} as const;

export const SUMMARY_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['summary', 'priorities'],
  properties: {
    summary: { type: 'string' },
    priorities: { type: 'array', items: { type: 'string' } },
  },
} as const;

export class InvalidModelOutput extends Error {}

/**
 * Saca el primer objeto JSON de la respuesta. Algunos modelos lo envuelven en ```json o escriben
 * antes su razonamiento (<think>...</think>), así que se busca la primera llave y su cierre.
 */
export function extractJsonObject(raw: string): Record<string, unknown> {
  const text = raw.replace(/<think>[\s\S]{0,20000}?<\/think>/g, '');
  const start = text.indexOf('{');
  if (start === -1) throw new InvalidModelOutput('la respuesta no contiene un objeto JSON');
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i++) {
    const ch = text.charAt(i);
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') inString = true;
    else if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text.slice(start, i + 1));
      } catch {
        throw new InvalidModelOutput('el JSON de la respuesta no es válido');
      }
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) break;
      return parsed as Record<string, unknown>;
    }
  }
  throw new InvalidModelOutput('el JSON de la respuesta está incompleto');
}

/** Texto del modelo listo para mostrarse: una sola línea, sin caracteres de control y con longitud máxima. */
export function cleanText(value: unknown, field: string, max: number): string {
  if (typeof value !== 'string') throw new InvalidModelOutput(`"${field}" no es un texto`);
  // eslint-disable-next-line no-control-regex -- se eliminan a propósito los caracteres de control
  const text = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], field: string): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) {
    throw new InvalidModelOutput(`"${field}" no es uno de los valores permitidos`);
  }
  return value as T;
}

/** Valida la respuesta del triaje. Lanza InvalidModelOutput si no cumple el formato. */
export function parseTriage(raw: string): AiAssessment {
  const obj = extractJsonObject(raw);
  const verdict: Verdict = oneOf(obj['verdict'], VERDICTS, 'verdict');
  const severity: Severity = oneOf(obj['severity'], SEVERITIES, 'severity');
  const justification = cleanText(obj['justification'], 'justification', 400);
  if (justification.length === 0) throw new InvalidModelOutput('"justification" está vacío');
  return {
    verdict,
    severity,
    masvs: cleanText(obj['masvs'], 'masvs', 40),
    justification,
    fix: cleanText(obj['fix'] ?? '', 'fix', 400),
  };
}

export interface ExecutiveSummary {
  summary: string;
  priorities: string[];
}

export function parseSummary(raw: string): ExecutiveSummary {
  const obj = extractJsonObject(raw);
  const summary = cleanText(obj['summary'], 'summary', 900);
  if (summary.length === 0) throw new InvalidModelOutput('"summary" está vacío');
  const list = Array.isArray(obj['priorities']) ? obj['priorities'] : [];
  return { summary, priorities: list.slice(0, 5).map((p) => cleanText(p, 'priorities', 250)) };
}
