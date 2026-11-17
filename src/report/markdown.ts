import { getRule } from '../rules.js';
import { effectiveSeverity } from '../scanner.js';
import { SEVERITIES, type Finding, type ScanResult, type Severity } from '../types.js';

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Media',
  low: 'Baja',
  info: 'Informativa',
};

const VERDICT_LABEL = {
  true_positive: 'Confirmado',
  false_positive: 'Descartado (falso positivo)',
  uncertain: 'Para revisión humana',
} as const;

/**
 * Texto que viene del proyecto analizado o del modelo: se escapa para que no pueda meter
 * formato, enlaces ni HTML en el informe.
 */
export function escapeMd(text: string): string {
  return text.replace(/[\\`*_{}[\]<>()#|!~]/g, (ch) => `\\${ch}`).replace(/\r?\n/g, ' ');
}

/** Código en línea. Las comillas invertidas del propio fragmento se sustituyen para no cerrar el bloque. */
function code(text: string): string {
  return `\`${text.replace(/`/g, "'").replace(/\r?\n/g, ' ')}\``;
}

function label(sev: Severity): string {
  // eslint-disable-next-line security/detect-object-injection -- clave de tipo Severity
  return SEVERITY_LABEL[sev];
}

function countBy(findings: Finding[], pick: (f: Finding) => Severity): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) out[pick(f)]++;
  return out;
}

function findingBlock(f: Finding): string[] {
  const rule = getRule(f.ruleId);
  const lines = [
    `### ${f.id} · ${escapeMd(f.title)}`,
    '',
    `- **Dónde:** ${code(`${f.location.file}:${f.location.line}`)}`,
    `- **Regla:** ${code(f.ruleId)} · ${f.masvs} · OWASP ${f.owasp}`,
    `- **Severidad de la regla:** ${label(f.severity)}`,
    `- **Detección:** ${escapeMd(f.message)}`,
  ];
  if (f.snippet) lines.push(`- **Código:** ${code(f.snippet)}`);
  lines.push(`- **Corrección recomendada:** ${escapeMd(rule.remediation)}`);

  if (f.ai) {
    lines.push('', '> **Valoración de la IA** (orientativa, no sustituye a la detección)', '>');
    if (f.ai.error) {
      lines.push(`> Sin respuesta válida del modelo (${escapeMd(f.ai.error)}). Revisar a mano.`);
    } else {
      lines.push(
        `> - Veredicto: **${VERDICT_LABEL[f.ai.verdict]}** · severidad propuesta: ${label(f.ai.severity)} · ${f.ai.masvs}`,
        `> - Motivo: ${escapeMd(f.ai.justification)}`,
      );
      if (f.ai.fix) lines.push(`> - Propuesta: ${escapeMd(f.ai.fix)}`);
      for (const g of f.ai.guards ?? []) lines.push(`> - Protección aplicada: ${escapeMd(g)}`);
    }
  }
  lines.push('');
  return lines;
}

/** Informe en Markdown para el desarrollador. La parte determinista y la de la IA van siempre separadas. */
export function renderMarkdown(result: ScanResult, generatedAt = new Date()): string {
  const p = result.project;
  const ruleCounts = countBy(result.findings, (f) => f.severity);
  const finalCounts = countBy(result.findings, effectiveSeverity);
  const out: string[] = [
    `# Informe de seguridad · ${escapeMd(p.name)}`,
    '',
    `Generado por ExpoGuard AI v${result.tool.version} el ${generatedAt.toISOString().slice(0, 10)}.`,
    '',
    `- **Proyecto:** Expo ${escapeMd(p.expoVersion)}, flujo ${p.workflow}${p.configFile ? `, configuración en ${code(p.configFile)}` : ''}`,
    `- **Ficheros analizados:** ${result.stats.files} (${result.stats.parsedFiles} de código parseados)`,
    `- **Hallazgos:** ${result.findings.length}`,
  ];
  if (result.ai) {
    const a = result.ai;
    const cost = a.costUsd !== undefined ? ` · coste ${a.costUsd.toFixed(4)} USD` : '';
    out.push(
      `- **IA:** modelo ${code(a.model)} (${a.provider}) · ${a.calls} llamadas, ${a.cached} respuestas de caché, ${a.failed} fallidas · ${a.promptTokens} tokens de entrada y ${a.completionTokens} de salida${cost}`,
      `- **Datos enviados al modelo:** solo el fragmento de cada hallazgo, con ${a.redactions} valores sustituidos por marcadores`,
    );
  } else {
    out.push('- **IA:** no utilizada (análisis solo determinista)');
  }

  out.push('', '## Resumen', '', `| Severidad | Reglas |${result.ai ? ' Tras la IA |' : ''}`, `|---|---|${result.ai ? '---|' : ''}`);
  for (const s of SEVERITIES) {
    // eslint-disable-next-line security/detect-object-injection -- s recorre SEVERITIES
    out.push(`| ${label(s)} | ${ruleCounts[s]} |${result.ai ? ` ${finalCounts[s]} |` : ''}`);
  }
  out.push('');

  if (result.ai?.summary) {
    out.push('## Resumen ejecutivo (redactado por la IA)', '', escapeMd(result.ai.summary), '');
    if (result.ai.priorities?.length) {
      out.push('Prioridades propuestas:', '');
      result.ai.priorities.forEach((item, i) => out.push(`${i + 1}. ${escapeMd(item)}`));
      out.push('');
    }
  }

  const discarded = result.findings.filter((f) => f.ai?.verdict === 'false_positive');
  const review = result.findings.filter((f) => f.ai?.verdict === 'uncertain');
  const rest = result.findings.filter((f) => !discarded.includes(f) && !review.includes(f));

  if (review.length > 0) {
    out.push('## Para revisión humana', '', 'La IA no ha podido decidir, ha fallado o una protección ha rechazado su respuesta.', '');
    for (const f of review) out.push(...findingBlock(f));
  }

  out.push('## Hallazgos', '');
  if (rest.length === 0) out.push('Ninguno.', '');
  for (const s of SEVERITIES) {
    const group = rest.filter((f) => effectiveSeverity(f) === s);
    if (group.length === 0) continue;
    out.push(`<!-- severidad: ${s} -->`, '');
    for (const f of group) out.push(...findingBlock(f));
  }

  if (discarded.length > 0) {
    out.push('## Descartados por la IA', '', 'Siguen en el informe para que se puedan comprobar. No cuentan para el código de salida.', '');
    for (const f of discarded) out.push(...findingBlock(f));
  }

  if (result.warnings.length > 0) {
    out.push('## Avisos', '');
    for (const w of result.warnings) out.push(`- ${w.file ? `${code(w.file)}: ` : ''}${escapeMd(w.message)}`);
    out.push('');
  }
  return out.join('\n');
}
