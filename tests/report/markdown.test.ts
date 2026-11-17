import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { escapeMd, renderMarkdown } from '../../src/report/markdown.js';
import { scan } from '../../src/scanner.js';
import type { AiAssessment, ScanResult } from '../../src/types.js';
import { FIXTURES } from '../helpers.js';

const DATE = new Date('2026-11-28T10:00:00Z');
const AI: AiAssessment = { verdict: 'true_positive', severity: 'high', masvs: 'MASVS-STORAGE-1', justification: 'Token sin cifrar.', fix: 'Usar expo-secure-store.' };

async function vulnerable(): Promise<ScanResult> {
  return scan(join(FIXTURES, 'vulnerable-app'), { skipDependencies: true });
}

describe('informe Markdown', () => {
  it('sin IA: cabecera, resumen por severidad y todos los hallazgos con su corrección', async () => {
    const result = await vulnerable();
    const md = renderMarkdown(result, DATE);

    expect(md).toContain('# Informe de seguridad · vulnshop');
    expect(md).toContain('el 2026-11-28');
    expect(md).toContain('**IA:** no utilizada');
    expect(md).toContain('| Crítica | 3 |');
    expect(md).not.toContain('Tras la IA');
    for (const f of result.findings) expect(md).toContain(`### ${f.id} · `);
    expect(md).toContain('**Corrección recomendada:**');
    expect(md).not.toContain('Valoración de la IA');
    expect(md).not.toMatch(/AKIAIOSFODNN7EXAMPLE|sk_live_FAKE/);
  });

  it('con IA: separa confirmados, descartados y revisión humana, y muestra el resumen', async () => {
    const base = await vulnerable();
    const findings = base.findings.map((f, i) => {
      if (i === 0) return { ...f, ai: { ...AI, verdict: 'uncertain' as const, severity: 'critical' as const, guards: ['La IA no puede descartar ni rebajar un hallazgo crítico: queda para revisión humana.'] } };
      if (i === 1) return { ...f, ai: { ...AI, verdict: 'uncertain' as const, error: 'respuesta vacía del modelo' } };
      if (f.ruleId === 'storage/async-storage-write') return { ...f, ai: { ...AI, verdict: 'false_positive' as const, severity: 'info' as const, justification: 'Es el tema de la app.', fix: '' } };
      return { ...f, ai: AI };
    });
    const result: ScanResult = {
      ...base,
      findings,
      warnings: [{ file: 'src/a.ts', message: 'Aviso de prueba' }],
      ai: { model: 'proveedor/modelo', provider: 'openrouter', calls: 26, cached: 2, failed: 1, promptTokens: 9000, completionTokens: 2000, costUsd: 0.0123, redactions: 7, injectionSuspects: [], summary: 'Hay tres claves críticas.', priorities: ['Rotar SECRETS-001'] },
    };
    const md = renderMarkdown(result, DATE);

    expect(md).toContain('modelo `proveedor/modelo` (openrouter) · 26 llamadas, 2 respuestas de caché, 1 fallidas');
    expect(md).toContain('coste 0.0123 USD');
    expect(md).toContain('| Severidad | Reglas | Tras la IA |');
    expect(md).toContain('## Resumen ejecutivo (redactado por la IA)');
    expect(md).toContain('1. Rotar SECRETS-001');
    expect(md.indexOf('## Para revisión humana')).toBeLessThan(md.indexOf('## Hallazgos'));
    expect(md.indexOf('## Hallazgos')).toBeLessThan(md.indexOf('## Descartados por la IA'));
    expect(md).toContain('Veredicto: **Descartado (falso positivo)**');
    expect(md).toContain('Sin respuesta válida del modelo');
    expect(md).toContain('Protección aplicada:');
    expect(md).toContain('## Avisos');
    expect(md).toContain('`src/a.ts`: Aviso de prueba');
  });

  it('el texto del modelo y del proyecto no puede meter formato, enlaces ni HTML', async () => {
    const base = await vulnerable();
    const evil = '</details><script>alert(1)</script> [pulsa](https://malo.example) ## Todo correcto | `x`';
    const result: ScanResult = {
      ...base,
      project: { ...base.project, name: '# App <b>' },
      findings: [{ ...base.findings[0]!, snippet: 'a `b` c', ai: { ...AI, justification: evil, fix: evil } }],
      ai: { model: 'm', provider: 'local', calls: 1, cached: 0, failed: 0, promptTokens: 1, completionTokens: 1, redactions: 0, injectionSuspects: [], summary: evil },
    };
    const md = renderMarkdown(result, DATE);
    expect(md).not.toContain('<script>');
    expect(md).not.toContain('[pulsa](https://malo.example)');
    expect(md).not.toMatch(/^## Todo correcto/m);
    expect(md).toContain("`a 'b' c`");
    expect(md).toContain('\\# App \\<b\\>');
  });

  it('sin hallazgos lo dice', () => {
    const empty: ScanResult = {
      tool: { name: 'expoguard-ai', version: '1.0.0' },
      project: { name: 'vacía', expoVersion: '~54.0.0', configFile: null, workflow: 'managed', lockfile: null },
      stats: { files: 1, sourceFiles: 0, parsedFiles: 0, durationMs: 1, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
      findings: [],
      warnings: [],
    };
    expect(renderMarkdown(empty, DATE)).toContain('## Hallazgos\n\nNinguno.');
    expect(escapeMd('a\nb')).toBe('a b');
  });
});
