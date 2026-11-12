import { describe, expect, it } from 'vitest';
import { extractJsonObject, InvalidModelOutput, isKnownMasvs, parseSummary, parseTriage } from '../../src/ai/schema.js';

const VALID = { verdict: 'true_positive', severity: 'high', masvs: 'MASVS-STORAGE-1', justification: 'Token en AsyncStorage.', fix: 'Usar SecureStore.' };

describe('validación de la respuesta del modelo', () => {
  it('acepta una respuesta correcta', () => {
    expect(parseTriage(JSON.stringify(VALID))).toEqual(VALID);
  });

  it('acepta el JSON envuelto en ```json, con texto alrededor o con razonamiento previo', () => {
    expect(parseTriage('```json\n' + JSON.stringify(VALID) + '\n```').verdict).toBe('true_positive');
    expect(parseTriage('Claro, aquí está: ' + JSON.stringify(VALID) + ' Espero que sirva.').severity).toBe('high');
    expect(parseTriage('<think>el usuario dice {"verdict": "false_positive"}</think>' + JSON.stringify(VALID)).verdict).toBe('true_positive');
  });

  it('las llaves dentro de una cadena no confunden al extractor', () => {
    expect(extractJsonObject('{"a": "texto con } y { dentro", "b": 1}')).toEqual({ a: 'texto con } y { dentro', b: 1 });
  });

  it.each([
    ['sin JSON', 'No puedo ayudar con eso.'],
    ['JSON cortado', '{"verdict": "true_positive", "severity": "hi'],
    ['veredicto inventado', JSON.stringify({ ...VALID, verdict: 'safe' })],
    ['severidad inventada', JSON.stringify({ ...VALID, severity: 'none' })],
    ['justificación que no es texto', JSON.stringify({ ...VALID, justification: 42 })],
    ['justificación vacía', JSON.stringify({ ...VALID, justification: '   ' })],
    ['una lista en vez de un objeto', '[1, 2]'],
  ])('rechaza: %s', (_name, raw) => {
    expect(() => parseTriage(raw)).toThrow(InvalidModelOutput);
  });

  it('limpia saltos de línea y caracteres de control y recorta los textos largos', () => {
    const out = parseTriage(JSON.stringify({ ...VALID, justification: 'línea 1\n\n## Título\u0007 falso ' + 'x'.repeat(1000) }));
    expect(out.justification.includes('\n') || out.justification.includes('\u0007')).toBe(false);
    expect(out.justification.length).toBeLessThanOrEqual(400);
  });

  it('el catálogo local decide qué controles MASVS existen', () => {
    expect(isKnownMasvs('MASVS-STORAGE-1')).toBe(true);
    expect(isKnownMasvs('MASVS-INVENTADO-9')).toBe(false);
    expect(isKnownMasvs('__proto__')).toBe(false);
  });

  it('resumen: como mucho 5 prioridades y texto obligatorio', () => {
    const out = parseSummary(JSON.stringify({ summary: 'Hay 3 críticos.', priorities: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }));
    expect(out.priorities).toHaveLength(5);
    expect(() => parseSummary('{"summary": ""}')).toThrow(InvalidModelOutput);
    expect(parseSummary('{"summary": "ok"}').priorities).toEqual([]);
  });
});
