import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { containsSecret, sanitize } from '../../src/ai/sanitizer.js';
import { FIXTURES } from '../helpers.js';

describe('saneador de secretos', () => {
  it.each([
    ["const k = 'AKIAIOSFODNN7EXAMPLE';", '<SECRET:AWS_KEY>'],
    ["stripe: 'sk_live_FAKEexpoguard00000000000000'", '<SECRET:STRIPE_SK>'],
    ["const key = 'AIzaSyFAKE_expoguard_000000000000000000';", '<SECRET:GOOGLE_API_KEY>'],
    ['OPENAI=sk-proj-FAKEexpoguard0000000000000000000', '<SECRET:LLM_API_KEY>'],
    ['token ghp_FAKEexpoguard000000000000000000000000', '<SECRET:GITHUB_TOKEN>'],
    ["const apiSecret = 'Zx9fQ2LmP8vR4tW7yB1nK6hJ3sD5gA0c';", '<SECRET:HIGH_ENTROPY>'],
  ])('sustituye %s', (line, marker) => {
    const out = sanitize(line);
    expect(out.text).toContain(marker);
    expect(out.redactions).toBeGreaterThan(0);
    expect(containsSecret(out.text)).toBe(false);
  });

  it('elimina el cuerpo entero de una clave PEM y mantiene el número de líneas', () => {
    const code = ['const a = 1;', 'const KEY = `-----BEGIN RSA PRIVATE KEY-----', 'MIIEFAKEexpoguardNOTAREALKEY', '-----END RSA PRIVATE KEY-----`;', 'const b = 2;'].join('\n');
    const out = sanitize(code);
    expect(out.text.split('\n')).toHaveLength(5);
    expect(out.text).not.toContain('MIIEFAKE');
    expect(out.text).not.toContain('BEGIN RSA');
    expect(out.text).toContain('const b = 2;');
  });

  it('oculta los valores de variables sensibles de un .env y los correos', () => {
    const out = sanitize('DB_PASSWORD=hunter2\nAPI_URL=https://api.example\ncontacto: ana.perez@empresa.example');
    expect(out.text).toContain('DB_PASSWORD=<SECRET:ENV_VALUE>');
    expect(out.text).toContain('API_URL=https://api.example');
    expect(out.text).toContain('<EMAIL>');
    expect(out.text).not.toContain('hunter2');
    expect(out.text).not.toContain('ana.perez');
  });

  it('no toca el código que no tiene secretos', () => {
    const code = "await AsyncStorage.setItem('theme', theme);";
    expect(sanitize(code)).toEqual({ text: code, redactions: 0 });
  });

  it('deja sin secretos el fichero de configuración de la app vulnerable', () => {
    const code = readFileSync(join(FIXTURES, 'vulnerable-app', 'src', 'config.ts'), 'utf8');
    const out = sanitize(code);
    expect(containsSecret(out.text)).toBe(false);
    expect(out.text).not.toMatch(/AKIA|AIza|Zx9f|MIIE/);
    expect(out.redactions).toBe(4);
  });

  it('una línea minificada muy larga no bloquea el saneador (ReDoS)', () => {
    const started = performance.now();
    sanitize(`var a="${'ab@'.repeat(100_000)}";`);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});
