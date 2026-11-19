import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { FIXTURES } from '../helpers.js';

const CLI = resolve(FIXTURES, '..', '..', 'src', 'cli.ts');

// Los tests nunca llaman a un modelo real, aunque la máquina tenga la clave configurada.
const { OPENROUTER_API_KEY: _key, EXPOGUARD_AI_BASE_URL: _url, ...ENV_WITHOUT_AI } = process.env;

function run(...args: string[]) {
  const res = spawnSync(process.execPath, ['--import', 'tsx', CLI, ...args], { encoding: 'utf8', timeout: 30_000, env: ENV_WITHOUT_AI });
  return { code: res.status, stdout: res.stdout, stderr: res.stderr };
}

describe('CLI expoguard', () => {
  it('scan --json devuelve JSON válido y código 1 con hallazgos altos', () => {
    const { code, stdout } = run('scan', join(FIXTURES, 'vulnerable-app'), '--json', '--skip-deps');
    expect(code).toBe(1);
    const result = JSON.parse(stdout);
    expect(result.tool.name).toBe('expoguard-ai');
    expect(result.findings.length).toBeGreaterThan(20);
  });

  it('--fail-on critical en safe-app devuelve 0', () => {
    const { code, stdout } = run('scan', join(FIXTURES, 'safe-app'), '--fail-on', 'critical', '--skip-deps');
    expect(code).toBe(0);
    expect(stdout).toContain('Total:');
  });

  it('un directorio que no es Expo devuelve código 2', () => {
    const { code, stderr } = run('scan', FIXTURES);
    expect(code).toBe(2);
    expect(stderr).toMatch(/package.json/);
  });

  it('--no-ai --report escribe el informe Markdown sin llamar a ningún modelo', () => {
    const dir = mkdtempSync(join(tmpdir(), 'expoguard-cli-'));
    try {
      const file = join(dir, 'informe.md');
      const { code, stdout } = run('scan', join(FIXTURES, 'vulnerable-app'), '--skip-deps', '--no-ai', '--report', file);
      expect(code).toBe(1);
      expect(stdout).toContain('IA no utilizada');
      const md = readFileSync(file, 'utf8');
      expect(md).toContain('# Informe de seguridad · vulnshop');
      expect(md).toContain('**IA:** no utilizada');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('un servidor de IA remoto sin https se rechaza con código 2 y no se envía nada', () => {
    const res = spawnSync(process.execPath, ['--import', 'tsx', CLI, 'scan', join(FIXTURES, 'safe-app'), '--skip-deps'], {
      encoding: 'utf8',
      timeout: 30_000,
      env: { ...ENV_WITHOUT_AI, EXPOGUARD_AI_BASE_URL: 'http://modelos.example/v1' },
    });
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('https');
  });

  it('rules lista el catálogo', () => {
    const { code, stdout } = run('rules');
    expect(code).toBe(0);
    expect(stdout).toContain('storage/async-storage-sensitive');
  });
});
