import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

/** La caché nunca se guarda dentro del proyecto analizado: la herramienta no lo modifica. */
export function defaultCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  return env['EXPOGUARD_CACHE_DIR'] ?? join(homedir(), '.cache', 'expoguard-ai');
}

export function cacheKey(...parts: string[]): string {
  const hash = createHash('sha256');
  for (const p of parts) hash.update(p).update('\u0000');
  return hash.digest('hex');
}

export interface Cache {
  get(key: string): string | null;
  set(key: string, value: string): void;
}

/** Caché en disco: un fichero por clave (hash del modelo y del prompt). Los fallos de disco no rompen el análisis. */
export function fileCache(dir: string): Cache {
  const fileOf = (key: string) => join(dir, `${key}.json`);
  return {
    get(key) {
      try {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- nombre calculado con sha256
        return existsSync(fileOf(key)) ? readFileSync(fileOf(key), 'utf8') : null;
      } catch {
        return null;
      }
    },
    set(key, value) {
      try {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- carpeta de caché del usuario
        mkdirSync(dir, { recursive: true });
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- nombre calculado con sha256
        writeFileSync(fileOf(key), value, 'utf8');
      } catch {
        // sin caché: se seguirá llamando al modelo
      }
    },
  };
}

export function memoryCache(): Cache {
  const map = new Map<string, string>();
  return { get: (k) => map.get(k) ?? null, set: (k, v) => void map.set(k, v) };
}
