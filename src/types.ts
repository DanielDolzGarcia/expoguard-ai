import type { File as BabelFile } from '@babel/types';
import type { OsvClient } from './detectors/osv.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export type Family = 'secrets' | 'storage' | 'dependencies' | 'webview' | 'native';

export type FileKind = 'source' | 'config' | 'env' | 'native' | 'other';

export interface InventoryFile {
  /** Ruta relativa a la raíz del proyecto, con separador "/". */
  path: string;
  absPath: string;
  kind: FileKind;
  size: number;
}

export interface ParsedFile {
  path: string;
  code: string;
  ast: BabelFile;
}

export interface ExpoProject {
  root: string;
  name: string;
  expoVersion: string;
  configFile: string | null;
  workflow: 'managed' | 'prebuild';
  lockfile: 'npm' | 'yarn' | 'pnpm' | 'bun' | null;
  dependencies: Record<string, string>;
}

export interface AppConfig {
  /** Fichero de donde sale la configuración (app.json, app.config.ts...). */
  file: string | null;
  /** Objeto `expo` evaluado de forma estática. Los valores no literales son UNKNOWN. */
  data: Record<string, unknown>;
  /** Línea (1-based) de una clave, p. ej. ['android', 'allowBackup']. */
  lineOf(path: string[]): number | null;
}

export interface Location {
  file: string;
  line: number;
  column?: number;
}

/** Lo que devuelve un detector. El escáner completa id, título, MASVS y OWASP desde el catálogo. */
export interface RawFinding {
  ruleId: string;
  message: string;
  location: Location;
  /** Severidad concreta cuando la regla admite varias (p. ej. según el aviso de npm). */
  severity?: Severity;
  snippet?: string;
  evidence?: Record<string, string | number | boolean | string[]>;
}

export const VERDICTS = ['true_positive', 'false_positive', 'uncertain'] as const;
export type Verdict = (typeof VERDICTS)[number];

/** Valoración del modelo sobre un hallazgo. Va siempre separada de la parte determinista. */
export interface AiAssessment {
  verdict: Verdict;
  /** Severidad que propone el modelo (ya pasada por las protecciones). */
  severity: Severity;
  masvs: string;
  justification: string;
  fix: string;
  /** Protecciones que han corregido la respuesta del modelo (p. ej. un crítico no se puede descartar). */
  guards?: string[];
  /** Veredicto original del modelo cuando una protección lo ha cambiado. */
  modelVerdict?: Verdict;
  /** Motivo por el que no hay respuesta válida del modelo: el hallazgo queda para revisión humana. */
  error?: string;
  cached?: boolean;
}

export interface Finding extends RawFinding {
  id: string;
  family: Family;
  title: string;
  /** Severidad de la regla determinista. La IA no la cambia: su propuesta va en `ai`. */
  severity: Severity;
  masvs: string;
  owasp: string;
  ai?: AiAssessment;
}

export interface AiRunInfo {
  model: string;
  provider: string;
  calls: number;
  cached: number;
  failed: number;
  promptTokens: number;
  completionTokens: number;
  /** Coste en USD cuando el proveedor lo devuelve (OpenRouter). */
  costUsd?: number;
  /** Secretos sustituidos por marcadores antes de enviar. */
  redactions: number;
  /** Hallazgos cuyo contexto contiene texto dirigido al modelo (posible inyección de prompt). */
  injectionSuspects: string[];
  summary?: string;
  priorities?: string[];
}

export interface ScanOptions {
  skipDependencies?: boolean;
  /** Permite sustituir la ejecución de `npm audit` en los tests. */
  auditRunner?: AuditRunner;
  /** Permite sustituir las llamadas a la API de OSV en los tests. */
  osvClient?: OsvClient;
}

export type AuditRunner = (cwd: string) => Promise<string>;

export interface ScanContext {
  root: string;
  project: ExpoProject;
  files: InventoryFile[];
  parsed: ParsedFile[];
  appConfig: AppConfig;
  /** Paquetes importados desde el código de la app (import, require, import()). */
  importedPackages: Set<string>;
  options: ScanOptions;
  readText(file: InventoryFile): string;
  /** Registra un aviso sin abortar el detector (p. ej. una fuente externa que no responde). */
  warn(message: string): void;
}

export interface Detector {
  family: Family;
  run(ctx: ScanContext): Promise<RawFinding[]>;
}

export interface ScanWarning {
  file?: string;
  message: string;
}

export interface ScanResult {
  tool: { name: 'expoguard-ai'; version: string };
  project: Omit<ExpoProject, 'dependencies' | 'root'>;
  stats: {
    files: number;
    sourceFiles: number;
    parsedFiles: number;
    durationMs: number;
    bySeverity: Record<Severity, number>;
  };
  findings: Finding[];
  warnings: ScanWarning[];
  /** Solo aparece cuando se ha ejecutado el triaje con IA. */
  ai?: AiRunInfo;
}
