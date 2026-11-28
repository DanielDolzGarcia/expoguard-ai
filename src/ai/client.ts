export const OPENROUTER_URL = 'https://openrouter.ai/api/v1';
export const DEFAULT_MODEL = 'deepseek/deepseek-v4-flash';

export interface ChatRequest {
  system: string;
  user: string;
  maxTokens: number;
  /** Esquema JSON de la respuesta, para los servidores que admiten salida estructurada. */
  schema?: { name: string; schema: Record<string, unknown> };
}

export interface ChatResponse {
  content: string;
  promptTokens: number;
  completionTokens: number;
  costUsd?: number;
}

export interface ChatClient {
  model: string;
  provider: string;
  complete(req: ChatRequest): Promise<ChatResponse>;
}

export interface AiConfig {
  baseUrl: string;
  apiKey?: string;
  model: string;
}

export class AiConfigError extends Error {}

function isLocalHost(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
}

/**
 * Decide si hay IA disponible a partir de las variables de entorno. Devuelve null si no hay
 * clave de OpenRouter ni servidor propio configurado: en ese caso el análisis es solo determinista.
 */
export function resolveAiConfig(env: NodeJS.ProcessEnv, model?: string): AiConfig | null {
  const custom = env['EXPOGUARD_AI_BASE_URL'];
  const apiKey = env['OPENROUTER_API_KEY'] || undefined;
  if (!custom && !apiKey) return null;

  const baseUrl = (custom ?? OPENROUTER_URL).replace(/\/+$/, '');
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new AiConfigError(`EXPOGUARD_AI_BASE_URL no es una URL válida: ${baseUrl}`);
  }
  // La clave y el código viajan en la petición: solo se acepta http sin cifrar hacia la propia máquina.
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocalHost(url.hostname))) {
    throw new AiConfigError('El servidor de IA debe usar https (solo se permite http con localhost).');
  }
  return { baseUrl, apiKey, model: model ?? env['EXPOGUARD_MODEL'] ?? DEFAULT_MODEL };
}

interface CompletionBody {
  choices?: Array<{ message?: { content?: string | null } }>;
  usage?: { prompt_tokens?: number; completion_tokens?: number; cost?: number };
  error?: { message?: string };
}

/**
 * Cliente mínimo de la API de chat compatible con OpenAI (OpenRouter o un servidor local).
 * No se le pasan herramientas (tool use): el modelo solo puede devolver texto.
 */
export function createChatClient(cfg: AiConfig, fetchImpl: typeof fetch = fetch, timeoutMs = 120_000): ChatClient {
  const host = new URL(cfg.baseUrl).hostname;
  const isOpenRouter = host === 'openrouter.ai';
  return {
    model: cfg.model,
    provider: isOpenRouter ? 'openrouter' : isLocalHost(host) ? 'local' : host,
    async complete(req) {
      const body: Record<string, unknown> = {
        model: cfg.model,
        temperature: 0,
        max_tokens: req.maxTokens,
        messages: [
          { role: 'system', content: req.system },
          { role: 'user', content: req.user },
        ],
      };
      if (isOpenRouter) {
        body['response_format'] = { type: 'json_object' };
        // Se excluyen los proveedores que guardan los datos o entrenan con ellos.
        body['provider'] = { data_collection: 'deny' };
        body['usage'] = { include: true };
      } else if (req.schema) {
        body['response_format'] = { type: 'json_schema', json_schema: { name: req.schema.name, strict: true, schema: req.schema.schema } };
      }

      const res = await fetchImpl(`${cfg.baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(cfg.apiKey ? { Authorization: `Bearer ${cfg.apiKey}` } : {}),
          ...(isOpenRouter ? { 'X-Title': 'ExpoGuard AI' } : {}),
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        // El cuerpo del error puede repetir datos de la petición: solo se muestra el código.
        throw new Error(`el servidor de IA respondió ${res.status}`);
      }
      const data = (await res.json()) as CompletionBody;
      const content = data.choices?.[0]?.message?.content;
      if (typeof content !== 'string' || content.length === 0) throw new Error('respuesta vacía del modelo');
      return {
        content,
        promptTokens: data.usage?.prompt_tokens ?? 0,
        completionTokens: data.usage?.completion_tokens ?? 0,
        ...(typeof data.usage?.cost === 'number' ? { costUsd: data.usage.cost } : {}),
      };
    },
  };
}
