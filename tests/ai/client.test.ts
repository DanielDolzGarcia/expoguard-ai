import { describe, expect, it } from 'vitest';
import { AiConfigError, createChatClient, DEFAULT_MODEL, OPENROUTER_URL, resolveAiConfig } from '../../src/ai/client.js';

function fakeFetch(status: number, body: unknown) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const impl = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(JSON.stringify(body), { status });
  }) as typeof fetch;
  return { impl, calls };
}

const OK = { choices: [{ message: { content: '{"ok":true}' } }], usage: { prompt_tokens: 120, completion_tokens: 30, cost: 0.00004 } };

describe('configuración de la IA', () => {
  it('sin clave ni servidor propio no hay IA', () => {
    expect(resolveAiConfig({})).toBeNull();
  });

  it('con OPENROUTER_API_KEY usa OpenRouter y el modelo por defecto', () => {
    expect(resolveAiConfig({ OPENROUTER_API_KEY: 'k' })).toEqual({ baseUrl: OPENROUTER_URL, apiKey: 'k', model: DEFAULT_MODEL });
  });

  it('el modelo se puede cambiar con la opción o con EXPOGUARD_MODEL', () => {
    expect(resolveAiConfig({ OPENROUTER_API_KEY: 'k', EXPOGUARD_MODEL: 'a/b' })?.model).toBe('a/b');
    expect(resolveAiConfig({ OPENROUTER_API_KEY: 'k', EXPOGUARD_MODEL: 'a/b' }, 'c/d')?.model).toBe('c/d');
  });

  it('acepta un servidor local por http, pero no un servidor remoto sin https', () => {
    expect(resolveAiConfig({ EXPOGUARD_AI_BASE_URL: 'http://localhost:1234/v1/' })?.baseUrl).toBe('http://localhost:1234/v1');
    expect(() => resolveAiConfig({ EXPOGUARD_AI_BASE_URL: 'http://modelos.example/v1' })).toThrow(AiConfigError);
    expect(() => resolveAiConfig({ EXPOGUARD_AI_BASE_URL: 'no es una url' })).toThrow(AiConfigError);
    expect(resolveAiConfig({ EXPOGUARD_AI_BASE_URL: 'https://modelos.example/v1' })?.baseUrl).toBe('https://modelos.example/v1');
  });
});

describe('cliente de chat', () => {
  it('OpenRouter: excluye proveedores que guardan datos, pide JSON y no envía herramientas', async () => {
    const { impl, calls } = fakeFetch(200, OK);
    const client = createChatClient({ baseUrl: OPENROUTER_URL, apiKey: 'clave-de-prueba', model: 'm' }, impl);
    const res = await client.complete({ system: 's', user: 'u', maxTokens: 100 });

    expect(res).toEqual({ content: '{"ok":true}', promptTokens: 120, completionTokens: 30, costUsd: 0.00004 });
    expect(client.provider).toBe('openrouter');
    expect(calls[0]!.url).toBe(`${OPENROUTER_URL}/chat/completions`);
    const body = JSON.parse(calls[0]!.init.body as string);
    expect(body.provider).toEqual({ data_collection: 'deny' });
    expect(body.response_format).toEqual({ type: 'json_object' });
    expect(body.temperature).toBe(0);
    expect(body).not.toHaveProperty('tools');
    expect(body.messages.map((m: { role: string }) => m.role)).toEqual(['system', 'user']);
    expect((calls[0]!.init.headers as Record<string, string>)['Authorization']).toBe('Bearer clave-de-prueba');
  });

  it('servidor local: sin clave y con esquema JSON', async () => {
    const { impl, calls } = fakeFetch(200, { choices: [{ message: { content: '{}' } }] });
    const client = createChatClient({ baseUrl: 'http://localhost:1234/v1', model: 'm' }, impl);
    const res = await client.complete({ system: 's', user: 'u', maxTokens: 100, schema: { name: 'x', schema: { type: 'object' } } });

    expect(client.provider).toBe('local');
    expect(res.promptTokens).toBe(0);
    expect(res.costUsd).toBeUndefined();
    const body = JSON.parse(calls[0]!.init.body as string);
    expect(body.response_format.type).toBe('json_schema');
    expect(body).not.toHaveProperty('provider');
    expect(calls[0]!.init.headers).not.toHaveProperty('Authorization');
  });

  it('un error del servidor no arrastra el cuerpo de la respuesta al mensaje', async () => {
    const { impl } = fakeFetch(401, { error: { message: 'clave-de-prueba no válida' } });
    const client = createChatClient({ baseUrl: OPENROUTER_URL, apiKey: 'clave-de-prueba', model: 'm' }, impl);
    await expect(client.complete({ system: 's', user: 'u', maxTokens: 1 })).rejects.toThrow('el servidor de IA respondió 401');
  });

  it('una respuesta sin contenido es un error', async () => {
    const { impl } = fakeFetch(200, { choices: [{ message: { content: '' } }] });
    const client = createChatClient({ baseUrl: 'https://otro.example/v1', model: 'm' }, impl);
    expect(client.provider).toBe('otro.example');
    await expect(client.complete({ system: 's', user: 'u', maxTokens: 1 })).rejects.toThrow('respuesta vacía');
  });
});
