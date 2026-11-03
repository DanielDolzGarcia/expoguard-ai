import { GENERIC_ASSIGNMENT, looksLikeSecret, PATTERNS } from '../detectors/secrets.js';

// Nombre corto de cada tipo de secreto para el marcador <SECRET:...>. El modelo sabe qué había
// (una clave de Stripe, un JWT...) pero nunca ve el valor.
const MARKER: Record<string, string> = {
  'secrets/private-key': 'PRIVATE_KEY',
  'secrets/aws-access-key': 'AWS_KEY',
  'secrets/stripe-secret-key': 'STRIPE_SK',
  'secrets/llm-api-key': 'LLM_API_KEY',
  'secrets/github-token': 'GITHUB_TOKEN',
  'secrets/slack-token': 'SLACK_TOKEN',
  'secrets/google-api-key': 'GOOGLE_API_KEY',
  'secrets/jwt': 'JWT',
};

const GLOBAL_PATTERNS = PATTERNS.map((p) => ({
  marker: `<SECRET:${Object.hasOwn(MARKER, p.ruleId) ? MARKER[p.ruleId as keyof typeof MARKER] : 'OTHER'}>`,
  ruleId: p.ruleId,
  // eslint-disable-next-line security/detect-non-literal-regexp -- misma expresión del detector, con la bandera global
  re: new RegExp(p.re.source, 'g'),
}));

const PEM_END = /-----END [A-Z ]{0,30}PRIVATE KEY/;
const EMAIL = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}\.[A-Za-z0-9.-]{2,120}\b/g;
const ENV_LINE = /^(\s{0,8}(?:export )?)([A-Za-z_][A-Za-z0-9_]{0,80})=(.{1,4000})$/;
const SENSITIVE_ENV_NAME = /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|API_?KEY|ACCESS_?KEY|CLIENT_SECRET|AUTH)/i;

export interface Sanitized {
  text: string;
  /** Número de valores sustituidos por un marcador. */
  redactions: number;
}

function sanitizeLine(line: string, count: { n: number }): string {
  let out = line;
  for (const p of GLOBAL_PATTERNS) {
    if (p.ruleId === 'secrets/private-key') continue; // las claves PEM se tratan por bloques
    out = out.replace(p.re, () => {
      count.n++;
      return p.marker;
    });
  }

  const generic = GENERIC_ASSIGNMENT.exec(out);
  if (generic && looksLikeSecret(generic[2]!)) {
    out = out.replace(generic[2]!, '<SECRET:HIGH_ENTROPY>');
    count.n++;
  }

  const env = ENV_LINE.exec(out);
  if (env && SENSITIVE_ENV_NAME.test(env[2]!) && !env[3]!.includes('<SECRET:')) {
    out = `${env[1]!}${env[2]!}=<SECRET:ENV_VALUE>`;
    count.n++;
  }

  return out.replace(EMAIL, () => {
    count.n++;
    return '<EMAIL>';
  });
}

/**
 * Sustituye secretos y correos por marcadores antes de enviar nada al modelo.
 * Mantiene el número de líneas, para que las referencias a líneas sigan siendo válidas.
 */
export function sanitize(text: string): Sanitized {
  const count = { n: 0 };
  let insidePem = false;
  const lines = text.split(/\r?\n/).map((line) => {
    if (insidePem) {
      if (PEM_END.test(line)) insidePem = false;
      return '<SECRET:PRIVATE_KEY>';
    }
    if (PATTERNS[0]!.re.test(line)) {
      count.n++;
      insidePem = !PEM_END.test(line);
      return line.replace(/-----BEGIN .*$/, '<SECRET:PRIVATE_KEY>');
    }
    return sanitizeLine(line, count);
  });
  return { text: lines.join('\n'), redactions: count.n };
}

/** Última comprobación antes de enviar: si todavía hay algo con forma de secreto, no se envía. */
export function containsSecret(text: string): boolean {
  return PATTERNS.some((p) => p.re.test(text));
}
