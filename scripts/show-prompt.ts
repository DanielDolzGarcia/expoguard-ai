// Muestra el mensaje exacto que se enviaría al modelo para un hallazgo, sin enviarlo.
// Uso: npx tsx scripts/show-prompt.ts <proyecto> <regla>
import { randomBytes } from 'node:crypto';
import { buildTriagePrompt, withNonce } from '../src/ai/prompts.js';
import { scanWithContext } from '../src/scanner.js';

const [dir, ruleId] = process.argv.slice(2);
if (!dir || !ruleId) {
  console.error('Uso: npx tsx scripts/show-prompt.ts <proyecto> <regla>');
  process.exit(2);
}
const { result, ctx } = await scanWithContext(dir, { skipDependencies: true });
const finding = result.findings.find((f) => f.ruleId === ruleId);
if (!finding) {
  console.error(`No hay ningún hallazgo de la regla ${ruleId}.`);
  process.exit(1);
}
console.log(withNonce(buildTriagePrompt(finding, ctx).template, randomBytes(8).toString('hex')));
