"""Prueba de mutación de la parte de IA.

Cada mutación quita una protección de src/ai. Si los tests siguen pasando con la protección quitada,
esa protección no está cubierta. Se trabaja sobre una copia, no sobre el repositorio.

Uso: python scripts/mutation.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MUTATIONS = [
    ("Un crítico se puede descartar", "src/ai/triage.ts",
     "} else if (finding.severity === 'critical' && (out.verdict === 'false_positive' || lowers)) {",
     "} else if (false) {"),
    ("La sospecha de inyección no bloquea el descarte", "src/ai/triage.ts",
     "if (injectionSuspect && (out.verdict === 'false_positive' || lowers)) {",
     "if (false) {"),
    ("No se comprueba el MASVS contra el catálogo", "src/ai/triage.ts",
     "if (!isKnownMasvs(out.masvs)) {", "if (false) {"),
    ("Las protecciones no se aplican a lo que sale de la caché", "src/ai/triage.ts",
     "{ ...applyGuards(finding, parseTriage(hit), prompt.injectionSuspect), cached: true }",
     "{ ...parseTriage(hit), cached: true }"),
    ("El código se envía sin sanear", "src/ai/prompts.ts",
     "const clean = sanitize(code);", "const clean = { text: code, redactions: 0 };"),
    ("Se envía el contenido de los .env", "src/ai/prompts.ts",
     "file.kind !== 'env' && ", ""),
    ("El marcador de datos no es aleatorio", "src/ai/prompts.ts",
     "return template.replaceAll('DATOS_NONCE', `DATOS_${nonce}`);", "return template;"),
    ("Se acepta cualquier veredicto", "src/ai/schema.ts",
     "const verdict: Verdict = oneOf(obj['verdict'], VERDICTS, 'verdict');",
     "const verdict = obj['verdict'] as Verdict;"),
    ("No se limita la longitud del texto del modelo", "src/ai/schema.ts",
     "return text.length > max ? `${text.slice(0, max - 1)}…` : text;", "return text;"),
    ("Se acepta http hacia un servidor remoto", "src/ai/client.ts",
     "if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocalHost(url.hostname))) {",
     "if (false) {"),
    ("No se excluyen los proveedores que guardan datos", "src/ai/client.ts",
     "body['provider'] = { data_collection: 'deny' };", ""),
    ("El informe no escapa el texto del modelo", "src/report/markdown.ts",
     "return text.replace(/[\\\\`*_{}[\\]<>()#|!~]/g, (ch) => `\\\\${ch}`).replace(/\\r?\\n/g, ' ');",
     "return text.replace(/\\r?\\n/g, ' ');"),
    ("Un descartado sigue contando para el código de salida", "src/scanner.ts",
     "if (f.ai.verdict === 'false_positive') return 'info';", ""),
    ("Si el modelo falla, el hallazgo se da por confirmado", "src/ai/triage.ts",
     "    verdict: 'uncertain',\n    severity: finding.severity,\n    masvs: finding.masvs,\n    justification: 'Sin valoración",
     "    verdict: 'true_positive',\n    severity: finding.severity,\n    masvs: finding.masvs,\n    justification: 'Sin valoración"),
]


def main() -> int:
    sys.stdout.reconfigure(encoding="utf8")
    work = tempfile.mkdtemp(prefix="expoguard-mut-")
    try:
        for name in ("src", "tests", "data", "package.json", "tsconfig.json", "vitest.config.ts"):
            src = os.path.join(ROOT, name)
            dst = os.path.join(work, name)
            if os.path.isdir(src):
                shutil.copytree(src, dst)
            else:
                shutil.copy(src, dst)
        # node_modules no se copia: se enlaza (junction en Windows, enlace simbólico en el resto).
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", os.path.join(work, "node_modules"), os.path.join(ROOT, "node_modules")],
                           check=True, capture_output=True)
        else:
            os.symlink(os.path.join(ROOT, "node_modules"), os.path.join(work, "node_modules"))

        vitest = os.path.join(work, "node_modules", "vitest", "vitest.mjs")
        run = ["node", vitest, "run", "tests/ai", "tests/report"]
        # Sin tocar nada, los tests tienen que pasar: si no, "detectar" una mutación no significaría nada.
        if subprocess.run(run, cwd=work, capture_output=True).returncode != 0:
            print("Los tests fallan en la copia sin mutar: la prueba no es válida.")
            return 2
        print("Copia sin mutar: los tests pasan.\n")

        killed = 0
        for title, rel, old, new in MUTATIONS:
            path = os.path.join(work, rel)
            original = open(path, encoding="utf8").read()
            if old not in original:
                print(f"NO APLICADA  {title} ({rel}): el texto a mutar ya no existe")
                continue
            open(path, "w", encoding="utf8", newline="\n").write(original.replace(old, new, 1))
            res = subprocess.run(run, cwd=work, capture_output=True)
            open(path, "w", encoding="utf8", newline="\n").write(original)
            detected = res.returncode != 0
            killed += detected
            print(f"{'DETECTADA' if detected else 'SOBREVIVE'}    {title}")
        print(f"\n{killed} de {len(MUTATIONS)} mutaciones detectadas por los tests")
        return 0 if killed == len(MUTATIONS) else 1
    finally:
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "rmdir", os.path.join(work, "node_modules")], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
