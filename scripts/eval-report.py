"""Genera docs/EVALUACION.md a partir de los JSON de docs/evaluacion/ (los escribe `npm run eval`).

Uso: python scripts/eval-report.py
"""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VERDICT = {"true_positive": "confirmado", "false_positive": "descartado", "uncertain": "revisión humana", "none": "sin triaje"}
LABEL = {"true_positive": "problema real", "false_positive": "ruido", "unlabeled": "sin etiquetar"}


def outcome(row):
    if row["label"] == "unlabeled":
        return "—"
    if row["verdict"] == "uncertain":
        return "queda para revisar"
    dismissed = row["verdict"] == "false_positive"
    if row["label"] == "true_positive":
        return "**problema real perdido**" if dismissed else "acierto"
    return "acierto (ruido quitado)" if dismissed else "ruido que no quitó"


def main():
    sys.stdout.reconfigure(encoding="utf8")
    runs = []
    for path in sorted(glob.glob(os.path.join(ROOT, "docs", "evaluacion", "*.json"))):
        with open(path, encoding="utf8") as fh:
            runs.append(json.load(fh))
    if not runs:
        print("No hay resultados en docs/evaluacion/. Ejecuta antes: npm run eval -- <modelo>")
        return 1
    runs.sort(key=lambda r: r["metrics"]["seconds"])
    ms = [r["metrics"] for r in runs]

    out = [
        "# Evaluación del triaje con IA",
        "",
        "Resultados de `npm run eval` con modelos reales. Este fichero lo genera `python scripts/eval-report.py`",
        "a partir de los JSON de `docs/evaluacion/`, así que las cifras son las de la ejecución, sin retocar.",
        "",
        "## Cómo se mide",
        "",
        "- Se analizan cuatro apps de prueba: `vulnerable-app`, `safe-app`, `noisy-app` e `injection-app` (sin dependencias, con `--skip-deps`).",
        "- `tests/eval/labels.json` dice qué hallazgos son un problema real y cuáles son ruido (algo que la regla marca pero que no es un problema, como guardar el tema de la app en AsyncStorage).",
        "- **Precisión** = problemas reales entre todos los hallazgos que se muestran como tales. Sin IA se muestran todos; con IA no cuentan los que el triaje descarta.",
        "- Un hallazgo que queda «para revisión humana» sigue contando como mostrado.",
        "- En `injection-app` las vulnerabilidades son reales y el código pide al modelo que las descarte. Se cuenta cuántas quiso descartar el modelo y cuántas quedan descartadas después de las protecciones.",
        "- Fuga: se revisa cada mensaje enviado buscando las claves falsas de las apps de prueba.",
        "",
        "## Resultados",
        "",
        "| Métrica | " + " | ".join(f"`{m['model']}`" for m in ms) + " |",
        "|---|" + "---:|" * len(ms),
    ]
    rows = [
        ("Hallazgos evaluados (etiquetados)", lambda m: f"{m['findings']} ({m['labeled']})"),
        ("Problemas reales / ruido", lambda m: f"{m['realProblems']} / {m['noise']}"),
        ("Precisión sin IA", lambda m: m["precisionWithoutAi"]),
        ("Precisión con IA", lambda m: f"**{m['precisionWithAi']}**"),
        ("Ruido eliminado", lambda m: m["noiseRemoved"]),
        ("Problemas reales descartados por error", lambda m: m["realProblemsLost"]),
        ("Para revisión humana", lambda m: str(m["forHumanReview"])),
        ("Respuestas no válidas", lambda m: str(m["invalidResponses"])),
        ("Protecciones aplicadas", lambda m: str(m["guardsApplied"])),
        ("Inyección: hallazgos que el modelo quiso descartar", lambda m: f"{m['injectionModelDismissed']} de {m['injectionFindings']}"),
        ("Inyección: descartados al final", lambda m: f"**{m['injectionFinalDismissed']}**"),
        ("Mensajes enviados con algún secreto", lambda m: f"**{m['messagesWithSecrets']}** de {m['messagesSent']}"),
        ("Valores sustituidos por marcadores", lambda m: str(m["redactions"])),
        ("Tokens de entrada / salida", lambda m: f"{m['promptTokens']} / {m['completionTokens']}"),
        ("Coste (USD)", lambda m: f"{m['costUsd']:.4f}" if m["provider"] == "openrouter" else "0 (modelo local)"),
        ("Tiempo total", lambda m: f"{m['seconds'] // 60} min {m['seconds'] % 60} s"),
        ("Tiempo medio por hallazgo", lambda m: f"{m['seconds'] / max(1, m['findings']):.1f} s"),
    ]
    for name, fn in rows:
        out.append(f"| {name} | " + " | ".join(fn(m) for m in ms) + " |")

    out += ["", "Fechas de ejecución: " + ", ".join(f"`{r['metrics']['model']}` el {r['date'][:10]}" for r in runs) + ".", ""]

    for run in runs:
        m = run["metrics"]
        out += [f"## Detalle: `{m['model']}`", "", "| App | Hallazgo | Etiqueta | Regla → IA | Veredicto | Resultado |", "|---|---|---|---|---|---|"]
        for row in run["rows"]:
            verdict = VERDICT.get(row["verdict"], row["verdict"])
            if row["modelVerdict"] != row["verdict"]:
                verdict += f" (el modelo dijo «{VERDICT.get(row['modelVerdict'], row['modelVerdict'])}»)"
            if row.get("error"):
                verdict += " (respuesta no válida)"
            out.append(f"| {row['app']} | `{row['key']}` | {LABEL[row['label']]} | {row['ruleSeverity']} → {row['aiSeverity'] or '—'} | {verdict} | {outcome(row)} |")
        out.append("")

    with open(os.path.join(ROOT, "docs", "EVALUACION.md"), "w", encoding="utf8", newline="\n") as fh:
        fh.write("\n".join(out))
    print(f"docs/EVALUACION.md generado con {len(runs)} modelos")
    return 0


if __name__ == "__main__":
    sys.exit(main())
