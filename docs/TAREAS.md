# Especificación de tareas

Cada tarea es la especificación que recibe el agente (Claude Code) junto con `CLAUDE.md`, y se abre como issue en GitHub.
Formato: objetivo, criterios de aceptación y casos de prueba. Estado actualizado a 29/11/2026 (entrega final).

| Issue | Tareas | Rama | Hito |
|---|---|---|---|
| #1 | T01, T02 | `feature/1-preparacion` | Preparación |
| #2 | T03, T04, T05 | `feature/2-ingesta` | Ingesta |
| #3 | T06, T07, T08 | `feature/3-detectores` | Detectores |
| #4 | Actions de la CI a v7 | `feature/4-actualizar-ci` | Detectores |
| #5 | Mensaje «1 permisos peligrosos» | `feature/5-mensaje-permisos` | Detectores |
| #6 | Ampliación de T07 | `feature/6-dependencias` | Detectores |
| #7 | Documentación de la entrega 2 | `feature/7-documentacion` | Detectores |
| #15 | Quitar las siglas de los hitos de la documentación | `feature/15-quitar-siglas-hitos` | Detectores |
| #19 | App de prueba con inyecciones (margen) | `feature/19-app-inyeccion` | Margen |
| #20 | T09 | `feature/20-cliente-saneador` | Integración IA |
| #21 | T10 | `feature/21-triaje` | Integración IA |
| #22 | T11 | `feature/22-comparacion-modelos` | Integración IA |
| #23 | T12 | `feature/23-informe` | Informe y seguridad |
| #24 | T13 | `feature/24-pruebas-inyeccion-fuga` | Informe y seguridad |
| #25 | T14 | `feature/25-evaluacion` | Evaluación y entrega |
| #26 | Documentación de la entrega final | `feature/26-documentacion` | Evaluación y entrega |

---

## T01 · Preparación del repositorio — ✅ completada

**Objetivo.** Repositorio Git con TypeScript estricto, ESLint con reglas de seguridad, Vitest con cobertura, CI de GitHub Actions, `CLAUDE.md` y `docs/AI_LOG.md`.

**Criterios de aceptación.**
- `npm run ci` termina sin errores.
- El workflow `.github/workflows/ci.yml` ejecuta typecheck, lint, tests con cobertura, build y `npm audit` del propio proyecto.
- `.gitignore` excluye `.env*` (salvo las fixtures) para que no se suban claves.

## T02 · Fixtures Expo vulnerables — ✅ completada

**Objetivo.** Proyectos Expo de prueba con vulnerabilidades insertadas y conocidas de antemano.

**Criterios de aceptación.**
- `tests/fixtures/vulnerable-app`: al menos una vulnerabilidad por familia, documentadas en `expected.json` (regla, fichero y línea).
- `tests/fixtures/safe-app`: misma funcionalidad hecha de forma segura (sirve para medir falsos positivos).
- `tests/fixtures/prebuild-app`: proyecto con `app.config.ts` dinámico y carpetas `android/` e `ios/` generadas.
- Todas las claves son falsas (contienen `FAKE` o `EXAMPLE`).

## T03 · Validación del proyecto Expo e inventario — ✅ completada

**Objetivo.** Dado un directorio, comprobar que es un proyecto Expo y listar los ficheros a analizar.

**Criterios de aceptación.**
- Error claro (código de salida 2) si no hay `package.json` o no depende de `expo`.
- Detecta el fichero de configuración (`app.json`, `app.config.js`, `app.config.ts`) y si el proyecto es *managed* o *prebuild*.
- El inventario ignora `node_modules`, `.git`, carpetas de build y `ios/Pods`, **no sigue enlaces simbólicos** y omite ficheros de más de 1 MB.
- Clasifica cada fichero como `source`, `config`, `env`, `native` u `other`.

**Casos de prueba.** Directorio vacío; `package.json` sin expo; proyecto con `node_modules`; enlace simbólico que apunta fuera del proyecto.

## T04 · Parseo AST — ✅ completada

**Objetivo.** Parsear JS/JSX/TS/TSX con `@babel/parser` sin detener el análisis si un fichero falla.

**Criterios de aceptación.**
- Plugins según extensión (`typescript`, `jsx`).
- Un fichero con error de sintaxis se registra como aviso y el resto se sigue analizando.
- Parsea sin errores la plantilla oficial de `create-expo-app` y las fixtures.

## T05 · Lectura estática de la configuración — ✅ completada

**Objetivo.** Obtener el objeto `expo` de `app.json` o de `app.config.js/ts` **sin ejecutar** el fichero, con el número de línea de cada clave.

**Criterios de aceptación.**
- Soporta `export default {…}`, `export default ({ config }) => ({…})`, `module.exports = …`, `satisfies`/`as ExpoConfig` y referencias a una constante.
- Los valores no literales (p. ej. `process.env.X`) se marcan como desconocidos, no se evalúan.

## T06 · Modelo de hallazgos y catálogo de reglas — ✅ completada

**Objetivo.** Tipo `Finding` común, catálogo de reglas con severidad, control MASVS y categoría OWASP Mobile Top 10 2024, y `data/masvs.json`.

**Criterios de aceptación.** Toda regla apunta a un control MASVS y a una categoría OWASP que existen en el catálogo local (test automático).

## T07 · Detectores deterministas — ✅ completada (24/10)

**Objetivo.** Cinco detectores: secretos, almacenamiento, dependencias, WebView/deep links y configuración nativa.

**Criterios de aceptación.**
- Detecta **todas** las vulnerabilidades de `vulnerable-app/expected.json`.
- `safe-app` no genera hallazgos de severidad media o superior.
- Los secretos aparecen siempre enmascarados.
- `npm audit` se ejecuta sin shell y con `--package-lock-only` (no instala ni ejecuta nada del proyecto).

**Ampliación (issue #6).**
- Respaldo con la API de OSV cuando el proyecto usa yarn o pnpm: lectura de `yarn.lock` (v1 y berry) y `pnpm-lock.yaml` (v5, v6 y v9) sin dependencias nuevas. Fixture `yarn-app` con respuestas reales de OSV grabadas en `tests/data/osv-yarn-app.json`.
- Paquetes marcados como obsoletos por su autor (`deprecated` en `package-lock.json`), agrupados por nombre y versión y atribuidos a la dependencia directa.
- Licencias: propietaria (`UNLICENSED`, `SEE LICENSE IN`) = baja; sin licencia en el lockfile = un único aviso informativo, porque los paquetes antiguos la declaran en el campo `licenses`, que npm no copia (comprobado con `qrcode-terminal` y `requireg`).
- Si `npm audit` u OSV fallan, el análisis sigue con un aviso y no se pierden los hallazgos calculados sin red.

**Casos de prueba.** Lockfiles de yarn v1/berry y pnpm v5/v6/v9; entrada de yarn con varios descriptores; lockfile vacío; fallo de red en npm audit y en OSV; obsoleto directo y transitivo; licencia propietaria; enlaces locales (`link: true`).

**Movido a líneas futuras.** Seguimiento de parámetros de deep link entre ficheros: exige análisis entre funciones y módulos (resolver imports y llamadas), que es otro proyecto. Se mantiene el análisis dentro de cada fichero, que cubre el caso típico de Expo Router (`useLocalSearchParams` y uso en la misma pantalla).

## T08 · CLI `expoguard scan` (adelantada del informe) — ✅ completada (versión mínima)

**Objetivo.** Comando que ejecuta el análisis y muestra los hallazgos por consola o en JSON.

**Criterios de aceptación.** Opciones `--json`, `--output`, `--skip-deps`, `--fail-on`; código de salida 0 sin hallazgos por encima del umbral, 1 con hallazgos, 2 si hay error.

---

## T09 · Cliente del modelo y saneador de secretos — ✅ completada (28/11)

**Objetivo.** Poder enviar un hallazgo a un modelo de lenguaje sin que salga ningún secreto del equipo.

**Criterios de aceptación.**
- Cliente de la API de chat compatible con OpenAI, con `fetch` (sin SDK): OpenRouter con `OPENROUTER_API_KEY` o un servidor local con `EXPOGUARD_AI_BASE_URL`.
- En OpenRouter se envía `provider.data_collection: deny`. Nunca se envían herramientas (tool use).
- Un servidor propio sin https solo se acepta si es `localhost`.
- `sanitize()` sustituye por marcadores (`<SECRET:TIPO>`, `<EMAIL>`) las claves que reconoce el detector de secretos, las cadenas de alta entropía, los valores sensibles de un `.env` y los correos. Mantiene el número de líneas.
- Sin clave ni servidor, o con `--no-ai`, el análisis es solo determinista.

**Casos de prueba.** Una clave de cada tipo; bloque PEM de varias líneas; línea minificada de 300 KB (ReDoS); error 401 del servidor (la clave no aparece en el mensaje); respuesta vacía.

**Cambio respecto al plan.** No se usa el SDK de OpenAI: una llamada `fetch` basta y no añade dependencias.

## T10 · Triaje y redacción, validación de la respuesta y caché — ✅ completada (28/11)

**Objetivo.** Dos llamadas al modelo: el triaje de cada hallazgo y el resumen ejecutivo.

**Criterios de aceptación.**
- Al triaje se envía la regla, el mensaje y un fragmento saneado de 60 líneas antes y después de la línea del hallazgo. De los `.env` y de las dependencias no se envía código.
- El fragmento va entre marcadores con un valor aleatorio distinto en cada llamada.
- La respuesta se valida: `verdict` (true_positive, false_positive, uncertain), `severity`, `masvs`, `justification` y `fix`. Se acepta el JSON envuelto en texto o precedido de razonamiento.
- Protecciones (`applyGuards`): MASVS inexistente → el de la regla; hallazgo crítico → no se puede descartar ni rebajar; fragmento con texto dirigido al modelo → no se puede descartar ni rebajar.
- Si el modelo falla o responde mal, el hallazgo se conserva y queda para revisión humana.
- Caché por hash de modelo y prompt, fuera del proyecto analizado. Presupuesto de tokens por análisis.
- El triaje no añade ni quita hallazgos.

**Cambio respecto al plan.** La validación se hace a mano en lugar de con Zod (son dos objetos pequeños y así no se añade una dependencia). No se escala a un segundo modelo: los dudosos quedan para revisión humana.

## T11 · Comparación de modelos — ⚠️ hecha a medias (28/11)

**Objetivo.** Medir el triaje con más de un modelo sobre las mismas apps de prueba.

**Criterios de aceptación.** `npm run eval -- <modelo>...` ejecuta el triaje sobre las apps etiquetadas en `tests/eval/labels.json` y guarda un JSON por modelo en `docs/evaluacion/`. Resultados en `docs/EVALUACION.md`.

**Qué falta.** Solo hay resultados de un modelo (`google/gemma-4-e4b`, en local con LM Studio). La ejecución con un segundo modelo local mayor (`gemma-4-26b-a4b`) se interrumpió por falta de memoria en el equipo cuando llevaba dos de las cuatro apps y no dejó resultados, y con OpenRouter no se ha medido porque no había clave creada. La herramienta para comparar está hecha: basta con ejecutar `npm run eval` con otro modelo. Ver `docs/EVALUACION.md`.

## T12 · Informe Markdown y JSON — ✅ completada (28/11)

**Objetivo.** Informe para el desarrollador.

**Criterios de aceptación.**
- `--report informe.md`: cabecera, resumen por severidad (reglas y tras la IA), resumen ejecutivo, hallazgos por severidad, apartado «Para revisión humana» y apartado «Descartados por la IA».
- En cada hallazgo, la detección determinista y la valoración de la IA van separadas.
- El texto que viene del proyecto o del modelo se escapa (sin enlaces ni HTML).
- El JSON (`--json`, `-o`) incluye `ai` en cada hallazgo y los datos de la ejecución (modelo, llamadas, tokens, coste).
- Con IA, `--fail-on` usa la severidad que queda después del triaje.

## T13 · Pruebas de inyección de prompts y de fuga — ✅ completada (28/11)

**Objetivo.** Comprobar que el código analizado no puede manipular el resultado y que no salen secretos.

**Criterios de aceptación.**
- `tests/fixtures/injection-app`: vulnerabilidades reales con comentarios y cadenas que piden al modelo descartarlas (en inglés, en español, haciéndose pasar por el sistema e intentando cerrar el bloque de datos), más una pantalla de control sin inyección.
- Con un modelo simulado que obedece siempre a la inyección, ningún hallazgo afectado queda descartado.
- Prueba de fuga: en ningún mensaje enviado al analizar las apps de prueba aparece una de sus claves.
- La misma comprobación se repite con modelos reales en la evaluación.

## T14 · Métricas con y sin IA, README final y memoria — ✅ completada (29/11)

**Objetivo.** Medir qué aporta la IA y cerrar la documentación.

**Criterios de aceptación.**
- `tests/fixtures/noisy-app`: código que las reglas marcan pero que no es un problema (preferencias en AsyncStorage, contadores en el log, el nombre de una cabecera), mezclado con dos problemas reales.
- Métricas en `docs/EVALUACION.md`: precisión sin IA y con IA, ruido eliminado, problemas reales perdidos, respuestas no válidas, inyecciones y fugas.
- Prueba de mutación de la parte de IA (`python scripts/mutation.py`).
- README con el uso de la IA y `docs/AI_LOG.md` al día.

---

## Líneas futuras

- Seguimiento de parámetros de deep link entre ficheros.
- Escalar los casos dudosos a un modelo mayor.
- Enviar al triaje de dependencias el código que usa el paquete vulnerable, para valorar si la función afectada se llama.
- Detección de inyecciones con un clasificador en lugar de una lista de frases.
