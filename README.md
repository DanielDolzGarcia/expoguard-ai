# ExpoGuard AI

Herramienta de línea de comandos que audita la seguridad del **código fuente** de aplicaciones
React Native creadas con **Expo**, antes de compilarlas. Combina reglas deterministas con un modelo
de lenguaje que hace el triaje: confirma o descarta cada hallazgo, lo prioriza y explica cómo corregirlo.

> Proyecto de la asignatura Proyectos de Ciberseguridad (INSO4D) · Daniel Dolz García · Estado: **v1.0.0 (entrega final)**.

## Qué detecta

| Familia | Ejemplos | OWASP / MASVS |
|---|---|---|
| Secretos | Claves de AWS, Stripe, OpenAI/Anthropic/OpenRouter, GitHub, Slack, Google, JWT, claves PEM, cadenas de alta entropía, `EXPO_PUBLIC_*` con secretos, `.env` sin `.gitignore` | M1 · MASVS-STORAGE-1 / CRYPTO-2 |
| Almacenamiento | `AsyncStorage.setItem` con tokens o credenciales (resolviendo constantes), `redux-persist` con AsyncStorage, `console.*` con datos sensibles | M9 · MASVS-STORAGE-1/2 |
| Dependencias | `npm audit --package-lock-only` agrupado por paquete, con la dependencia directa que lo introduce y si se importa en el código; con yarn o pnpm, consulta a la API de OSV; paquetes marcados como obsoletos y sin licencia (desde `package-lock.json`) | M2 · MASVS-CODE-3 |
| WebView y deep links | `originWhitelist={['*']}`, acceso a ficheros, contenido mixto, URL dinámica con JS, `injectJavaScript` con datos, parámetros de deep link que llegan sin validar a `openURL`/`fetch`/WebView | M4/M5 · MASVS-PLATFORM-1/2 |
| Configuración nativa | `usesCleartextTraffic`, `NSAllowsArbitraryLoads`, `allowBackup` (también implícito), permisos peligrosos, esquema genérico, `android:debuggable` (app.json, app.config.js/ts, AndroidManifest.xml, Info.plist) | M5/M7/M8 · MASVS-NETWORK-1, PRIVACY-1… |

`expoguard rules` lista las 31 reglas con su severidad, control MASVS y categoría OWASP.

## Qué hace la IA

Después de las reglas, cada hallazgo se envía a un modelo de lenguaje con el fragmento de código que lo rodea
(como mucho 121 líneas y con los secretos sustituidos por marcadores como `<SECRET:STRIPE_SK>`). El modelo devuelve un JSON con:

- **veredicto**: confirmado, falso positivo o dudoso;
- **severidad** propuesta para esa app en concreto y control **MASVS**;
- **justificación** y **corrección** en español.

Una segunda llamada, ya sin código, redacta el **resumen ejecutivo** con las prioridades.

La IA opina, pero no manda. Los hallazgos nunca se borran: un falso positivo sigue en el informe, en un apartado propio.
Y la respuesta del modelo pasa por estas protecciones antes de usarse:

| Protección | Qué evita |
|---|---|
| El código va entre marcadores con un valor aleatorio y se trata como dato | Inyección de prompts desde comentarios o cadenas del proyecto analizado |
| Si el fragmento contiene texto dirigido al modelo, la IA no puede descartar ni rebajar ese hallazgo | Que una inyección que el modelo sí obedezca tenga efecto |
| Un hallazgo crítico nunca se descarta ni se rebaja: pasa a revisión humana | Que un error del modelo oculte lo más grave |
| La respuesta se valida (campos, valores permitidos, longitudes) y el MASVS se comprueba contra el catálogo local | Respuestas mal formadas y controles inventados |
| Saneado de secretos y correos, sin contenido de los `.env`, y comprobación final antes de enviar | Fuga de datos hacia el proveedor |
| Presupuesto de tokens por análisis y caché por hash del prompt | Coste descontrolado |

Si el modelo falla, tarda demasiado o responde mal, el hallazgo se conserva con la severidad de la regla y se marca para revisión.

## Requisitos

- Node.js **24** o superior (incluye npm).
- Git (para clonar).
- Conexión a Internet solo para la auditoría de dependencias: el registro de npm (`npm audit`) o la API de OSV (proyectos con yarn o pnpm). Se puede omitir con `--skip-deps`.
- Para el triaje con IA, una de estas dos cosas (sin ninguna, el análisis es solo determinista):
  - una clave de [OpenRouter](https://openrouter.ai) en la variable `OPENROUTER_API_KEY`, o
  - un servidor local compatible con la API de OpenAI (LM Studio, Ollama…) en `EXPOGUARD_AI_BASE_URL`. Así el código no sale del equipo.

## Instalación

```bash
git clone https://github.com/DanielDolzGarcia/expoguard-ai.git
cd expoguard-ai
npm ci
npm run build
```

## Uso

```bash
# Analizar un proyecto Expo
node dist/cli.js scan ruta/al/proyecto-expo

# Sin red (no ejecuta npm audit)
node dist/cli.js scan ruta/al/proyecto --skip-deps

# Resultado en JSON (por pantalla o a fichero)
node dist/cli.js scan ruta/al/proyecto --json
node dist/cli.js scan ruta/al/proyecto -o informe.json

# Solo mostrar severidad alta o más, y fallar (código 1) solo con críticos
node dist/cli.js scan ruta/al/proyecto --min-severity high --fail-on critical

# Probarlo con las fixtures incluidas
node dist/cli.js scan tests/fixtures/vulnerable-app
```

Con IA:

```bash
# Con OpenRouter (la clave nunca se escribe en un fichero del repositorio)
export OPENROUTER_API_KEY=...            # en PowerShell: $env:OPENROUTER_API_KEY = "..."
node dist/cli.js scan ruta/al/proyecto --report informe.md

# Con un modelo local (LM Studio en este ejemplo)
export EXPOGUARD_AI_BASE_URL=http://localhost:1234/v1
node dist/cli.js scan ruta/al/proyecto --model google/gemma-4-e4b --report informe.md

# Ver exactamente qué se envía al modelo
node dist/cli.js scan ruta/al/proyecto --ai-log enviado.jsonl

# Forzar el análisis solo determinista aunque haya clave
node dist/cli.js scan ruta/al/proyecto --no-ai
```

| Opción | Para qué sirve |
|---|---|
| `--report <fichero>` | Informe en Markdown para el desarrollador |
| `--json`, `-o <fichero>` | Resultado completo en JSON (incluye la valoración de la IA de cada hallazgo) |
| `--no-ai` | No se envía nada a ningún modelo |
| `--model <id>` | Modelo del triaje. Por defecto `EXPOGUARD_MODEL` o `deepseek/deepseek-v4-flash` |
| `--ai-log <fichero>` | Registro local (JSONL) de cada mensaje enviado al modelo |
| `--ai-budget <tokens>` | Tope de tokens por análisis (200 000 por defecto) |
| `--no-cache` | No usa la caché de respuestas (`~/.cache/expoguard-ai` o `EXPOGUARD_CACHE_DIR`) |
| `--skip-deps` | Sin auditoría de dependencias (sin red) |
| `--min-severity`, `--fail-on` | Qué se muestra y a partir de qué severidad el código de salida es 1 |

Con IA, la severidad que cuenta para `--fail-on` es la que queda después del triaje: un hallazgo descartado no bloquea,
uno confirmado usa la severidad que propone el modelo y uno dudoso mantiene la de la regla.

Durante el desarrollo se puede ejecutar sin compilar: `npm run dev -- scan tests/fixtures/vulnerable-app`.

También se puede instalar como comando global con `npm link` y usar `expoguard scan .` dentro de un proyecto Expo.

**Códigos de salida:** `0` sin hallazgos por encima de `--fail-on` (por defecto `high`), `1` con hallazgos, `2` error (p. ej. la ruta no es un proyecto Expo).

## Desarrollo

```bash
npm run typecheck      # tsc --strict
npm run lint           # ESLint + eslint-plugin-security
npm test               # Vitest
npm run test:coverage  # con umbral mínimo del 70 %
npm run ci             # todo lo anterior + build (lo mismo que GitHub Actions)
npm run eval -- <modelo> [<modelo>...]   # mide el triaje sobre las apps de prueba etiquetadas
```

Estructura:

```
src/cli.ts            comando "expoguard" (Commander)
src/scanner.ts        orquestación: contexto común y detectores en paralelo
src/ingest/           validación Expo, inventario, parseo AST (Babel), lectura estática de app.json/app.config, yarn.lock y pnpm-lock.yaml
src/detectors/        secrets, storage, dependencies (+ cliente OSV), webview (+ deep links), native
src/ai/               saneador de secretos, cliente (OpenRouter o servidor local), prompts, validación de la
                      respuesta, protecciones, caché y triaje
src/report/           informe en Markdown
src/rules.ts          catálogo de reglas
data/masvs.json       catálogo local de controles MASVS v2.1 y OWASP Mobile Top 10 2024
tests/                tests unitarios y e2e; tests/fixtures con proyectos Expo de prueba
                      (vulnerable-app, safe-app, prebuild-app, yarn-app, injection-app, noisy-app)
                      y tests/data con respuestas reales grabadas de npm audit y OSV
tests/eval/labels.json  qué hallazgos de las apps de prueba son reales y cuáles son ruido
scripts/eval.ts       evaluación del triaje con un modelo real
docs/EVALUACION.md    resultados de la evaluación (docs/evaluacion/*.json son los datos)
docs/TAREAS.md        especificación de cada tarea
docs/AI_LOG.md        registro del uso de IA
CLAUDE.md             convenciones que sigue el agente de IA
```

## Seguridad de la propia herramienta

- **Nunca ejecuta** código del proyecto analizado: `app.config.ts` se evalúa de forma estática sobre el AST.
- No sigue enlaces simbólicos ni lee ficheros de más de 1 MB.
- `npm audit` se lanza sin shell, con `--package-lock-only` (no instala nada) y forzando el registro oficial, para que un `.npmrc` malicioso no lo redirija.
- A OSV solo se envían nombres y versiones de paquetes públicos de npm, nunca código ni ficheros del proyecto.
- Si una fuente externa (npm o OSV) no responde, el análisis sigue y se avisa; lo que se calcula sin red (paquetes obsoletos, licencias) no se pierde.
- Los secretos se muestran **siempre enmascarados** (4 primeros caracteres y longitud).
- Este repositorio **no contiene credenciales**. Las claves de `tests/` son falsas y contienen `FAKE` o `EXAMPLE`.
- La clave de OpenRouter se lee de la variable de entorno `OPENROUTER_API_KEY` (nunca de un fichero versionado) y no aparece en ningún mensaje de error.
- Al modelo no se le dan herramientas (tool use): solo puede devolver texto, y la CLI nunca ejecuta ni aplica lo que proponga.
- En OpenRouter se excluyen los proveedores que guardan los datos o entrenan con ellos (`data_collection: deny`).
- Un servidor de IA propio debe usar https; http solo se acepta con `localhost`.
- El texto del modelo y del proyecto se escapa en el informe Markdown, para que no pueda meter enlaces ni HTML.
- La caché de respuestas se guarda fuera del proyecto analizado: la herramienta no escribe nada en él.

## Limitaciones y líneas futuras

- El triaje depende del modelo y solo se ha medido con uno (`google/gemma-4-e4b`, en local). Los resultados están en `docs/EVALUACION.md`.
- La detección de inyecciones es una lista de frases típicas, no un clasificador. Por eso es la segunda barrera y no la única.
- No se sigue un parámetro de deep link de un fichero a otro.
- Los casos dudosos no se escalan a un segundo modelo: quedan para revisión humana.
- No se analiza código nativo Kotlin/Swift escrito a mano ni binarios ya compilados.
