# TaskFlow · Vision Quest v0.1.4

23 políticas `.vq` seleccionadas a partir del código real de TaskFlow. Una política por verificador; `01-hardcoded-integrated.vq` cumple el ejercicio académico completo con variables, asignaciones, aritmética `+ - *`, comparaciones, `if`, `while`, bloques, `print` y `check`.

## Preparación

Desde la raíz de TaskFlow, instala el paquete publicado de Vision Quest v0.1.4:

```bash
npm install --save-dev "https://github.com/Fernanda-Escobar-Fullstack/vision-quest/releases/download/v0.1.4/visionquest-capstone-0.1.4.tgz"
npm ls visionquest-capstone
npx --no-install visionquest docs
```

Coloca esta carpeta como `taskflow/security/`. Los comandos se ejecutan **desde la raíz de TaskFlow**.

## Escaneos locales (sin servidor)

```bash
npx --no-install visionquest run-all security/local --project-root . --authorize --report-dir .visionquest/reports
```

## Escaneos HTTP (requieren servidor local)

Terminal A:

```bash
cd backend
TASKFLOW_SECURITY_DEMO=true npm run dev
```

Terminal B, desde la raíz TaskFlow:

```bash
npx --no-install visionquest run-all security/http --project-root . --authorize --allow-http --allow-origin http://127.0.0.1:3001 --report-dir .visionquest/reports
```

La ruta de laboratorio solo debe exponerse en un ambiente local controlado. Las políticas HTTP de este paquete apuntan a `127.0.0.1:3001`. Si el servidor está apagado pueden producir `NOT_VERIFIED`.

## Programa académico integrado

```bash
npx --no-install visionquest run security/local/secrets/01-hardcoded-integrated.vq --project-root . --authorize
```

El programa suma hallazgos de frontend y backend y **rechaza intencionalmente** si detecta el secreto ficticio de `frontend/src/securityDemo.ts`. Una aserción fallida en este escenario es evidencia de que la política **no aprobó** el hallazgo; no debe ocultarse ni cambiarse el código para forzar un PASS.

## Reportes y límites

```bash
npx --no-install visionquest report --report-dir .visionquest/reports
```

- `PASS` significa que la expectativa concreta pasó, **no** que toda la app es segura.
- `FAIL` puede ser esperado en fixtures inseguros.
- `WARNING` es un indicio o hallazgo limitado.
- `NOT_VERIFIED` significa evidencia insuficiente; **no** es aprobación.
- Los checks de Code son heurísticos; sin coincidencias pueden quedar `NOT_VERIFIED`.
- `dependencies.vulnerabilities` usa un snapshot local sintético; no sustituye `npm audit`.
- HTTPS estricto fallará en desarrollo HTTP; ese resultado es esperado.
- El paquete descargable de esta respuesta contiene solo `security/`; no reemplaza ni modifica el resto de TaskFlow.

## Cobertura

Las 23 políticas cubren Secrets (2), Authentication (1), API (4), Code (4), Dependencies (5), Web (3) y Monitoring (4). Production queda fuera porque no existe suficiente configuración de despliegue productivo. Los otros 17 IDs del catálogo global siguen existiendo en Vision Quest pero no se fuerzan en TaskFlow.
