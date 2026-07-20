# ReconX

Consola de línea de comandos, estilo `msfconsole`, para **reconocimiento sigiloso** y **detección de vulnerabilidades** en pentests autorizados. Centraliza recon de dominios, aplicaciones web, endpoints y APIs; deriva los **vectores de ataque más probables** desde las cabeceras; orquesta **nuclei** con flags de bajo ruido; permite **elegir la herramienta** por módulo, **auto-instalar** lo que falte, y ejecuta una **detección activa NO destructiva** para confirmar qué vulnerabilidades existen de verdad — todo con el menor ruido posible.

> ⚠️ **Uso exclusivo en sistemas con autorización explícita por escrito** (tu lab, HackTheBox, TryHackMe o engagements contratados). El modo activo envía payloads benignos no destructivos; aun así, mantente siempre dentro de tu alcance. Tú eres responsable del cumplimiento legal.

## Instalación

```bash
cd reconx
pipx install .        # recomendado
# o: pip install .
```

### Auto-instalación de herramientas
```bash
reconx tools                 # ver qué tienes
reconx install --all         # instalar todo lo que falte (go install / apt)
reconx install nuclei httpx  # o solo lo que quieras
reconx install --all --dry-run
```
Con `auto_install` activo (por defecto), si un módulo necesita una herramienta ausente, ReconX la instala al vuelo. Desactívalo con `--no-install` o `RECONX_NO_INSTALL=1`. Las herramientas de Go quedan en `~/go/bin` (tenlo en tu PATH).

## Dos ejes de control

**Sigilo** (`--profile`): cuánto ruido de red generas.

| Perfil | req/s | Concurrencia | Jitter |
|--------|-------|--------------|--------|
| `paranoid` | 0.5 | 1 | 2–6 s |
| `stealth` (def) | 2 | 3 | 0.8–2.5 s |
| `normal` | 10 | 15 | 0–0.3 s |

**Intensidad** (`--intensity`): cuánto "tocas" el objetivo.

| Intensidad | Qué hace |
|------------|----------|
| `passive` | Solo OSINT/lectura, sin payloads. |
| `safe` (def) | Validación no intrusiva de hallazgos (`--test`). |
| `active` | Detección activa **no destructiva**: canaries benignos y firmas. Confirma la vuln sin explotarla ni extraer datos. |

`--active` es atajo de `--intensity active`. Los probes activos respetan el throttling del perfil, así que siguen siendo de bajo ruido (aunque tarden más).

## Detección activa (no destructiva)

Con `--active`, ReconX confirma **existencia** de vulnerabilidades como hace un scanner DAST (ZAP/Burp/nuclei), sin explotarlas:

- **XSS reflejado** — inyecta un marcador benigno y comprueba si se refleja sin codificar.
- **SQLi por error** — añade una comilla y detecta firmas de error SQL (no extrae datos).
- **Open redirect** — apunta parámetros de redirección a un canary y mira `Location`.
- **Path traversal / LFI** — confirma lectura de un fichero de sistema conocido.
- **Host header injection** — Host falsificado; comprueba reflexión en `Location`/cuerpo.

Nunca ejecuta payloads destructivos, ni dumpea bases de datos, ni abre shells: solo confirma para que no persigas falsos positivos.

## Uso

```bash
reconx domain ejemplo.com --source crtsh,subfinder      # elegir fuentes
reconx headers https://app.ejemplo.com                   # cabeceras -> vectores
reconx web https://app.ejemplo.com --crawl               # web + nuclei stealth
reconx web https://app.ejemplo.com --active --show-responses   # + detección activa
reconx web https://app.ejemplo.com --http-tool httpx     # elegir engine de sondeo
reconx api https://api.ejemplo.com --spec openapi.json   # API REST/GraphQL
reconx scan ejemplo.com --max-hosts 10 --active          # pipeline completo
reconx web https://app.ejemplo.com --proxy http://127.0.0.1:8080 --json out.json
reconx console                                           # consola interactiva
```

En **modo consola** los responses relevantes (status, tamaño, cabeceras notables, fragmento de cuerpo y evidencia de cada hallazgo) se muestran automáticamente. Fuera de consola, añade `--show-responses`.

### Flags globales
`--profile {paranoid,stealth,normal}` · `--intensity {passive,safe,active}` · `--active` · `--test` · `--proxy URL` · `--verify` · `-H "K: V"` · `--scope a,b` · `--oob dominio` · `--http-tool {auto,httpx,native}` · `--no-install` · `--show-responses` · `--json FILE` · `--md FILE` · `--no-nuclei` · `--crawl` · `-v`

## Estructura

```
reconx/
  cli.py            Consola y subcomandos (incl. install)
  config.py         Perfiles de sigilo + eje de intensidad
  http_client.py    Cliente HTTP con jitter/UA/proxy/throttle
  runner.py         Orquestación + auto-instalación de binarios
  console.py        Salida + vista de responses
  attack_map.py     Reglas cabeceras->vectores y modelo de hallazgos
  report.py         Salida consola/JSON/Markdown
  modules/
    domain.py       Subdominios pasivos (fuentes seleccionables)
    web.py          Probe + cabeceras + nuclei + activo
    headers.py      Cabeceras -> vectores + fingerprint
    api.py          REST/GraphQL: docs, introspección, métodos, auth, errores
    active.py       Detección activa NO destructiva
    validate.py     Motor --test (validación segura)
```

## Licencia
MIT. Sin garantías. Úsalo de forma ética y legal.
