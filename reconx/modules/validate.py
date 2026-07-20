"""Motor --test: validación segura y NO destructiva de hallazgos."""
from __future__ import annotations
from typing import Tuple
from urllib.parse import urlparse
from .. import console, runner
from ..attack_map import Finding, worth_testing
from ..config import Settings
from ..http_client import StealthClient

EVIL_ORIGIN = "https://reconx-probe.example"


def _v_cors(f: Finding, client: StealthClient) -> Tuple:
    r = client.get(f.target, headers={"Origin": EVIL_ORIGIN})
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == EVIL_ORIGIN and acac == "true":
        return True, "Refleja un Origin arbitrario con credentials=true: explotable."
    if acao == EVIL_ORIGIN:
        return True, "Refleja Origin arbitrario (sin credenciales): fuga cross-origin real."
    if acao == "*":
        return True, "ACAO=* confirmado en re-test."
    return False, "No refleja el Origin arbitrario: probable falso positivo."


def _v_hsts(f: Finding, settings: Settings) -> Tuple:
    host = urlparse(f.target if "://" in f.target else "https://" + f.target).netloc
    with StealthClient(settings) as c:
        r = c.get(f"http://{host}/", allow_redirects=False)
    if not r.ok:
        return None, "No se pudo contactar por HTTP para confirmar."
    if r.status in (301, 302, 307, 308) and r.headers.get("Location", "").startswith("https://"):
        return False, "HTTP redirige a HTTPS: riesgo de SSL-strip bajo (falso positivo práctico)."
    if 200 <= r.status < 300:
        return True, f"Responde {r.status} por HTTP plano sin redirigir: SSL-strip viable."
    return None, f"Respuesta HTTP {r.status}; revisar manualmente."


def _v_header_absent(f: Finding, client: StealthClient) -> Tuple:
    r = client.get(f.target)
    if not r.ok:
        return None, "No se pudo reconfirmar."
    h = {k.lower(): v for k, v in r.headers.items()}
    title = f.title.lower()
    checks = {
        "content-security-policy": "content-security-policy" not in h,
        "hsts": "strict-transport-security" not in h,
        "x-content-type-options": "x-content-type-options" not in h,
        "clickjacking": "x-frame-options" not in h
            and "frame-ancestors" not in h.get("content-security-policy", "").lower(),
    }
    for key, absent in checks.items():
        if key in title:
            return (True, "Reconfirmado: la protección sigue ausente.") if absent \
                else (False, "La cabecera está presente en re-test: falso positivo.")
    return None, "Sin validador automático seguro para esta cabecera."


def _v_api_auth(f: Finding, client: StealthClient) -> Tuple:
    r_no = client.get(f.target)
    r_tok = client.get(f.target, headers={"Authorization": "Bearer reconx.invalid.token"})
    if not r_no.ok:
        return None, "Sin respuesta base para comparar."
    if r_no.status == 200 and r_tok.status == 200 and abs(len(r_no.body) - len(r_tok.body)) < 32 and len(r_no.body) > 2:
        return True, "Idéntica respuesta con y sin token: el endpoint no aplica auth (broken auth real)."
    if r_no.status in (401, 403):
        return False, f"Sin token responde {r_no.status}: sí exige auth, falso positivo."
    return None, "Comportamiento ambiguo; validar manualmente con dos cuentas."


def _v_verbose_error(f: Finding, client: StealthClient) -> Tuple:
    from .api import ERROR_SIGNS
    r = client.get(f.target)
    if any(s in r.body.lower() for s in ERROR_SIGNS):
        return True, "Stack trace / error verboso reproducido."
    return False, "El error no se reproduce: probable falso positivo."


def _v_nuclei(f: Finding, settings: Settings) -> Tuple:
    tid = f.evidence.strip()
    if not tid or not runner.which("nuclei"):
        return None, "No se puede reconfirmar (falta nuclei o id)."
    cmd = ["nuclei", "-target", f.target, "-id", tid, "-jsonl", "-silent",
           "-disable-update-check", "-no-color", "-rate-limit", "1", "-retries", "1"]
    rows = runner.run_jsonl(cmd, timeout=300, verbose=settings.verbose)
    return (True, f"Plantilla {tid} vuelve a coincidir: estable.") if rows \
        else (False, f"La plantilla {tid} no reproduce el match: posible falso positivo.")


def validate_finding(f: Finding, client: StealthClient, settings: Settings) -> None:
    title = f.title.lower()
    try:
        if f.category == "active":
            f.validated, f.validation_note = True, "Confirmado por probe activo no destructivo."
        elif f.category == "nuclei":
            f.validated, f.validation_note = _v_nuclei(f, settings)
        elif "cors" in title:
            f.validated, f.validation_note = _v_cors(f, client)
        elif "hsts" in title:
            f.validated, f.validation_note = _v_hsts(f, settings)
        elif "sin autenticación" in title or "broken auth" in title:
            f.validated, f.validation_note = _v_api_auth(f, client)
        elif "error verboso" in title or "stack trace" in title:
            f.validated, f.validation_note = _v_verbose_error(f, client)
        elif any(k in title for k in ("content-security-policy", "hsts", "clickjacking", "x-content-type-options")):
            f.validated, f.validation_note = _v_header_absent(f, client)
        else:
            f.validated, f.validation_note = None, "Requiere validación manual; no auto-validable sin riesgo."
    except Exception as e:
        f.validated, f.validation_note = None, f"Error validando: {e}"


def run(findings, settings: Settings) -> dict:
    candidates = [f for f in findings if worth_testing(f) or f.category == "active"]
    skipped = len(findings) - len(candidates)
    console.rule("VALIDACIÓN --test (segura, no destructiva)")
    console.info(f"{len(candidates)} a validar; {skipped} omitidos (info, ya confirmados o sin check seguro).")
    confirmed = false_pos = manual = 0
    with StealthClient(settings) as client:
        for f in candidates:
            validate_finding(f, client, settings)
            if f.validated is True:
                confirmed += 1
                console.good(f"CONFIRMADO: {f.title} — {f.validation_note}")
            elif f.validated is False:
                false_pos += 1
                console.warn(f"Falso positivo: {f.title} — {f.validation_note}")
            else:
                manual += 1
                console.info(f"Manual: {f.title} — {f.validation_note}")
    return {"validados": len(candidates), "confirmados": confirmed,
            "falsos_positivos": false_pos, "requieren_manual": manual, "omitidos": skipped}
