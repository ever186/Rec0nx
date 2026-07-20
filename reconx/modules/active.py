"""Detección ACTIVA pero NO destructiva de vulnerabilidades.

Filosofía: confirmar que una vulnerabilidad *existe* con la mínima interacción
posible, usando marcadores benignos y detección de firmas. NO explota, NO extrae
datos sensibles, NO ejecuta acciones de escritura/borrado. Es el mismo tipo de
comprobación que hace un scanner DAST (ZAP/Burp/nuclei): reduce falsos positivos
sin romper el objetivo.

Solo se ejecuta con intensidad 'active'. Respeta el throttling del perfil de
sigilo, así que sigue siendo de bajo ruido (aunque tarde más).

Probes:
  - reflected_xss    : canary benigno; comprueba reflexión SIN codificar.
  - error_sqli       : una comilla; detecta firmas de error SQL (sin extraer datos).
  - open_redirect    : parámetro de redirección a canary; mira Location.
  - path_traversal   : lectura de un fichero de sistema conocido (solo confirmar).
  - host_header      : Host falsificado; mira reflexión en cuerpo/Location.
"""
from __future__ import annotations
import random
import re
import string
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import List, Dict
from .. import console
from ..attack_map import Finding
from ..config import Settings
from ..http_client import StealthClient

REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_url", "return", "returnurl",
                   "return_url", "dest", "destination", "continue", "goto", "rurl", "target"}
FILE_PARAMS = {"file", "path", "page", "template", "doc", "document", "include",
               "view", "load", "download", "read", "filename", "dir"}
SQL_ERRORS = ["you have an error in your sql syntax", "warning: mysql", "sqlstate",
              "unclosed quotation mark", "ora-0", "psql: error", "sqlite3.operationalerror",
              "microsoft ole db", "odbc sql", "pg_query", "mysql_fetch",
              "syntax error at or near", "quoted string not properly terminated"]
# Firma de /etc/passwd y win.ini: solo para CONFIRMAR el traversal, no para robar datos.
TRAVERSAL_PROBES = [("../../../../../../etc/passwd", re.compile(r"root:.*:0:0:")),
                    ("..\\..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[fonts\]", re.I))]


def _rand(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _set_param(url: str, param: str, value: str) -> str:
    p = urlparse(url)
    qs = parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    return urlunparse(p._replace(query=urlencode(qs, doseq=True)))


def _params(url: str) -> List[str]:
    return list(parse_qs(urlparse(url).query, keep_blank_values=True).keys())


# ---------------------------------------------------------------------------
# Probes individuales (cada uno devuelve Finding o None)
# ---------------------------------------------------------------------------

def probe_reflected_xss(url: str, param: str, client: StealthClient):
    token = "rx" + _rand()
    # marcador con caracteres que revelan si hay codificación de salida
    payload = f"{token}<{token}>"
    test = _set_param(url, param, payload)
    r = client.get(test)
    if r.ok and payload in r.body:
        idx = r.body.find(payload)
        snippet = r.body[max(0, idx - 40): idx + len(payload) + 40]
        return Finding(test, f"XSS reflejado potencial en parámetro '{param}'", "high",
            "active", evidence=f"El marcador '<{token}>' se refleja SIN codificar.",
            attack_vectors=["Reflected XSS", "Robo de sesión si la cookie no es HttpOnly"],
            confidence="firm",
            validate_hint="Marcador reflejado sin sanitizar; construir PoC manual autorizado.",
            response_snippet=f"...{snippet}...")
    return None


def probe_error_sqli(url: str, param: str, client: StealthClient):
    base = client.get(_set_param(url, param, "1"))
    inj = client.get(_set_param(url, param, "1'"))
    if not inj.ok:
        return None
    low = inj.body.lower()
    for sign in SQL_ERRORS:
        if sign in low and sign not in base.body.lower():
            idx = low.find(sign)
            return Finding(_set_param(url, param, "1'"),
                f"Inyección SQL (error-based) potencial en '{param}'", "high", "active",
                evidence=f"Firma de error SQL tras añadir comilla: '{sign}'",
                attack_vectors=["SQL Injection"], confidence="firm",
                validate_hint="Firma de error SQL; confirmar con prueba booleana manual autorizada.",
                response_snippet=f"...{inj.body[max(0, idx-40):idx+80]}...")
    return None


def probe_open_redirect(url: str, param: str, client: StealthClient):
    canary = "reconx-canary.example"
    r = client.get(_set_param(url, param, f"https://{canary}/"), allow_redirects=False)
    loc = r.headers.get("Location", "") or r.headers.get("location", "")
    if r.status in (301, 302, 303, 307, 308) and canary in loc:
        return Finding(_set_param(url, param, f"https://{canary}/"),
            f"Open Redirect en parámetro '{param}'", "medium", "active",
            evidence=f"Location apunta al canary externo: {loc[:120]}",
            attack_vectors=["Open Redirect", "Phishing / robo de token OAuth"],
            confidence="firm", validate_hint="Redirección a dominio externo confirmada.",
            response_snippet=f"{r.status} Location: {loc[:160]}")
    return None


def probe_path_traversal(url: str, param: str, client: StealthClient):
    for payload, sig in TRAVERSAL_PROBES:
        r = client.get(_set_param(url, param, payload))
        if r.ok and sig.search(r.body):
            m = sig.search(r.body)
            return Finding(_set_param(url, param, payload),
                f"Path Traversal / LFI en parámetro '{param}'", "high", "active",
                evidence="Se confirma lectura de fichero de sistema conocido.",
                attack_vectors=["Local File Inclusion", "Lectura de ficheros sensibles"],
                confidence="firm",
                validate_hint="Traversal confirmado por firma de fichero de sistema.",
                response_snippet=f"match: {r.body[m.start():m.start()+60]}")
    return None


def probe_host_header(url: str, client: StealthClient):
    canary = "reconx-canary.example"
    r = client.get(url, headers={"Host": canary}, allow_redirects=False)
    loc = r.headers.get("Location", "") or r.headers.get("location", "")
    if canary in loc or canary in r.body:
        where = "Location" if canary in loc else "cuerpo"
        return Finding(url, "Host Header Injection potencial", "medium", "active",
            evidence=f"El Host falsificado se refleja en {where}.",
            attack_vectors=["Web cache poisoning", "Password reset poisoning", "Open redirect"],
            confidence="firm", validate_hint="Host reflejado sin validar.",
            response_snippet=f"{r.status} {where}: {(loc or r.body[:120])[:160]}")
    return None


# ---------------------------------------------------------------------------
# Orquestador
# ---------------------------------------------------------------------------

def scan_url(url: str, client: StealthClient, settings: Settings) -> List[Finding]:
    findings: List[Finding] = []
    params = _params(url)
    # Host header injection: no depende de parámetros
    hh = probe_host_header(url, client)
    if hh:
        findings.append(hh)
    for p in params:
        for probe in (probe_reflected_xss, probe_error_sqli):
            f = probe(url, p, client)
            if f:
                findings.append(f)
        if p.lower() in REDIRECT_PARAMS:
            f = probe_open_redirect(url, p, client)
            if f:
                findings.append(f)
        if p.lower() in FILE_PARAMS:
            f = probe_path_traversal(url, p, client)
            if f:
                findings.append(f)
    return findings


def run(urls: List[str], settings: Settings, max_urls: int = 40) -> List[Finding]:
    if not settings.is_active:
        return []
    targets = [u for u in urls if "?" in u][:max_urls] or urls[:max_urls]
    console.rule("DETECCIÓN ACTIVA (no destructiva)")
    console.info(f"Probando {len(targets)} URL(s) con parámetros. Solo confirmación, sin explotación.")
    findings: List[Finding] = []
    with StealthClient(settings) as client:
        for u in targets:
            fs = scan_url(u, client, settings)
            for f in fs:
                console.good(f"[activo] {f.title}")
            findings.extend(fs)
    if not findings:
        console.info("Detección activa: sin vulnerabilidades activas confirmadas.")
    return findings
