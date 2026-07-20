"""Modelo de hallazgos y mapeo cabeceras/observaciones -> vectores de ataque."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import List, Optional

SEVERITIES = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    target: str
    title: str
    severity: str
    category: str
    evidence: str = ""
    attack_vectors: List[str] = field(default_factory=list)
    confidence: str = "tentative"          # confirmed|firm|tentative
    validate_hint: Optional[str] = None
    validated: Optional[bool] = None       # None = no probado
    validation_note: str = ""
    reference: str = ""
    response_snippet: str = ""             # evidencia de response para consola
    def to_dict(self) -> dict:
        return asdict(self)


SECURITY_HEADERS = {
    "content-security-policy": "CSP", "strict-transport-security": "HSTS",
    "x-frame-options": "X-Frame-Options", "x-content-type-options": "nosniff",
    "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy",
}
INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version",
    "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime",
    "via", "x-backend-server", "x-served-by", "x-amz-cf-id"]


def analyze_headers(target: str, headers: dict) -> List[Finding]:
    h = {k.lower(): v for k, v in headers.items()}
    findings: List[Finding] = []
    if "content-security-policy" not in h:
        findings.append(Finding(target, "Ausencia de Content-Security-Policy", "medium",
            "headers", evidence="No se devuelve cabecera CSP.",
            attack_vectors=["XSS reflejado/almacenado", "Inyección de recursos", "Clickjacking"],
            confidence="firm",
            validate_hint="Buscar puntos de reflexión de input y probar canary XSS benigno.",
            reference="OWASP Secure Headers Project"))
    else:
        csp = h["content-security-policy"].lower()
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            findings.append(Finding(target, "CSP débil (unsafe-inline/unsafe-eval)", "medium",
                "headers", evidence=f"CSP: {h['content-security-policy'][:180]}",
                attack_vectors=["Bypass de CSP", "XSS con inline scripts"], confidence="firm",
                validate_hint="Comprobar si scripts inline se ejecutan pese a la CSP."))
    if "strict-transport-security" not in h:
        findings.append(Finding(target, "Ausencia de HSTS", "low", "headers",
            evidence="Sin Strict-Transport-Security.",
            attack_vectors=["SSL stripping / MITM en primer acceso", "Downgrade a HTTP"],
            confidence="firm",
            validate_hint="Verificar si el host responde en HTTP sin redirigir a HTTPS."))
    if "x-frame-options" not in h and "content-security-policy" not in h:
        findings.append(Finding(target, "Posible Clickjacking (sin XFO ni frame-ancestors)",
            "medium", "headers", evidence="Ni X-Frame-Options ni CSP frame-ancestors.",
            attack_vectors=["Clickjacking", "UI redressing"], confidence="firm",
            validate_hint="Intentar embeber la página en un <iframe> y ver si carga."))
    if "x-content-type-options" not in h:
        findings.append(Finding(target, "Falta X-Content-Type-Options: nosniff", "low",
            "headers", evidence="Sin nosniff.",
            attack_vectors=["MIME sniffing", "XSS vía content-type confusion"], confidence="firm"))
    acao = h.get("access-control-allow-origin")
    acac = h.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(Finding(target, "CORS inseguro: ACAO * con credenciales", "high",
            "headers", evidence="ACAO: * y Allow-Credentials: true.",
            attack_vectors=["Robo de datos autenticados cross-origin"], confidence="firm",
            validate_hint="Enviar Origin arbitrario con credenciales y ver si se refleja."))
    elif acao == "*":
        findings.append(Finding(target, "CORS permisivo (ACAO *)", "low", "headers",
            evidence="ACAO: *.", attack_vectors=["Lectura cross-origin no autenticada"],
            confidence="firm", validate_hint="Confirmar si endpoints sensibles heredan esto."))
    set_cookie = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    if set_cookie:
        sc = set_cookie.lower()
        missing = [n for n, k in (("HttpOnly", "httponly"), ("Secure", "secure"),
                                  ("SameSite", "samesite")) if k not in sc]
        if missing:
            findings.append(Finding(target, f"Cookies sin flags: {', '.join(missing)}",
                "medium" if "HttpOnly" in missing else "low", "headers",
                evidence=f"Set-Cookie: {set_cookie[:180]}",
                attack_vectors=(["Robo de sesión vía XSS"] if "HttpOnly" in missing else [])
                + (["CSRF"] if "SameSite" in missing else [])
                + (["Interceptación en claro"] if "Secure" in missing else []),
                confidence="firm"))
    leaks = {k: h[k] for k in INFO_LEAK_HEADERS if k in h}
    if leaks:
        detail = ", ".join(f"{k}: {v}" for k, v in leaks.items())
        findings.append(Finding(target, "Divulgación de información en cabeceras", "info",
            "headers", evidence=detail[:220],
            attack_vectors=["Fingerprinting de stack para CVEs conocidos"],
            confidence="confirmed",
            validate_hint="Cruzar versiones expuestas con CVEs conocidos."))
    return findings


def prioritize(findings: List[Finding]) -> List[Finding]:
    conf_rank = {"confirmed": 0, "firm": 1, "tentative": 2}
    return sorted(findings, key=lambda f: (
        SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
        conf_rank.get(f.confidence, 3)))


def worth_testing(f: Finding) -> bool:
    if f.validate_hint is None:
        return False
    if f.severity == "info":
        return False
    if f.confidence == "confirmed":
        return False
    return True
