"""Escaneo de cabeceras de un endpoint y derivación de vectores de ataque."""
from __future__ import annotations
from .. import console
from ..attack_map import analyze_headers, Finding
from ..config import Settings
from ..http_client import StealthClient, Response
from ..report import Report

TECH_HINTS = {
    "php": ["LFI/RFI si hay includes dinámicos", "Deserialización PHP"],
    "asp.net": ["ViewState deserialization", "Padding oracle (MS10-070)"],
    "express": ["Prototype pollution", "SSRF en middlewares"],
    "nginx": ["Path traversal por alias mal configurado"],
    "apache": [".htaccess bypass", "CVE de mod_* según versión"],
    "iis": ["Short filename (~) disclosure", "WebDAV"],
    "wordpress": ["Plugins vulnerables", "xmlrpc.php amplificación/bruteforce"],
    "drupal": ["Drupalgeddon según versión"],
    "tomcat": ["/manager expuesto", "Deserialización AJP (Ghostcat)"],
    "cloudflare": ["Origin IP bypass", "Reglas WAF a evadir"],
}


def _fingerprint(headers: dict, body: str) -> list:
    blob = " ".join(f"{k}:{v}" for k, v in headers.items()).lower() + " " + body[:2000].lower()
    hits = [t for t in TECH_HINTS if t in blob]
    if ("wp-content" in blob or "wp-includes" in blob) and "wordpress" not in hits:
        hits.append("wordpress")
    return hits


def scan_response(target: str, resp: Response) -> Report:
    rep = Report(target=target, module="headers")
    if not resp.ok:
        console.warn(f"{target}: {resp.error}")
        rep.meta = {"error": resp.error or "sin respuesta"}
        return rep
    rep.meta = {"status": resp.status, "final_url": resp.url,
        "redirect_chain": " -> ".join(map(str, resp.history)) if resp.history else "—",
        "server": resp.headers.get("Server", resp.headers.get("server", "—"))}
    rep.extend(analyze_headers(target, resp.headers))
    techs = _fingerprint(resp.headers, resp.body)
    if techs:
        vectors = []
        for t in techs:
            vectors += TECH_HINTS.get(t, [])
        rep.add(Finding(target, f"Tecnologías detectadas: {', '.join(techs)}", "info",
            "headers", evidence="; ".join(techs), attack_vectors=sorted(set(vectors))[:6],
            confidence="firm",
            validate_hint="Confirmar versiones exactas y cruzar con CVEs."))
    return rep


def run(target: str, settings: Settings) -> Report:
    console.info(f"Analizando cabeceras de {target}")
    with StealthClient(settings) as client:
        resp = client.get(target)
    rep = scan_response(target, resp)
    n = len([f for f in rep.findings if f.severity != "info"])
    console.good(f"{target}: {n} señales accionables desde cabeceras.")
    return rep
