"""Reconocimiento y análisis de superficie de APIs (REST / GraphQL)."""
from __future__ import annotations
import json, re
from typing import List, Optional
from urllib.parse import urljoin
from .. import console
from ..attack_map import Finding, analyze_headers
from ..config import Settings
from ..http_client import StealthClient, Response
from ..report import Report

COMMON_API_DOCS = ["/swagger.json", "/swagger/v1/swagger.json", "/openapi.json",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/swagger-ui.html",
    "/api/swagger.json", "/.well-known/openapi.json", "/redoc"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]
ERROR_SIGNS = ["traceback (most recent call last)", "stack trace", "at java.",
    "system.web", "org.springframework", "sqlstate", "ora-0",
    "you have an error in your sql syntax", "microsoft ole db",
    "exception in thread", ".php on line", "django.db", "warning: mysql"]
GRAPHQL_INTROSPECTION = {"query": "query{__schema{queryType{name}}}"}


def _looks_json(resp: Response) -> bool:
    ct = resp.headers.get("Content-Type", resp.headers.get("content-type", "")).lower()
    if "json" in ct:
        return True
    b = resp.body.strip()
    return b.startswith("{") or b.startswith("[")


def check_docs(base: str, client: StealthClient) -> List[Finding]:
    out = []
    for path in COMMON_API_DOCS:
        url = urljoin(base, path)
        r = client.get(url)
        if r.ok and r.status == 200 and ("swagger" in r.body.lower()
                or "openapi" in r.body.lower() or _looks_json(r)):
            out.append(Finding(url, "Documentación de API expuesta", "low", "api",
                evidence=f"{path} -> 200",
                attack_vectors=["Mapa completo de endpoints", "Operaciones privilegiadas"],
                confidence="confirmed",
                validate_hint="Parsear el spec y priorizar endpoints de escritura/admin.",
                response_snippet=f"GET {path} -> 200 ({r.size} bytes)"))
            break
    return out


def check_graphql(base: str, client: StealthClient) -> List[Finding]:
    out = []
    for path in GRAPHQL_PATHS:
        url = urljoin(base, path)
        r = client.request("POST", url, headers={"Content-Type": "application/json"},
                           body=json.dumps(GRAPHQL_INTROSPECTION))
        if r.ok and "__schema" in r.body and "queryType" in r.body:
            out.append(Finding(url, "GraphQL con introspección habilitada", "medium", "api",
                evidence=f"{path}: introspección responde __schema",
                attack_vectors=["Mapeo del esquema", "Mutaciones sensibles", "IDOR/BOLA"],
                confidence="confirmed",
                validate_hint="Extraer mutaciones y campos sensibles del esquema.",
                response_snippet=f"POST {path} introspection -> __schema presente"))
            break
    return out


def check_methods(url: str, client: StealthClient) -> List[Finding]:
    out = []
    r = client.request("OPTIONS", url)
    allow = r.headers.get("Allow") or r.headers.get("allow")
    if allow:
        risky = [m.strip().upper() for m in allow.split(",")
                 if m.strip().upper() in ("PUT", "DELETE", "PATCH", "TRACE")]
        if risky:
            out.append(Finding(url, f"Métodos peligrosos permitidos: {', '.join(risky)}",
                "low", "api", evidence=f"Allow: {allow}",
                attack_vectors=(["Modificación/borrado"] if {"PUT","DELETE","PATCH"} & set(risky) else [])
                + (["XST vía TRACE"] if "TRACE" in risky else []), confidence="firm",
                validate_hint="Probar el método sobre un recurso propio (no destructivo).",
                response_snippet=f"OPTIONS -> Allow: {allow}"))
    return out


def check_auth(url: str, client: StealthClient) -> List[Finding]:
    out = []
    r = client.get(url)
    if not r.ok:
        return out
    if r.status == 200 and _looks_json(r) and len(r.body) > 2:
        if bool(re.search(r'"\w+"\s*:', r.body)) or r.body.strip().startswith("["):
            out.append(Finding(url, "Endpoint de API responde datos sin autenticación",
                "high", "api", evidence=f"200 JSON sin Authorization ({r.size} bytes).",
                attack_vectors=["BOLA/IDOR", "Exposición de datos", "Broken Function Level Auth"],
                confidence="tentative",
                validate_hint="Repetir con y sin token; si es idéntico y sensible, es real.",
                response_snippet=f"GET {url} -> 200 JSON: {r.body[:160]}"))
    low = r.body.lower()
    for sign in ERROR_SIGNS:
        if sign in low:
            out.append(Finding(url, "Error verboso / stack trace expuesto", "medium", "api",
                evidence=f"Coincidencia: '{sign}'",
                attack_vectors=["Fuga de rutas y versiones", "Pistas de inyección"],
                confidence="firm",
                validate_hint="Reproducir el error y extraer versión/stack.",
                response_snippet=f"Fragmento: ...{low[max(0, low.find(sign)-40):low.find(sign)+60]}..."))
            break
    return out


def parse_openapi(spec_text: str, base: Optional[str]) -> List[str]:
    try:
        spec = json.loads(spec_text)
    except Exception:
        return []
    paths = list((spec.get("paths") or {}).keys())
    return [urljoin(base, p.lstrip("/")) for p in paths] if base else paths


def run(target: str, settings: Settings, spec: Optional[str] = None,
        endpoints: Optional[List[str]] = None) -> Report:
    if "://" not in target:
        target = "https://" + target
    console.rule(f"API :: {target}")
    rep = Report(target=target, module="api")
    with StealthClient(settings) as client:
        base_resp = client.get(target)
        rep.meta = {"status": base_resp.status,
            "content_type": base_resp.headers.get("Content-Type",
                base_resp.headers.get("content-type", "—"))}
        rep.extend(analyze_headers(target, base_resp.headers))
        rep.extend(check_docs(target, client))
        rep.extend(check_graphql(target, client))
        rep.extend(check_methods(target, client))
        rep.extend(check_auth(target, client))
        eps = list(endpoints or [])
        if spec:
            eps += parse_openapi(spec, target)
        if eps:
            rep.meta["endpoints_analizados"] = len(eps)
            for ep in eps[:50]:
                rep.extend(check_auth(ep, client))
                rep.extend(check_methods(ep, client))
    n = len([f for f in rep.findings if f.severity in ("high", "critical")])
    console.good(f"API {target}: {len(rep.findings)} hallazgos ({n} altos/críticos).")
    return rep
