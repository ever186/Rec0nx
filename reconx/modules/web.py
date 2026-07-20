"""Reconocimiento de aplicaciones web (probe + cabeceras + nuclei + activo)."""
from __future__ import annotations
from typing import List
from .. import console, runner
from ..attack_map import Finding
from ..config import Settings
from ..http_client import StealthClient
from ..report import Report
from . import headers as headers_mod
from . import active as active_mod


def build_nuclei_cmd(target: str, settings: Settings,
                     severity: str = "critical,high,medium,low") -> List[str]:
    p = settings.profile
    cmd = ["nuclei", "-target", target, "-jsonl", "-silent", "-disable-update-check",
           "-no-color", "-rate-limit", str(max(int(p.rate), 1)),
           "-concurrency", str(p.concurrency), "-bulk-size", str(max(p.concurrency, 1)),
           "-timeout", str(p.timeout), "-retries", str(p.retries),
           "-severity", severity,
           "-exclude-tags", "dos,fuzz,brute-force,intrusive", "-exclude-tags", "headless"]
    if p.jitter[1] > 0:
        cmd += ["-rate-limit-minute", str(max(int(p.rate * 60 * 0.5), 1))]
    cmd += ["-random-agent"] if p.rotate_ua else ["-header", f"User-Agent: {settings.user_agent()}"]
    if settings.proxy:
        cmd += ["-proxy", settings.proxy]
    for k, v in settings.extra_headers.items():
        cmd += ["-header", f"{k}: {v}"]
    return cmd


def run_nuclei(target: str, settings: Settings,
               severity: str = "critical,high,medium,low") -> List[Finding]:
    if not runner.ensure_tool("nuclei", settings):
        return []
    cmd = build_nuclei_cmd(target, settings, severity)
    console.info(f"nuclei (stealth) sobre {target} — puede tardar por diseño.")
    rows = runner.run_jsonl(cmd, timeout=3600, verbose=settings.verbose)
    out = []
    for r in rows:
        info = r.get("info", {})
        sev = (info.get("severity") or "unknown").lower()
        name = info.get("name") or r.get("template-id", "nuclei")
        matched = r.get("matched-at") or r.get("host") or target
        cves = (info.get("classification", {}) or {}).get("cve-id") or []
        refs = info.get("reference") or []
        out.append(Finding(matched, f"[nuclei] {name}",
            sev if sev in ("critical","high","medium","low","info") else "info", "nuclei",
            evidence=r.get("template-id", ""),
            attack_vectors=list(info.get("tags") or [])[:6], confidence="firm",
            validate_hint=f"Re-lanzar solo la plantilla {r.get('template-id')} y validar.",
            reference=", ".join(cves) or (refs[0] if refs else ""),
            response_snippet=f"{r.get('template-id')} @ {matched}"))
    console.good(f"nuclei: {len(out)} coincidencias en {target}.")
    return out


def probe(target: str, settings: Settings, http_tool: str = "auto") -> dict:
    use_httpx = http_tool in ("auto", "httpx") and runner.which("httpx")
    if http_tool == "httpx" and not use_httpx:
        use_httpx = runner.ensure_tool("httpx", settings) and runner.which("httpx")
    if use_httpx:
        cmd = ["httpx", "-silent", "-json", "-title", "-tech-detect", "-status-code",
               "-no-color", "-rate-limit", str(max(int(settings.profile.rate), 1))]
        rows = runner.run_jsonl(cmd, input_text=target, timeout=120, verbose=settings.verbose)
        if rows:
            r = rows[0]
            return {"url": r.get("url", target),
                    "status": r.get("status_code") or r.get("status-code"),
                    "title": r.get("title", ""),
                    "tech": r.get("tech") or r.get("technologies") or [],
                    "webserver": r.get("webserver", "")}
    with StealthClient(settings) as c:
        resp = c.get(target)
    return {"url": resp.url, "status": resp.status, "title": "", "tech": [],
            "webserver": resp.headers.get("Server", ""), "_resp": resp}


def passive_urls(target: str, settings: Settings, limit: int = 200) -> List[str]:
    urls: List[str] = []
    domain = target.split("://")[-1].split("/")[0]
    if runner.which("gau") or (settings.auto_install and runner.ensure_tool("gau", settings)):
        urls += runner.run_lines(["gau", "--threads", "2", domain], timeout=180, verbose=settings.verbose)
    elif runner.which("waybackurls"):
        urls += runner.run_lines(["waybackurls", domain], timeout=180, verbose=settings.verbose)
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u); out.append(u)
        if len(out) >= limit:
            break
    return out


def run(target: str, settings: Settings, use_nuclei: bool = True, crawl: bool = False,
        http_tool: str = "auto") -> Report:
    if "://" not in target:
        target = "https://" + target
    console.rule(f"WEB :: {target}")
    info = probe(target, settings, http_tool)
    rep = Report(target=target, module="web")
    rep.meta = {"url": info.get("url"), "status": info.get("status"),
                "title": info.get("title") or "—", "server": info.get("webserver") or "—",
                "tech": ", ".join(info.get("tech") or []) or "—"}
    if not info.get("status"):
        console.warn(f"{target} no respondió; se omite el resto.")
        return rep

    rep.extend(headers_mod.run(target, settings).findings)

    urls_for_active = [target]
    if crawl:
        urls = passive_urls(target, settings)
        if urls:
            rep.add(Finding(target, f"URLs históricas descubiertas ({len(urls)})", "info",
                "web", evidence=", ".join(urls[:10]) + (" ..." if len(urls) > 10 else ""),
                attack_vectors=["Endpoints olvidados", "Parámetros para fuzzing dirigido"],
                confidence="confirmed"))
            rep.meta["urls_descubiertas"] = urls
            urls_for_active = urls + [target]

    if use_nuclei:
        rep.extend(run_nuclei(target, settings))

    if settings.is_active:
        rep.extend(active_mod.run(urls_for_active, settings))

    return rep
