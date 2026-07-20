"""Interfaz de línea de comandos de ReconX (consola tipo msfconsole)."""
from __future__ import annotations
import argparse, sys
from typing import List
from . import __version__, console, runner
from .config import PROFILES, DEFAULT_PROFILE, INTENSITIES, DEFAULT_INTENSITY, build_settings, Settings
from .report import Report, merge_reports
from .modules import domain as m_domain
from .modules import web as m_web
from .modules import api as m_api
from .modules import headers as m_headers
from .modules import validate as m_validate

LEGAL = ("Uso exclusivo en sistemas con autorización explícita por escrito. "
         "El modo activo envía payloads no destructivos; aun así, úsalo solo dentro de tu alcance.")


def _parse_headers(items):
    out = {}
    for it in items or []:
        if ":" in it:
            k, v = it.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _settings_from_args(args) -> Settings:
    intensity = "active" if getattr(args, "active", False) else getattr(args, "intensity", DEFAULT_INTENSITY)
    return build_settings(
        profile_name=args.profile, intensity=intensity, proxy=args.proxy,
        insecure=not args.verify, extra_headers=_parse_headers(args.header),
        do_test=args.test, verbose=args.verbose, oob=getattr(args, "oob", None),
        auto_install=not getattr(args, "no_install", False),
        scope=[s.strip() for s in (args.scope or "").split(",") if s.strip()])


def _finalize(rep: Report, args, settings: Settings) -> None:
    if settings.do_test:
        rep.meta["validacion"] = m_validate.run(rep.findings, settings)
    rep.render_console(show_responses=getattr(args, "show_responses", False) or settings.is_active)
    if args.json:
        rep.save_json(args.json)
    if args.md:
        rep.save_markdown(args.md)


# -- handlers ---------------------------------------------------------------

def cmd_tools(args) -> int:
    console.rule("Herramientas externas")
    rows = [[t, "sí" if p else "no", runner.KNOWN_TOOLS[t]] for t, p in runner.available_tools().items()]
    console.table("Binarios orquestables", ["Herramienta", "Disponible", "Uso"], rows)
    missing = [t for t, p in runner.available_tools().items() if not p]
    if missing:
        console.info(f"Faltan: {', '.join(missing)}. Instálalas con: reconx install --all")
    return 0


def cmd_install(args) -> int:
    console.rule("Instalación de herramientas")
    targets = list(runner.KNOWN_TOOLS) if args.all else (args.tools or [])
    if not targets:
        console.warn("Indica herramientas o usa --all. Ej: reconx install nuclei httpx")
        return 1
    ok = 0
    for t in targets:
        if t not in runner.KNOWN_TOOLS:
            console.warn(f"Desconocida: {t}")
            continue
        if runner.install_tool(t, verbose=args.verbose, dry_run=args.dry_run):
            ok += 1
    console.good(f"{ok}/{len(targets)} listas.")
    if any(runner.INSTALL.get(t, {}).get("go") for t in targets):
        console.info("Recuerda tener ~/go/bin en tu PATH para usar las herramientas de Go.")
    return 0


def cmd_domain(args) -> int:
    s = _settings_from_args(args)
    srcs = [x.strip() for x in (args.source or "").split(",") if x.strip()] or None
    _finalize(m_domain.run(args.target, s, sources=srcs), args, s)
    return 0


def cmd_web(args) -> int:
    s = _settings_from_args(args)
    rep = m_web.run(args.target, s, use_nuclei=not args.no_nuclei, crawl=args.crawl,
                    http_tool=args.http_tool)
    _finalize(rep, args, s)
    return 0


def cmd_api(args) -> int:
    s = _settings_from_args(args)
    spec_text = None
    if args.spec:
        try:
            with open(args.spec, encoding="utf-8") as fh:
                spec_text = fh.read()
        except OSError as e:
            console.error(f"No se pudo leer el spec: {e}")
    _finalize(m_api.run(args.target, s, spec=spec_text, endpoints=args.endpoint), args, s)
    return 0


def cmd_headers(args) -> int:
    s = _settings_from_args(args)
    tgt = args.target if "://" in args.target else "https://" + args.target
    _finalize(m_headers.run(tgt, s), args, s)
    return 0


def cmd_scan(args) -> int:
    s = _settings_from_args(args)
    target = args.target
    reports: List[Report] = []
    is_url = "://" in target or "/" in target
    root = target.split("://")[-1].split("/")[0]
    if not is_url:
        console.rule("FASE 1 — Dominios")
        drep = m_domain.run(root, s)
        reports.append(drep)
        hosts = drep.meta.get("hosts_vivos", [])[: args.max_hosts]
    else:
        hosts = [target]
    console.rule("FASE 2 — Web / cabeceras")
    for h in hosts or [root]:
        url = h if "://" in h else "https://" + h
        reports.append(m_web.run(url, s, use_nuclei=not args.no_nuclei, crawl=args.crawl,
                                 http_tool=args.http_tool))
    merged = merge_reports(reports, target=target, module="scan")
    _finalize(merged, args, s)
    return 0


def cmd_console(args) -> int:
    console.banner()
    console.info("Modo interactivo. 'help' o 'exit'. " + LEGAL)
    s = _settings_from_args(args)
    while True:
        try:
            line = input("reconx> ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); return 0
        if not line:
            continue
        if line in ("exit", "quit"):
            return 0
        if line == "help":
            console.print_raw("Comandos: domain <d> | web <url> | api <url> | headers <url> | "
                "install <tool|--all> | tools | set profile <p> | set intensity <passive|safe|active> "
                "| set test on/off | exit")
            continue
        parts = line.split(); cmd, rest = parts[0], parts[1:]
        if cmd == "set" and len(rest) >= 2:
            if rest[0] == "profile" and rest[1] in PROFILES:
                s = build_settings(rest[1], intensity=s.intensity, insecure=s.insecure,
                                   do_test=s.do_test, auto_install=s.auto_install)
                console.good(f"profile = {rest[1]}")
            elif rest[0] == "intensity" and rest[1] in INTENSITIES:
                s.intensity = rest[1]; console.good(f"intensity = {rest[1]}")
            elif rest[0] == "test":
                s.do_test = rest[1] in ("on", "true", "1"); console.good(f"test = {s.do_test}")
            continue
        if cmd == "tools":
            cmd_tools(args); continue
        if cmd == "install":
            for t in rest:
                if t == "--all":
                    for k in runner.KNOWN_TOOLS:
                        runner.install_tool(k)
                else:
                    runner.install_tool(t)
            continue
        if not rest:
            console.warn("Falta objetivo."); continue
        target = rest[0]
        try:
            if cmd == "domain":
                rep = m_domain.run(target, s)
            elif cmd == "web":
                rep = m_web.run(target, s, use_nuclei=not args.no_nuclei)
            elif cmd == "api":
                rep = m_api.run(target, s)
            elif cmd == "headers":
                rep = m_headers.run(target if "://" in target else "https://" + target, s)
            else:
                console.warn(f"Comando desconocido: {cmd}"); continue
            if s.do_test:
                m_validate.run(rep.findings, s)
            rep.render_console(show_responses=True)
        except Exception as e:
            console.error(str(e))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="reconx",
        description="ReconX — consola de reconocimiento sigiloso para pentest autorizado.",
        epilog=LEGAL)
    p.add_argument("--version", action="version", version=f"ReconX {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--profile", choices=list(PROFILES), default=DEFAULT_PROFILE,
                        help="Perfil de sigilo (def: stealth).")
    common.add_argument("--intensity", choices=INTENSITIES, default=DEFAULT_INTENSITY,
                        help="Cuánto se toca el objetivo (def: safe).")
    common.add_argument("--active", action="store_true",
                        help="Atajo de --intensity active (detección activa no destructiva).")
    common.add_argument("--test", action="store_true", help="Validar hallazgos (no destructivo).")
    common.add_argument("--proxy", help="Proxy HTTP(S), p.ej. http://127.0.0.1:8080")
    common.add_argument("--verify", action="store_true", help="Verificar TLS (por defecto se ignora).")
    common.add_argument("-H", "--header", action="append", help="Cabecera extra 'K: V' (repetible).")
    common.add_argument("--scope", help="Dominios/hosts en scope, separados por comas.")
    common.add_argument("--oob", help="Dominio OOB para checks fuera de banda.")
    common.add_argument("--json", help="Exportar a JSON.")
    common.add_argument("--md", help="Exportar a Markdown.")
    common.add_argument("--no-nuclei", action="store_true", help="No ejecutar nuclei.")
    common.add_argument("--crawl", action="store_true", help="Descubrir URLs (gau/waybackurls).")
    common.add_argument("--http-tool", choices=["auto", "httpx", "native"], default="auto",
                        help="Motor de sondeo HTTP.")
    common.add_argument("--no-install", action="store_true", help="No auto-instalar herramientas que falten.")
    common.add_argument("--show-responses", action="store_true", help="Mostrar responses relevantes.")
    common.add_argument("-v", "--verbose", action="store_true")

    sub = p.add_subparsers(dest="cmd")

    sp = sub.add_parser("domain", parents=[common], help="Recon pasivo de subdominios.")
    sp.add_argument("target"); sp.add_argument("--source", help="Fuentes: crtsh,subfinder,amass")
    sp.set_defaults(func=cmd_domain)

    sp = sub.add_parser("web", parents=[common], help="Recon web + nuclei + activo.")
    sp.add_argument("target"); sp.set_defaults(func=cmd_web)

    sp = sub.add_parser("api", parents=[common], help="Análisis de superficie de API.")
    sp.add_argument("target"); sp.add_argument("--spec", help="Spec OpenAPI/Swagger JSON.")
    sp.add_argument("--endpoint", action="append", help="Endpoint concreto (repetible).")
    sp.set_defaults(func=cmd_api)

    sp = sub.add_parser("headers", parents=[common], help="Cabeceras -> vectores.")
    sp.add_argument("target"); sp.set_defaults(func=cmd_headers)

    sp = sub.add_parser("scan", parents=[common], help="Pipeline completo.")
    sp.add_argument("target"); sp.add_argument("--max-hosts", type=int, default=10)
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("install", parents=[common], help="Instalar binarios externos.")
    sp.add_argument("tools", nargs="*", help="Herramientas a instalar.")
    sp.add_argument("--all", action="store_true", help="Instalar todas las conocidas.")
    sp.add_argument("--dry-run", action="store_true", help="Solo mostrar qué se instalaría.")
    sp.set_defaults(func=cmd_install)

    sp = sub.add_parser("tools", parents=[common], help="Ver binarios disponibles.")
    sp.set_defaults(func=cmd_tools)

    sp = sub.add_parser("console", parents=[common], help="Prompt interactivo.")
    sp.set_defaults(func=cmd_console)
    return p


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        console.banner(); parser.print_help(); return 0
    return args.func(args)
