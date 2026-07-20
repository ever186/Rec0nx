"""Reconocimiento de dominios: pasivo por defecto, con selección de fuente."""
from __future__ import annotations
import json, socket
from typing import List, Set
from .. import console, runner
from ..attack_map import Finding
from ..config import Settings
from ..http_client import StealthClient
from ..report import Report

SOURCES = ["crtsh", "subfinder", "amass"]


def _crtsh(domain: str, client: StealthClient) -> Set[str]:
    subs: Set[str] = set()
    r = client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
    if not r.ok or r.status != 200:
        return subs
    try:
        data = json.loads(r.body)
    except Exception:
        return subs
    for row in data:
        for line in row.get("name_value", "").splitlines():
            line = line.strip().lstrip("*.").lower()
            if line.endswith(domain):
                subs.add(line)
    return subs


def _subfinder(domain: str, settings: Settings) -> Set[str]:
    if not runner.ensure_tool("subfinder", settings):
        return set()
    lines = runner.run_lines(["subfinder", "-d", domain, "-silent", "-all"],
                             timeout=300, verbose=settings.verbose)
    return {l.lower() for l in lines if l.endswith(domain)}


def _amass(domain: str, settings: Settings) -> Set[str]:
    if not runner.ensure_tool("amass", settings):
        return set()
    lines = runner.run_lines(["amass", "enum", "-passive", "-d", domain, "-silent"],
                             timeout=300, verbose=settings.verbose)
    return {l.lower() for l in lines if l.endswith(domain)}


def _resolve(hosts: List[str], settings: Settings) -> dict:
    resolved = {}
    if runner.which("dnsx"):
        cmd = ["dnsx", "-silent", "-a", "-resp", "-json"]
        for row in runner.run_jsonl(cmd, input_text="\n".join(hosts), timeout=300,
                                    verbose=settings.verbose):
            host = row.get("host")
            if host:
                resolved[host] = (row.get("a") or ["?"])[0]
        return resolved
    for h in hosts:
        try:
            resolved[h] = socket.gethostbyname(h)
        except Exception:
            continue
    return resolved


def run(domain: str, settings: Settings, sources: List[str] | None = None) -> Report:
    sources = sources or ["crtsh", "subfinder", "amass"]
    rep = Report(target=domain, module="domain")
    console.info(f"Recon pasivo de {domain} (fuentes: {', '.join(sources)}; perfil {settings.profile.name})")
    all_subs: Set[str] = {domain}
    used = []
    if "crtsh" in sources:
        with StealthClient(settings) as client:
            ct = _crtsh(domain, client)
        if ct:
            all_subs |= ct; used.append("crt.sh")
        console.verbose(f"crt.sh -> {len(ct)}", settings.verbose)
    if "subfinder" in sources:
        sf = _subfinder(domain, settings)
        if sf:
            all_subs |= sf; used.append("subfinder")
    if "amass" in sources:
        am = _amass(domain, settings)
        if am:
            all_subs |= am; used.append("amass")

    hosts = sorted(all_subs)
    console.good(f"{len(hosts)} subdominios únicos (pasivo).")
    resolved = _resolve(hosts, settings)
    live = sorted(resolved)
    rep.meta = {"subdominios_totales": len(hosts), "resuelven": len(live),
                "fuentes": ", ".join(used) or "ninguna"}

    interesting = [h for h in live if any(kw in h for kw in
        ("dev","test","staging","stg","uat","qa","admin","internal","vpn","jenkins",
         "gitlab","api","git","jira","grafana","kibana","old","backup","legacy","beta","demo"))]
    if live:
        rep.add(Finding(domain, f"Superficie de ataque: {len(live)} hosts activos", "info",
            "domain", evidence=", ".join(live[:15]) + (" ..." if len(live) > 15 else ""),
            attack_vectors=["Enumeración de servicios por host"], confidence="confirmed"))
    if interesting:
        rep.add(Finding(domain, f"Subdominios sensibles por nomenclatura ({len(interesting)})",
            "low", "domain", evidence=", ".join(interesting[:20]),
            attack_vectors=["Entornos no productivos con menor hardening", "Paneles admin"],
            confidence="firm",
            validate_hint="Sondear estos hosts con el módulo web buscando login/paneles."))
    rep.meta["hosts_vivos"] = live
    return rep
