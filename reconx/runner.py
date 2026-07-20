"""Orquestación e instalación de binarios externos.

Detecta qué herramientas hay en PATH y las ejecuta con flags de bajo ruido. Si
falta una y auto_install está activo, la instala al vuelo con métodos oficiales
(go install / apt / pip), o imprime la instrucción exacta si no puede.
"""
from __future__ import annotations
import json, os, shutil, subprocess
from dataclasses import dataclass
from typing import List, Optional
from . import console


@dataclass
class ToolResult:
    ok: bool
    stdout: str
    stderr: str
    code: int


KNOWN_TOOLS = {
    "subfinder": "Enumeración pasiva de subdominios (ProjectDiscovery)",
    "amass": "Enumeración de subdominios / OSINT (OWASP)",
    "dnsx": "Resolución DNS masiva y sondeo de registros",
    "httpx": "Sondeo HTTP, tech-detect, títulos y códigos",
    "nuclei": "Escaneo por plantillas basado en firmas",
    "naabu": "Descubrimiento de puertos SYN/CONNECT",
    "katana": "Crawling/spidering de aplicaciones web",
    "gau": "URLs históricas (Wayback / CommonCrawl)",
    "waybackurls": "URLs históricas (Wayback)",
    "ffuf": "Fuzzing de contenido/directorios",
    "whatweb": "Fingerprinting de tecnologías web",
}

# Cómo instalar cada herramienta. 'go' = módulo go install; 'apt'/'pip' alternativos.
INSTALL = {
    "subfinder": {"go": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
    "dnsx":      {"go": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
    "httpx":     {"go": "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
    "nuclei":    {"go": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    "naabu":     {"go": "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"},
    "katana":    {"go": "github.com/projectdiscovery/katana/cmd/katana@latest"},
    "gau":       {"go": "github.com/lc/gau/v2/cmd/gau@latest"},
    "waybackurls": {"go": "github.com/tomnomnom/waybackurls@latest"},
    "ffuf":      {"go": "github.com/ffuf/ffuf/v2@latest"},
    "amass":     {"go": "github.com/owasp-amass/amass/v4/...@master", "apt": "amass"},
    "whatweb":   {"apt": "whatweb"},
}


def which(tool: str) -> Optional[str]:
    p = shutil.which(tool)
    if p:
        return p
    # go instala en GOPATH/bin o ~/go/bin, que a veces no está en PATH
    gobin = os.environ.get("GOBIN") or os.path.join(os.path.expanduser("~"), "go", "bin")
    cand = os.path.join(gobin, tool)
    return cand if os.path.isfile(cand) else None


def available_tools() -> dict:
    return {t: which(t) for t in KNOWN_TOOLS}


def install_plan(tool: str) -> Optional[list]:
    """Devuelve el comando de instalación preferido según lo disponible."""
    spec = INSTALL.get(tool)
    if not spec:
        return None
    if "go" in spec and shutil.which("go"):
        return ["go", "install", "-v", spec["go"]]
    if "apt" in spec and shutil.which("apt-get"):
        sudo = ["sudo"] if os.geteuid() != 0 else []
        return sudo + ["apt-get", "install", "-y", spec["apt"]]
    if "pip" in spec:
        return ["pip", "install", spec["pip"]]
    return None


def install_tool(tool: str, verbose: bool = False, dry_run: bool = False) -> bool:
    if which(tool):
        console.info(f"{tool}: ya instalada.")
        return True
    plan = install_plan(tool)
    if not plan:
        spec = INSTALL.get(tool, {})
        hint = spec.get("go") or spec.get("apt") or "manual"
        console.warn(f"No sé instalar '{tool}' aquí (falta go/apt). Instálala manualmente: {hint}")
        return False
    console.info(f"Instalando {tool}: {' '.join(plan)}")
    if dry_run:
        return True
    res = run(plan, timeout=600, verbose=verbose)
    ok = res.ok and which(tool) is not None
    if ok:
        console.good(f"{tool} instalada.")
    else:
        console.warn(f"Falló la instalación de {tool}. Salida: {res.stderr[:200]}")
        if INSTALL.get(tool, {}).get("go"):
            console.info("Asegúrate de tener Go y ~/go/bin en tu PATH.")
    return ok


def ensure_tool(tool: str, settings=None) -> bool:
    """Garantiza que la herramienta exista; la instala al vuelo si procede."""
    if which(tool):
        return True
    auto = getattr(settings, "auto_install", False)
    verbose = getattr(settings, "verbose", False)
    if auto:
        console.info(f"'{tool}' no está; intentando auto-instalación...")
        return install_tool(tool, verbose=verbose)
    console.warn(f"'{tool}' no está en PATH ({KNOWN_TOOLS.get(tool, 'externa')}). "
                 f"Usa 'reconx install {tool}' o fallback nativo.")
    return False


def require(tool: str) -> bool:
    if not which(tool):
        console.warn(f"'{tool}' no está en PATH ({KNOWN_TOOLS.get(tool, 'externa')}).")
        return False
    return True


def run(cmd: List[str], timeout: int = 600, input_text: Optional[str] = None,
        verbose: bool = False) -> ToolResult:
    console.verbose("exec: " + " ".join(cmd), verbose)
    try:
        proc = subprocess.run(cmd, input=input_text, capture_output=True,
                              text=True, timeout=timeout)
        return ToolResult(proc.returncode == 0, proc.stdout or "", proc.stderr or "", proc.returncode)
    except subprocess.TimeoutExpired:
        console.warn(f"timeout tras {timeout}s: {cmd[0]}")
        return ToolResult(False, "", "timeout", 124)
    except FileNotFoundError:
        return ToolResult(False, "", f"binario no encontrado: {cmd[0]}", 127)
    except Exception as e:
        return ToolResult(False, "", str(e), 1)


def run_jsonl(cmd: List[str], **kw) -> List[dict]:
    res = run(cmd, **kw)
    out = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def run_lines(cmd: List[str], **kw) -> List[str]:
    return [l.strip() for l in run(cmd, **kw).stdout.splitlines() if l.strip()]
