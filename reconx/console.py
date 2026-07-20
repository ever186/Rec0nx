"""Salida por consola. Usa rich si está disponible; si no, texto plano."""
from __future__ import annotations
import sys
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.syntax import Syntax
    from rich import box
    _RICH = True
    _c = Console(stderr=False)
    _err = Console(stderr=True)
except Exception:
    _RICH = False
    _c = _err = None

SEV_COLOR = {"critical": "bold white on red", "high": "bold red", "medium": "yellow",
             "low": "cyan", "info": "dim white", "unknown": "white"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def banner() -> None:
    art = r"""
  ___                    __  __
 | _ \___ __ ___ _ _ __ \ \/ /   stealth recon console
 |   / -_) _/ _ \ ' \\ \/ >  <    for authorized pentests only
 |_|_\___\__\___/_||_/\/ /_/\_\   v0.2.0
"""
    _c.print(f"[bold green]{art}[/bold green]") if _RICH else print(art)


def info(m: str) -> None:
    _c.print(f"[cyan][*][/cyan] {m}") if _RICH else print(f"[*] {m}")
def good(m: str) -> None:
    _c.print(f"[bold green][+][/bold green] {m}") if _RICH else print(f"[+] {m}")
def warn(m: str) -> None:
    _err.print(f"[yellow][!][/yellow] {m}") if _RICH else print(f"[!] {m}", file=sys.stderr)
def error(m: str) -> None:
    _err.print(f"[bold red][x][/bold red] {m}") if _RICH else print(f"[x] {m}", file=sys.stderr)
def verbose(m: str, enabled: bool) -> None:
    if not enabled:
        return
    _c.print(f"[dim][>] {m}[/dim]") if _RICH else print(f"[>] {m}")
def rule(t: str) -> None:
    _c.rule(f"[bold]{t}") if _RICH else print(f"\n=== {t} ===")


def sev_tag(sev: str) -> str:
    sev = (sev or "unknown").lower()
    return f"[{SEV_COLOR.get(sev, 'white')}]{sev.upper()}[/]" if _RICH else sev.upper()


def table(title: str, columns, rows) -> None:
    if not rows:
        info(f"{title}: sin resultados.")
        return
    if _RICH:
        t = Table(title=title, box=box.SIMPLE_HEAVY, header_style="bold magenta")
        for c in columns:
            t.add_column(c, overflow="fold")
        for r in rows:
            t.add_row(*[str(x) for x in r])
        _c.print(t)
    else:
        print(f"\n{title}")
        print(" | ".join(columns)); print("-" * 60)
        for r in rows:
            print(" | ".join(str(x) for x in r))


def panel(title: str, body: str) -> None:
    _c.print(Panel(body, title=title, border_style="green")) if _RICH else print(f"\n== {title} ==\n{body}")


def evidence(title: str, sev: str, snippet: str) -> None:
    """Muestra el fragmento de response relevante de un hallazgo."""
    if _RICH:
        _c.print(Panel(snippet, title=f"{sev_tag(sev)} {title}",
                       border_style="magenta", box=box.ROUNDED))
    else:
        print(f"\n--- [{sev.upper()}] {title} ---\n{snippet}")


def response_view(label: str, status: int, size: int, elapsed: float,
                  headers: dict | None = None, body: str = "") -> None:
    """Vista compacta de un response HTTP relevante (modo consola)."""
    color = "green" if 200 <= status < 300 else ("yellow" if status < 400 else "red")
    head = f"{label}  ->  [{color}]{status}[/{color}]  {size}B  {elapsed*1000:.0f}ms" if _RICH \
        else f"{label} -> {status}  {size}B  {elapsed*1000:.0f}ms"
    interesting = {}
    if headers:
        for k in ("Server", "X-Powered-By", "Location", "Content-Type",
                  "Set-Cookie", "WWW-Authenticate", "Access-Control-Allow-Origin"):
            v = headers.get(k) or headers.get(k.lower())
            if v:
                interesting[k] = v
    lines = [f"{k}: {v}" for k, v in interesting.items()]
    if body:
        lines.append("")
        lines.append(body[:400].strip())
    body_txt = "\n".join(lines)
    if _RICH:
        _c.print(head)
        if body_txt:
            _c.print(Panel(body_txt, border_style=color, box=box.MINIMAL))
    else:
        print(head)
        if body_txt:
            print(body_txt)


def print_raw(t: str) -> None:
    _c.print(t) if _RICH else print(t)
