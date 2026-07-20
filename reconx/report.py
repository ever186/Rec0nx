"""Agregación de resultados y salida (consola / JSON / markdown)."""
from __future__ import annotations
import json, os, time
from dataclasses import dataclass, field
from typing import List
from . import console
from .attack_map import Finding, prioritize


@dataclass
class Report:
    target: str
    module: str
    started: float = field(default_factory=time.time)
    findings: List[Finding] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    def add(self, f: Finding) -> None:
        self.findings.append(f)
    def extend(self, fs: List[Finding]) -> None:
        self.findings.extend(fs)

    def render_console(self, show_responses: bool = False) -> None:
        console.rule(f"{self.module.upper()} :: {self.target}")
        if self.meta:
            body = "\n".join(f"{k}: {v}" for k, v in self.meta.items()
                             if not isinstance(v, (list, dict)))
            if body:
                console.panel("Contexto", body)
        ordered = prioritize(self.findings)
        if not ordered:
            console.info("Sin hallazgos.")
            return
        rows = []
        for f in ordered:
            status = "—"
            if f.validated is True:
                status = "CONFIRMADO"
            elif f.validated is False:
                status = "falso positivo"
            rows.append([console.sev_tag(f.severity), f.title, f.confidence, status,
                         "; ".join(f.attack_vectors[:2]) or "—"])
        console.table(f"Hallazgos ({len(ordered)})",
            ["Sev", "Hallazgo", "Confianza", "--test", "Vectores probables"], rows)
        if show_responses:
            for f in ordered:
                if f.response_snippet:
                    console.evidence(f.title, f.severity, f.response_snippet)

    def to_dict(self) -> dict:
        return {"target": self.target, "module": self.module, "timestamp": self.started,
                "meta": self.meta, "findings": [f.to_dict() for f in prioritize(self.findings)]}

    def save_json(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)
        console.good(f"JSON guardado en {path}")

    def to_markdown(self) -> str:
        L = [f"# ReconX — {self.module} — {self.target}", ""]
        if self.meta:
            L.append("## Contexto")
            for k, v in self.meta.items():
                if not isinstance(v, (list, dict)):
                    L.append(f"- **{k}**: {v}")
            L.append("")
        L += ["## Hallazgos", "", "| Sev | Hallazgo | Confianza | --test | Vectores |",
              "|-----|----------|-----------|--------|----------|"]
        for f in prioritize(self.findings):
            st = "CONFIRMADO" if f.validated is True else ("falso positivo" if f.validated is False else "—")
            L.append(f"| {f.severity.upper()} | {f.title} | {f.confidence} | {st} | {'; '.join(f.attack_vectors) or '—'} |")
        return "\n".join(L)

    def save_markdown(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.to_markdown())
        console.good(f"Markdown guardado en {path}")


def merge_reports(reports: List[Report], target: str, module: str) -> Report:
    merged = Report(target=target, module=module)
    for r in reports:
        merged.extend(r.findings)
        merged.meta.update(r.meta)
    return merged
