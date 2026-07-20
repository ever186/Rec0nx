"""Perfiles de sigilo, eje de intensidad y configuración global de ReconX."""
from __future__ import annotations

import os
import random
from dataclasses import dataclass, field, asdict
from typing import Dict, List

USER_AGENTS: List[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
]


@dataclass
class Profile:
    name: str
    rate: float
    concurrency: int
    jitter: tuple
    timeout: int
    retries: int
    rotate_ua: bool
    desc: str


PROFILES: Dict[str, Profile] = {
    "paranoid": Profile("paranoid", 0.5, 1, (2.0, 6.0), 25, 1, False,
        "Máximo sigilo. Secuencial, muy lento, jitter alto. Para IPS/WAF agresivos."),
    "stealth": Profile("stealth", 2.0, 3, (0.8, 2.5), 20, 2, True,
        "Perfil por defecto. Bajo ruido con velocidad razonable."),
    "normal": Profile("normal", 10.0, 15, (0.0, 0.3), 15, 2, True,
        "Recon rápido. Solo en entornos autorizados sin monitorización sensible."),
}
DEFAULT_PROFILE = "stealth"

# Eje de INTENSIDAD (ortogonal al sigilo): cuánto se "toca" el objetivo.
#   passive : solo OSINT/lectura, sin payloads.
#   safe    : validación no intrusiva de hallazgos (--test clásico).
#   active  : probes activos NO destructivos (canaries, firmas de error, open
#             redirect, path traversal de lectura, host header). Confirma que la
#             vuln existe sin explotarla ni romper/robar nada.
INTENSITIES = ["passive", "safe", "active"]
DEFAULT_INTENSITY = "safe"


@dataclass
class Settings:
    profile: Profile
    intensity: str = DEFAULT_INTENSITY
    proxy: str | None = None
    insecure: bool = True
    follow_redirects: bool = True
    extra_headers: Dict[str, str] = field(default_factory=dict)
    output_dir: str = "reconx-out"
    json_out: str | None = None
    scope: List[str] = field(default_factory=list)
    do_test: bool = False
    verbose: bool = False
    auto_install: bool = True
    oob: str | None = None
    _ua_locked: str | None = None

    def user_agent(self) -> str:
        if not self.profile.rotate_ua:
            if self._ua_locked is None:
                self._ua_locked = random.choice(USER_AGENTS)
            return self._ua_locked
        return random.choice(USER_AGENTS)

    def sleep_jitter(self) -> float:
        lo, hi = self.profile.jitter
        return random.uniform(lo, hi)

    def base_headers(self) -> Dict[str, str]:
        h = {
            "User-Agent": self.user_agent(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "application/json;q=0.8,*/*;q=0.7",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
        h.update(self.extra_headers)
        return h

    @property
    def is_active(self) -> bool:
        return self.intensity == "active"

    def as_dict(self) -> dict:
        d = asdict(self)
        d["profile"] = self.profile.name
        d.pop("_ua_locked", None)
        return d


def build_settings(profile_name: str = DEFAULT_PROFILE, **kwargs) -> Settings:
    prof = PROFILES.get(profile_name, PROFILES[DEFAULT_PROFILE])
    if os.environ.get("RECONX_NO_INSTALL"):
        kwargs.setdefault("auto_install", False)
    return Settings(profile=prof, **kwargs)
