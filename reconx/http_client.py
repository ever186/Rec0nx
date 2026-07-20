"""Cliente HTTP sigiloso.

Aplica jitter, rotación de UA, proxy opcional (Burp/ZAP) y throttling acorde al
perfil. Usa httpx si está disponible; si no, cae a urllib de la stdlib.
"""
from __future__ import annotations
import ssl, time, urllib.request, urllib.error
from dataclasses import dataclass, field
from typing import Dict, Optional
from .config import Settings
try:
    import httpx
    _HTTPX = True
except Exception:
    _HTTPX = False


@dataclass
class Response:
    url: str
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed: float = 0.0
    error: Optional[str] = None
    history: list = field(default_factory=list)
    @property
    def ok(self) -> bool:
        return self.error is None
    @property
    def size(self) -> int:
        return len(self.body)


class StealthClient:
    def __init__(self, settings: Settings):
        self.s = settings
        self._last = 0.0
        self._min_interval = 1.0 / max(settings.profile.rate, 0.01)
        if _HTTPX:
            kw = dict(verify=not settings.insecure,
                      follow_redirects=settings.follow_redirects,
                      timeout=settings.profile.timeout, trust_env=False)
            if settings.proxy:
                try:
                    self._client = httpx.Client(proxy=settings.proxy, **kw)
                except TypeError:
                    self._client = httpx.Client(proxies=settings.proxy, **kw)
            else:
                self._client = httpx.Client(**kw)
        else:
            self._client = None
            ctx = ssl.create_default_context()
            if settings.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._ctx = ctx

    def _throttle(self) -> None:
        now = time.monotonic()
        wait = self._min_interval - (now - self._last)
        if wait > 0:
            time.sleep(wait)
        j = self.s.sleep_jitter()
        if j > 0:
            time.sleep(j)
        self._last = time.monotonic()

    def request(self, method, url, headers=None, body=None, allow_redirects=None) -> Response:
        self._throttle()
        h = self.s.base_headers()
        if headers:
            h.update(headers)
        follow = self.s.follow_redirects if allow_redirects is None else allow_redirects
        start = time.monotonic()
        retries = self.s.profile.retries
        last_err = None
        for attempt in range(retries + 1):
            try:
                if _HTTPX:
                    r = self._client.request(method, url, headers=h,
                        content=body.encode() if body else None, follow_redirects=follow)
                    return Response(url=str(r.url), status=r.status_code,
                        headers={k: v for k, v in r.headers.items()},
                        body=r.text[:200000], elapsed=time.monotonic() - start,
                        history=[resp.status_code for resp in r.history])
                else:
                    req = urllib.request.Request(url, method=method.upper(),
                        data=body.encode() if body else None, headers=h)
                    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._ctx))
                    if not follow:
                        opener.add_handler(_NoRedirect())
                    with opener.open(req, timeout=self.s.profile.timeout) as resp:
                        raw = resp.read(200000).decode("utf-8", "replace")
                        return Response(url=resp.geturl(), status=resp.getcode(),
                            headers={k.title(): v for k, v in resp.headers.items()},
                            body=raw, elapsed=time.monotonic() - start)
            except urllib.error.HTTPError as e:
                raw = ""
                try:
                    raw = e.read(200000).decode("utf-8", "replace")
                except Exception:
                    pass
                return Response(url=url, status=e.code,
                    headers={k.title(): v for k, v in (e.headers or {}).items()},
                    body=raw, elapsed=time.monotonic() - start)
            except Exception as e:
                last_err = str(e)
                if attempt < retries:
                    time.sleep(self.s.sleep_jitter())
                    continue
        return Response(url=url, status=0, error=last_err or "request failed",
            elapsed=time.monotonic() - start)

    def get(self, url, **kw) -> Response:
        return self.request("GET", url, **kw)
    def head(self, url, **kw) -> Response:
        return self.request("HEAD", url, **kw)
    def close(self) -> None:
        if _HTTPX and self._client:
            self._client.close()
    def __enter__(self):
        return self
    def __exit__(self, *a):
        self.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
