"""HTTP clients for NVD, CISA KEV and FIRST EPSS."""

from __future__ import annotations

import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

from . import __version__

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = f"cvetrack/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/cvetrack)"

NVD_PAGE_SIZE = 2000
NVD_MAX_RANGE_DAYS = 120
EPSS_BATCH = 100
KEV_CACHE_SECONDS = 6 * 3600


def _ssl_context() -> ssl.SSLContext:
    try:  # optional: use the OS trust store (fixes missing intermediates on Windows)
        import truststore  # type: ignore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return ssl.create_default_context()


def default_cache_dir() -> Path:
    if os.environ.get("CVETRACK_CACHE"):
        return Path(os.environ["CVETRACK_CACHE"])
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "cvetrack" / "cache"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "cvetrack"


def _nvd_time(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


class SourceError(RuntimeError):
    pass


class Client:
    def __init__(self, api_key: str | None = None, timeout: float = 60.0, use_cache: bool = True,
                 cache_dir: Path | None = None, verbose: bool = False):
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.timeout = timeout
        self.use_cache = use_cache
        self.cache_dir = cache_dir or default_cache_dir()
        self.verbose = verbose
        self._ctx = _ssl_context()
        self._last_nvd_call = 0.0
        # NVD public rate limit: 5 requests / 30 s without a key, 50 / 30 s with one.
        self._nvd_gap = 0.7 if self.api_key else 6.2

    # ------------------------------------------------------------------ http
    def _log(self, message: str) -> None:
        if self.verbose:
            print(f"[cvetrack] {message}", file=sys.stderr)

    def _get_json(self, url: str, headers: dict | None = None, retries: int = 3) -> dict:
        all_headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
        for attempt in range(1, retries + 1):
            request = urllib.request.Request(url, headers=all_headers)
            try:
                with urllib.request.urlopen(request, timeout=self.timeout, context=self._ctx) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as err:
                # NVD answers 403/429/503 when rate-limited or overloaded.
                if err.code in (403, 429, 500, 502, 503, 504) and attempt < retries:
                    wait = 6 * attempt
                    self._log(f"HTTP {err.code}, retrying in {wait}s")
                    time.sleep(wait)
                    continue
                raise SourceError(f"{url.split('?')[0]} returned HTTP {err.code}") from err
            except (urllib.error.URLError, TimeoutError) as err:
                if attempt < retries:
                    time.sleep(3 * attempt)
                    continue
                raise SourceError(f"could not reach {url.split('?')[0]}: {err}") from err
        raise SourceError("unreachable")  # pragma: no cover

    # ------------------------------------------------------------------- KEV
    def kev(self) -> dict[str, dict]:
        """Return the CISA KEV catalog as {cve_id: entry} (cached for 6 hours)."""
        cache = self.cache_dir / "kev.json"
        if self.use_cache and cache.exists() and time.time() - cache.stat().st_mtime < KEV_CACHE_SECONDS:
            self._log(f"KEV from cache {cache}")
            data = json.loads(cache.read_text(encoding="utf-8"))
        else:
            self._log("downloading CISA KEV catalog")
            data = self._get_json(KEV_URL)
            try:
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(json.dumps(data), encoding="utf-8")
            except OSError:
                pass  # caching is best-effort
        return {e["cveID"].upper(): e for e in data.get("vulnerabilities", [])}

    # ------------------------------------------------------------------- NVD
    def _nvd_page(self, query: str) -> dict:
        wait = self._nvd_gap - (time.monotonic() - self._last_nvd_call)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            return self._get_json(f"{NVD_URL}?{query}", headers)
        finally:
            self._last_nvd_call = time.monotonic()

    def nvd_search(self, params: dict, flags: tuple[str, ...] = ()) -> list[dict]:
        """Run an NVD query, following pagination. ``flags`` are value-less parameters."""
        items: list[dict] = []
        start = 0
        while True:
            query = urlencode({**params, "resultsPerPage": NVD_PAGE_SIZE, "startIndex": start})
            if flags:
                query += "&" + "&".join(flags)
            data = self._nvd_page(query)
            page = data.get("vulnerabilities", [])
            items.extend(page)
            total = data.get("totalResults", 0)
            self._log(f"NVD: {len(items)}/{total}")
            start += len(page)
            if not page or start >= total:
                return items

    def nvd_recent(self, days: float) -> list[dict]:
        days = min(days, NVD_MAX_RANGE_DAYS)
        end = dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(days=days)
        return self.nvd_search({"pubStartDate": _nvd_time(start), "pubEndDate": _nvd_time(end)},
                               flags=("noRejected",))

    def nvd_kev_window(self, days: float) -> list[dict]:
        """CVEs added to KEV in the last ``days`` days, as NVD sees them (for CVSS data)."""
        days = min(days, NVD_MAX_RANGE_DAYS)
        end = dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(days=days)
        return self.nvd_search({"kevStartDate": _nvd_time(start), "kevEndDate": _nvd_time(end)})

    def nvd_cve(self, cve_id: str) -> dict | None:
        items = self.nvd_search({"cveId": cve_id.upper()})
        return items[0] if items else None

    # ------------------------------------------------------------------ EPSS
    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
        """Return {cve_id: (epss, percentile)} from FIRST's EPSS API."""
        scores: dict[str, tuple[float, float]] = {}
        ids = sorted({i.upper() for i in cve_ids})
        for i in range(0, len(ids), EPSS_BATCH):
            batch = ids[i:i + EPSS_BATCH]
            data = self._get_json(f"{EPSS_URL}?cve={','.join(batch)}&limit={len(batch)}")
            for row in data.get("data", []):
                try:
                    scores[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
                except (KeyError, ValueError):
                    continue
        self._log(f"EPSS: {len(scores)}/{len(ids)} scored")
        return scores
