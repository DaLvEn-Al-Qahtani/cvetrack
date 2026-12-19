"""CVE model, parsing of NVD / KEV / EPSS records, filtering and prioritisation.

Nothing in this module does network I/O.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Iterable

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Search order for a CVSS score: NVD's own ("Primary") score first, newest
# widely-used version first; then any CNA ("Secondary") score.
_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")

EPSS_HIGH = 0.10  # >= 10% probability of exploitation in the next 30 days
CVSS_CRITICAL = 9.0

PRIORITY_REASONS = {
    "P1": "Known exploited in the wild (CISA KEV)",
    "P2": f"High exploit probability (EPSS >= {EPSS_HIGH:.0%})",
    "P3": f"Critical severity (CVSS >= {CVSS_CRITICAL})",
    "P4": "Monitor",
}


@dataclass
class CVE:
    id: str
    published: str = ""
    description: str = ""
    cvss: float | None = None
    severity: str = ""
    cvss_version: str = ""
    vendor: str = ""
    product: str = ""
    status: str = ""
    cwes: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    kev: bool = False
    kev_name: str = ""
    kev_date_added: str = ""
    kev_due_date: str = ""
    kev_ransomware: bool = False
    kev_action: str = ""
    epss: float | None = None
    epss_percentile: float | None = None

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"

    @property
    def priority(self) -> str:
        if self.kev:
            return "P1"
        if self.epss is not None and self.epss >= EPSS_HIGH:
            return "P2"
        if self.cvss is not None and self.cvss >= CVSS_CRITICAL:
            return "P3"
        return "P4"

    @property
    def priority_reason(self) -> str:
        return PRIORITY_REASONS[self.priority]

    @property
    def vendor_product(self) -> str:
        return " ".join(p for p in (self.vendor, self.product) if p)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(priority=self.priority, priority_reason=self.priority_reason, url=self.url)
        return data


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def _best_metric(metrics: dict) -> tuple[float | None, str, str]:
    for wanted_type in ("Primary", None):
        for key in _METRIC_KEYS:
            for entry in metrics.get(key) or []:
                if wanted_type and entry.get("type") != wanted_type:
                    continue
                data = entry.get("cvssData") or {}
                score = data.get("baseScore")
                if score is None:
                    continue
                severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
                return float(score), severity.upper(), str(data.get("version", ""))
    return None, "", ""


def _main_vulnerable_cpe(configurations: list) -> tuple[str, str]:
    """Most frequent vendor/product among the vulnerable CPEs.

    Using the first CPE is misleading: e.g. Log4j's first one is a Siemens device.
    """
    counts: Counter[tuple[str, str]] = Counter()
    for config in configurations or []:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if match.get("vulnerable") and len(parts) > 4:
                    counts[(parts[3].replace("_", " "), parts[4].replace("_", " "))] += 1
    if not counts:
        return "", ""
    top = counts.most_common(1)[0][1]
    # Ties: keep the first one NVD listed (Counter preserves insertion order).
    return next(key for key, n in counts.items() if n == top)


def parse_nvd_item(item: dict) -> CVE:
    """Turn one entry of NVD API 2.0 ``vulnerabilities`` into a :class:`CVE`."""
    cve = item.get("cve", item)
    description = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    score, severity, version = _best_metric(cve.get("metrics") or {})
    vendor, product = _main_vulnerable_cpe(cve.get("configurations"))
    cwes = sorted({
        d.get("value", "")
        for w in cve.get("weaknesses", [])
        for d in w.get("description", [])
        if d.get("value", "").startswith("CWE-")
    })
    return CVE(
        id=cve["id"],
        published=(cve.get("published") or "")[:10],
        description=" ".join(description.split()),
        cvss=score,
        severity=severity,
        cvss_version=version,
        vendor=vendor,
        product=product,
        status=cve.get("vulnStatus", ""),
        cwes=cwes,
        references=list(dict.fromkeys(r["url"] for r in cve.get("references", []) if r.get("url"))),
    )


def apply_kev(cve: CVE, entry: dict) -> CVE:
    cve.kev = True
    cve.kev_name = entry.get("vulnerabilityName", "")
    cve.kev_date_added = entry.get("dateAdded", "")
    cve.kev_due_date = entry.get("dueDate", "")
    cve.kev_ransomware = entry.get("knownRansomwareCampaignUse", "").lower() == "known"
    cve.kev_action = entry.get("requiredAction", "")
    # CISA's human-curated names beat CPE strings.
    cve.vendor = entry.get("vendorProject") or cve.vendor
    cve.product = entry.get("product") or cve.product
    if not cve.description:
        cve.description = " ".join(entry.get("shortDescription", "").split())
    if not cve.cwes:
        cve.cwes = list(entry.get("cwes") or [])
    return cve


def cve_from_kev(entry: dict) -> CVE:
    return apply_kev(CVE(id=entry["cveID"].upper()), entry)


def merge_nvd(cve: CVE, nvd: CVE) -> CVE:
    """Copy NVD-only fields (score, dates, references) into a KEV-based record."""
    cve.cvss, cve.severity, cve.cvss_version = nvd.cvss, nvd.severity, nvd.cvss_version
    cve.published = nvd.published or cve.published
    cve.status = nvd.status
    cve.references = nvd.references or cve.references
    cve.cwes = cve.cwes or nvd.cwes
    if nvd.description:
        cve.description = nvd.description
    return cve


def apply_epss(cves: Iterable[CVE], scores: dict[str, tuple[float, float]]) -> None:
    for cve in cves:
        if cve.id in scores:
            cve.epss, cve.epss_percentile = scores[cve.id]


# --------------------------------------------------------------------------- #
# Filtering & sorting
# --------------------------------------------------------------------------- #
def load_watchlist(text: str) -> list[str]:
    terms = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            terms.append(line)
    return terms


def matches(cve: CVE, terms: list[str]) -> bool:
    if not terms:
        return True
    haystack = " ".join((cve.id, cve.vendor, cve.product, cve.kev_name, cve.description)).lower()
    return any(term.lower() in haystack for term in terms)


def filter_cves(cves: Iterable[CVE], terms: list[str] | None = None, min_cvss: float | None = None,
                include_unscored: bool = False, kev_only: bool = False) -> list[CVE]:
    result = []
    for cve in cves:
        if kev_only and not cve.kev:
            continue
        if min_cvss is not None and not cve.kev:
            if cve.cvss is None:
                if not include_unscored:
                    continue
            elif cve.cvss < min_cvss:
                continue
        if not matches(cve, terms or []):
            continue
        result.append(cve)
    return result


SORT_KEYS = {
    "priority": lambda c: (c.priority, -(c.epss or 0), -(c.cvss or 0), c.id),
    "epss": lambda c: (-(c.epss or 0), c.id),
    "cvss": lambda c: (-(c.cvss or 0), c.id),
    "date": lambda c: (_neg_date(c.kev_date_added or c.published), c.id),
}


def _neg_date(value: str) -> str:
    # Invert digits so that a normal ascending sort gives newest first.
    return "".join(chr(ord("9") - int(ch) + ord("0")) if ch.isdigit() else ch for ch in value) or "~"


def sort_cves(cves: list[CVE], key: str = "priority") -> list[CVE]:
    return sorted(cves, key=SORT_KEYS[key])
