import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cvetrack import render
from cvetrack.cli import main
from cvetrack.core import (CVE, apply_epss, apply_kev, cve_from_kev, filter_cves, load_watchlist,
                           merge_nvd, parse_nvd_item, sort_cves)

FIXTURES = Path(__file__).parent / "fixtures"
NVD = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))
KEV = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
KEV_BY_ID = {e["cveID"]: e for e in KEV["vulnerabilities"]}


def nvd_items():
    return NVD["vulnerabilities"]


class ParseNvdTest(unittest.TestCase):
    def setUp(self):
        self.cves = {c.id: c for c in map(parse_nvd_item, nvd_items())}

    def test_prefers_nvd_primary_v31_score(self):
        c = self.cves["CVE-2021-44228"]
        self.assertEqual((c.cvss, c.severity, c.cvss_version), (10.0, "CRITICAL", "3.1"))

    def test_falls_back_to_cna_v40_score(self):
        c = self.cves["CVE-2026-0001"]
        self.assertEqual((c.cvss, c.cvss_version), (8.5, "4.0"))

    def test_unscored(self):
        self.assertIsNone(self.cves["CVE-2026-0002"].cvss)

    def test_vendor_product_uses_most_common_cpe(self):
        c = self.cves["CVE-2021-44228"]
        self.assertEqual((c.vendor, c.product), ("apache", "log4j"))

    def test_fields(self):
        c = self.cves["CVE-2021-44228"]
        self.assertEqual(c.published, "2021-12-10")
        self.assertEqual(c.cwes, ["CWE-502", "CWE-917"])
        self.assertEqual(c.references, ["https://logging.apache.org/log4j/2.x/security.html"])
        self.assertTrue(c.description.startswith("Apache Log4j2"))


class KevAndPriorityTest(unittest.TestCase):
    def test_kev_makes_p1_and_uses_cisa_names(self):
        c = apply_kev(parse_nvd_item(nvd_items()[0]), KEV_BY_ID["CVE-2021-44228"])
        self.assertEqual(c.priority, "P1")
        self.assertTrue(c.kev_ransomware)
        self.assertEqual(c.vendor_product, "Apache Log4j2")

    def test_priority_tiers(self):
        self.assertEqual(CVE("CVE-1-1", epss=0.5, cvss=3.0).priority, "P2")
        self.assertEqual(CVE("CVE-1-1", epss=0.01, cvss=9.8).priority, "P3")
        self.assertEqual(CVE("CVE-1-1", epss=0.01, cvss=7.0).priority, "P4")

    def test_cve_from_kev_then_merge_nvd(self):
        c = cve_from_kev(KEV_BY_ID["CVE-2021-44228"])
        self.assertIsNone(c.cvss)
        merge_nvd(c, parse_nvd_item(nvd_items()[0]))
        self.assertEqual(c.cvss, 10.0)
        self.assertEqual(c.vendor, "Apache")  # KEV naming kept

    def test_apply_epss(self):
        c = CVE("CVE-2021-44228")
        apply_epss([c], {"CVE-2021-44228": (0.97, 0.999)})
        self.assertEqual((c.epss, c.epss_percentile), (0.97, 0.999))


class FilterSortTest(unittest.TestCase):
    def setUp(self):
        self.cves = [
            CVE("CVE-2026-0010", cvss=9.8, epss=0.02, vendor="fortinet", published="2026-12-10"),
            CVE("CVE-2026-0011", cvss=5.0, epss=0.30, vendor="microsoft", published="2026-12-12"),
            CVE("CVE-2026-0012", cvss=None, kev=True, vendor="mitel", kev_date_added="2026-12-18"),
            CVE("CVE-2026-0013", cvss=None, vendor="acme", published="2026-12-01"),
        ]

    def ids(self, cves):
        return [c.id for c in cves]

    def test_min_cvss_keeps_kev_and_drops_unscored(self):
        kept = filter_cves(self.cves, min_cvss=7.0)
        self.assertEqual(self.ids(kept), ["CVE-2026-0010", "CVE-2026-0012"])

    def test_include_unscored(self):
        kept = filter_cves(self.cves, min_cvss=7.0, include_unscored=True)
        self.assertIn("CVE-2026-0013", self.ids(kept))

    def test_match_is_case_insensitive(self):
        self.assertEqual(self.ids(filter_cves(self.cves, ["FortiNet"])), ["CVE-2026-0010"])

    def test_sort_priority(self):
        self.assertEqual(self.ids(sort_cves(self.cves))[:3],
                         ["CVE-2026-0012", "CVE-2026-0011", "CVE-2026-0010"])

    def test_sort_date_newest_first(self):
        self.assertEqual(self.ids(sort_cves(self.cves, "date")),
                         ["CVE-2026-0012", "CVE-2026-0011", "CVE-2026-0010", "CVE-2026-0013"])

    def test_watchlist(self):
        self.assertEqual(load_watchlist("# my stack\nnginx\n\nfortinet  # firewall\n"), ["nginx", "fortinet"])


class RenderTest(unittest.TestCase):
    def test_markdown_escapes_pipes_and_links(self):
        md = render.markdown([CVE("CVE-2026-0001", description="a | b", cvss=9.1)], "t")
        self.assertIn("[CVE-2026-0001](https://nvd.nist.gov/vuln/detail/CVE-2026-0001)", md)
        self.assertIn("a \\| b", md)

    def test_json(self):
        data = json.loads(render.to_json([CVE("CVE-2026-0001", kev=True)]))
        self.assertEqual(data[0]["priority"], "P1")

    def test_empty_table(self):
        self.assertIn("no matching CVEs", render.table([]))


class FakeClient:
    """Stands in for sources.Client so CLI tests run offline."""

    def __init__(self, *a, **kw):
        pass

    def kev(self):
        return KEV_BY_ID

    def nvd_recent(self, days):
        return nvd_items()

    def nvd_kev_window(self, days):
        return nvd_items()

    def nvd_cve(self, cve_id):
        return next((i for i in nvd_items() if i["cve"]["id"] == cve_id), None)

    def epss(self, ids):
        return {i: (0.5, 0.9) for i in ids}


class CliTest(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("cvetrack.cli.Client", FakeClient), redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue()

    def test_recent_json(self):
        code, out = self.run_cli("recent", "-f", "json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual([d["id"] for d in data], ["CVE-2021-44228", "CVE-2026-0001"])
        self.assertEqual(data[0]["priority"], "P1")

    def test_kev_uses_date_window(self):
        code, out = self.run_cli("kev", "--days", "30", "-f", "json")
        self.assertEqual(json.loads(out), [])  # fixture entry is from 2021

    def test_show_unknown_returns_1(self):
        code, _ = self.run_cli("show", "CVE-1999-0001")
        self.assertEqual(code, 1)

    def test_show(self):
        code, out = self.run_cli("show", "CVE-2021-44228")
        self.assertEqual(code, 0)
        self.assertIn("Apache Log4j2", out)


if __name__ == "__main__":
    unittest.main()
