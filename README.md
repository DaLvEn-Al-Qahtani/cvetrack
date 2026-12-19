# cvetrack

![tests](https://github.com/DaLvEn-Al-Qahtani/cvetrack/actions/workflows/tests.yml/badge.svg)
![daily report](https://github.com/DaLvEn-Al-Qahtani/cvetrack/actions/workflows/daily-report.yml/badge.svg)

**Which new vulnerabilities should I patch first?** `cvetrack` answers that from the command line by combining three free, public data sources:

| Source | What it adds |
|---|---|
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) (API 2.0) | Every published CVE, CVSS score (v3.1 / v4.0), affected products, CWE, references |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs **confirmed exploited in the wild**, ransomware use, required action |
| [FIRST EPSS](https://www.first.org/epss/) | Probability that a CVE will be exploited in the next 30 days |

CVSS alone says how bad a bug *could* be; KEV and EPSS say how likely it is to be used against you. `cvetrack` ranks every CVE into four tiers:

| Tier | Rule | Meaning |
|---|---|---|
| **P1** | in CISA KEV | Being exploited now: patch immediately |
| **P2** | EPSS ≥ 10% | Likely to be exploited soon |
| **P3** | CVSS ≥ 9.0 | Critical, but no exploitation signal yet |
| **P4** | everything else | Monitor |

📄 **Live reports** (refreshed daily by GitHub Actions):
[added to CISA KEV in the last 7 days](reports/kev-last-7-days.md) · [critical CVEs from the last 24 hours](reports/critical-last-24h.md)

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/cvetrack
# optional, recommended on Windows (uses the OS certificate store):
pip install truststore
```

Python 3.10+, no other dependencies. You can also run it from a clone with `python -m cvetrack`.

## Usage

### `cvetrack kev`: what attackers are exploiting right now

```bash
cvetrack kev                     # added to KEV in the last 30 days
cvetrack kev --days 7 -m microsoft -m fortinet
```

```
PRI  CVE               CVSS    EPSS  KEV    DATE        SUMMARY
P1   CVE-2026-142748    9.8   99.8%  KEV+R  2026-12-09  Microsoft .NET Framework Code Injection Vulnerability
P1   CVE-2025-29927     9.1   99.5%  KEV    2026-12-16  Vercel Next.js Improper Authorization Vulnerability
...
```

`KEV+R` means CISA knows the CVE is used in ransomware campaigns.

### `cvetrack recent`: newly published CVEs

```bash
cvetrack recent                       # last 3 days, CVSS >= 7 (KEV entries always shown)
cvetrack recent --days 7 --min-cvss 9
cvetrack recent --days 1 --min-cvss 0 --include-unscored   # everything, even not-yet-scored
cvetrack recent -w watchlist.txt      # only what affects your stack
```

A watchlist is a text file with one term per line; see [watchlist.example.txt](watchlist.example.txt).

### `cvetrack show`: one CVE in detail

```bash
cvetrack show CVE-2024-3400 CVE-2021-44228
```

```
CVE-2021-44228  Apache Log4j2 Remote Code Execution Vulnerability
==============
Priority    P1 - Known exploited in the wild (CISA KEV)
CVSS        10.0 CRITICAL (v3.1)
EPSS        100.0% (percentile 100.0%)
Affects     Apache Log4j2
CISA KEV    added 2021-12-10, federal due date 2021-12-24
Ransomware  known use
...
```

### Output and options

| Option | Description |
|---|---|
| `-f table\|markdown\|json` | Output format (Markdown is ready for GitHub issues, wikis and Slack) |
| `-o FILE` | Write to a file |
| `--sort priority\|epss\|cvss\|date` | Sort order (default `priority`) |
| `-n N` | Show at most N CVEs |
| `-m TERM`, `-w FILE` | Filter by vendor / product / keyword |
| `--no-cache` | Re-download the KEV catalog (normally cached for 6 hours) |
| `-v` | Log API calls to stderr |

**NVD API key (optional):** without a key NVD allows 5 requests per 30 seconds, so large queries take a little longer. [Request a free key](https://nvd.nist.gov/developers/request-an-api-key) and set `NVD_API_KEY`.

## Daily reports in your own fork

Fork the repo and the [`daily-report`](.github/workflows/daily-report.yml) workflow rebuilds the files in `reports/` every morning (you can also run it by hand from the Actions tab). Add an `NVD_API_KEY` repository secret to speed it up, and edit the workflow to add `-w` with your own watchlist.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline against fixtures in `tests/fixtures/`.

---

## بالعربي

**cvetrack** أداة تتابع الثغرات الجديدة (CVEs) وترتّبها حسب الأولوية، وتجاوب على سؤال: **وش أرقّع أول؟**

- تجمع بيانات **NVD** (كل الثغرات وتقييم الخطورة CVSS)، و **CISA KEV** (الثغرات المستغلة فعلياً)، و **EPSS** (احتمال الاستغلال خلال 30 يوم).
- تقسّم الثغرات أربع أولويات: **P1** مستغلة الحين، **P2** احتمال استغلالها عالي، **P3** خطورتها حرجة، **P4** للمتابعة.
- تقدر تفلتر الثغرات حسب التقنيات اللي تستخدمها (`-w watchlist.txt`).
- تطلع النتائج جدول في الطرفية، أو Markdown، أو JSON.
- فيها تقارير تتحدث يومياً بشكل تلقائي في مجلد [`reports/`](reports/).

```bash
python -m cvetrack kev --days 7
python -m cvetrack recent --min-cvss 9
python -m cvetrack show CVE-2024-3400
```

## License

MIT. Data: NVD (public domain, *"This product uses the NVD API but is not endorsed or certified by the NVD"*), CISA KEV (public domain), EPSS by FIRST.org.
