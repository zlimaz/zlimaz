#!/usr/bin/env python3
"""Fetch CISA KEV and Cybersecurity Advisories and update README.md + JSON snapshot."""

from __future__ import annotations

import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ADVISORIES_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
USER_AGENT = "zlimaz-threat-intel/1.0 (+https://github.com/zlimaz/zlimaz)"

ROOT = Path(__file__).resolve().parents[2]
README_PATH = ROOT / "README.md"
SNAPSHOT_PATH = ROOT / "data" / "threat_intel.json"

START_MARKER = "<!-- THREAT-INTEL:START -->"
END_MARKER = "<!-- THREAT-INTEL:END -->"


def fetch_bytes(url: str, timeout: int = 20) -> bytes:
    """Download raw bytes from a public feed URL."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def get_latest_kev(limit: int = 5) -> list[dict[str, str]]:
    """Return the most recently added CISA KEV entries."""
    payload = json.loads(fetch_bytes(KEV_URL).decode("utf-8"))
    vulns = payload.get("vulnerabilities", [])
    ordered = sorted(
        vulns,
        key=lambda item: (item.get("dateAdded", ""), item.get("cveID", "")),
        reverse=True,
    )
    results = []
    for item in ordered[:limit]:
        results.append(
            {
                "cve": item.get("cveID", "N/A"),
                "vendor": item.get("vendorProject", "N/A"),
                "product": item.get("product", "N/A"),
                "name": item.get("vulnerabilityName", "N/A"),
                "date_added": item.get("dateAdded", "N/A"),
                "due_date": item.get("dueDate", "N/A"),
            }
        )
    return results


def get_latest_advisories(limit: int = 4) -> list[dict[str, str]]:
    """Return the latest CISA cybersecurity advisories from RSS."""
    raw_xml = fetch_bytes(ADVISORIES_URL)
    root = ET.fromstring(raw_xml)
    items = root.findall("./channel/item")
    results = []
    for item in items[:limit]:
        title = (item.findtext("title") or "Untitled").strip()
        link = (item.findtext("link") or "https://www.cisa.gov/news-events/cybersecurity-advisories").strip()
        pub_date = (item.findtext("pubDate") or "").strip()
        results.append({"title": title, "link": link, "pub_date": pub_date})
    return results


def sanitize_cell(text: str, max_len: int = 64) -> str:
    """Escape pipes and collapse whitespace for Markdown table cells."""
    cleaned = re.sub(r"\s+", " ", text).replace("|", "\\|").strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def render_section(
    kev_items: list[dict[str, str]],
    advisories: list[dict[str, str]],
    updated_utc: str,
) -> str:
    """Render the Markdown block placed between THREAT-INTEL markers."""
    lines = [
        f"> 🕒 **Auto-synced / Atualizado em:** `{updated_utc}` · Source: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) & [CISA Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories)",
        "",
        "| CVE | Vendor / Product | Vulnerability | Added |",
        "| :--- | :--- | :--- | :---: |",
    ]
    for entry in kev_items:
        cve = entry["cve"]
        cve_display = cve.replace("-", "&#8209;")
        cve_link = f"[{cve_display}](https://nvd.nist.gov/vuln/detail/{cve})"
        target = sanitize_cell(f"{entry['vendor']} — {entry['product']}", 28)
        vuln = sanitize_cell(entry["name"], 44)
        date_display = entry["date_added"].replace("-", "&#8209;")
        lines.append(f"| {cve_link} | {target} | {vuln} | `{date_display}` |")

    if advisories:
        lines.append("")
        lines.append("**Latest CISA Advisories / Últimos Alertas:**")
        for adv in advisories:
            title = sanitize_cell(adv["title"], 90)
            lines.append(f"- [{title}]({adv['link']})")

    return "\n".join(lines)


def update_readme(block: str) -> None:
    """Replace the content between THREAT-INTEL markers in README.md."""
    content = README_PATH.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"{re.escape(START_MARKER)}.*?{re.escape(END_MARKER)}",
        re.DOTALL,
    )
    replacement = f"{START_MARKER}\n{block}\n{END_MARKER}"
    if not pattern.search(content):
        raise ValueError("THREAT-INTEL markers not found in README.md")
    README_PATH.write_text(pattern.sub(replacement, content, count=1), encoding="utf-8")


def main() -> None:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    kev_items = get_latest_kev(limit=5)
    advisories = get_latest_advisories(limit=4)

    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(
        json.dumps(
            {
                "updated_utc": now_utc,
                "kev": kev_items,
                "advisories": advisories,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    block = render_section(kev_items, advisories, now_utc)
    update_readme(block)
    print(f"Updated Threat Intel feed ({len(kev_items)} KEV, {len(advisories)} advisories) at {now_utc}")


if __name__ == "__main__":
    main()
