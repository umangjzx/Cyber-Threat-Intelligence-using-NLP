"""Optional free enrichment: CISA Known Exploited Vulnerabilities (KEV) and NVD CVSS.

Both are public, key-less APIs. Everything degrades gracefully: with no network the analysis
still works and the result says enrichment was unavailable.
"""
from __future__ import annotations

import time

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_TTL = 6 * 3600
_cache: dict = {"kev": (0.0, {})}


def load_kev(session=requests, timeout: float = 15.0) -> dict[str, dict]:
    ts, data = _cache["kev"]
    if data and time.time() - ts < _TTL:
        return data
    resp = session.get(KEV_URL, timeout=timeout)
    resp.raise_for_status()
    data = {v["cveID"].upper(): {"name": v.get("vulnerabilityName"), "vendor": v.get("vendorProject"),
                                  "product": v.get("product"), "ransomware_use": v.get("knownRansomwareCampaignUse"),
                                  "due_date": v.get("dueDate")}
            for v in resp.json().get("vulnerabilities", [])}
    _cache["kev"] = (time.time(), data)
    return data


def nvd_cvss(cve: str, session=requests, timeout: float = 15.0) -> dict | None:
    resp = session.get(NVD_URL, params={"cveId": cve}, timeout=timeout)
    resp.raise_for_status()
    items = resp.json().get("vulnerabilities", [])
    if not items:
        return None
    cve_obj = items[0]["cve"]
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]["cvssData"]
            return {"score": m.get("baseScore"), "severity": m.get("baseSeverity") or metrics[key][0].get("baseSeverity"),
                    "summary": next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "")[:300]}
    return None


def enrich_cves(cves: list[str], session=requests, max_nvd: int = 5) -> dict:
    """Return {'kev': {cve: info}, 'cvss': {cve: info}, 'errors': [...]}; never raises."""
    out: dict = {"kev": {}, "cvss": {}, "errors": []}
    if not cves:
        return out
    try:
        kev = load_kev(session)
        out["kev"] = {c: kev[c] for c in cves if c in kev}
    except Exception as exc:
        out["errors"].append(f"KEV unavailable ({type(exc).__name__})")
    for c in cves[:max_nvd]:
        try:
            info = nvd_cvss(c, session)
            if info:
                out["cvss"][c] = info
        except Exception as exc:
            out["errors"].append(f"NVD unavailable for {c} ({type(exc).__name__})")
            break  # rate-limited or offline: stop hammering
    return out
