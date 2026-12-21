"""Orchestrates extraction -> ATT&CK mapping -> (optional) enrichment -> scoring."""
from __future__ import annotations

from . import intel, ioc, mitre, scoring

MAX_TEXT = 200_000


def analyze(text: str, enrich: bool = True, include_private: bool = False, session=None) -> dict:
    text = (text or "")[:MAX_TEXT]
    ex = ioc.extract(text, include_private=include_private)

    explicit = [{**mitre.describe(t), "source": "explicit"} for t in ex.techniques]
    seen = {t["id"].split(".")[0] for t in explicit}
    suggested = [s for s in mitre.suggest(text) if s["id"] not in seen]
    techniques = explicit + suggested

    enrichment = {"kev": {}, "cvss": {}, "errors": []}
    if enrich and ex.cves:
        enrichment = intel.enrich_cves(ex.cves, session=session or intel.requests)

    verdict = scoring.risk(ex, techniques, enrichment)
    return {
        "indicators": {
            "ips": ex.ips, "domains": ex.domains, "urls": ex.urls, "emails": ex.emails,
            "hashes": ex.hashes, "cves": ex.cves,
            "defanged": {"ips": [ioc.defang(i) for i in ex.ips], "domains": [ioc.defang(d) for d in ex.domains],
                         "urls": [ioc.defang(u) for u in ex.urls]},
        },
        "techniques": techniques,
        "enrichment": enrichment,
        "risk": verdict,
        "stats": {**ex.counts(), "private_ips_ignored": ex.private_ips_ignored, "chars_analyzed": len(text)},
    }
