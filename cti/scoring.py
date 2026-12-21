"""Deterministic risk scoring. The LLM never changes these numbers."""
from __future__ import annotations

from .ioc import Extraction

_SEV_POINTS = {"CRITICAL": 25, "HIGH": 18, "MEDIUM": 9, "LOW": 3}


def risk(ex: Extraction, techniques: list[dict], enrichment: dict | None = None) -> dict:
    enrichment = enrichment or {"kev": {}, "cvss": {}}
    score, reasons = 0, []

    kev = enrichment.get("kev", {})
    if kev:
        score += min(45, 30 + 5 * (len(kev) - 1))
        reasons.append(f"{len(kev)} CVE(s) are in CISA's Known Exploited Vulnerabilities catalog (exploited in the wild)")
        if any(str(v.get("ransomware_use")).lower() == "known" for v in kev.values()):
            score += 10
            reasons.append("at least one KEV entry is linked to ransomware campaigns")
    for cve, info in enrichment.get("cvss", {}).items():
        pts = _SEV_POINTS.get(str(info.get("severity")).upper(), 0)
        if pts and cve not in kev:
            score += pts
            reasons.append(f"{cve} has CVSS {info.get('score')} ({info.get('severity')})")
    if ex.cves and not enrichment.get("cvss") and not kev:
        score += min(10, 3 * len(ex.cves))
        reasons.append(f"{len(ex.cves)} CVE(s) referenced (severity not verified)")

    hashes = sum(len(v) for v in ex.hashes.values())
    net = len(ex.ips) + len(ex.domains) + len(ex.urls)
    if hashes:
        score += min(12, 4 + hashes)
        reasons.append(f"{hashes} file hash indicator(s)")
    if net:
        score += min(15, 3 + 2 * net)
        reasons.append(f"{net} network indicator(s) (IP/domain/URL)")
    if ex.emails:
        score += min(5, len(ex.emails))
        reasons.append(f"{len(ex.emails)} e-mail indicator(s)")

    tactics = {t["tactic"].split(" / ")[0] for t in techniques if t.get("tactic") != "unknown"}
    if tactics:
        score += min(20, 4 * len(tactics))
        reasons.append(f"{len(techniques)} ATT&CK technique(s) across {len(tactics)} tactic(s)")
    if "Impact" in " ".join(t.get("tactic", "") for t in techniques):
        score += 8
        reasons.append("impact-stage behaviour described (e.g. encryption / disruption)")

    score = max(0, min(100, score))
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    if ex.total() == 0 and not techniques:
        level, reasons = "none", ["no indicators or techniques found"]
    return {"score": score, "level": level, "reasons": reasons}
