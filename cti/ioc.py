"""Indicator-of-compromise extraction with validation (pure regex + stdlib).

Handles analyst-style *defanged* indicators (hxxp://, example[.]com, 1.2.3[.]4, user[@]host) and
filters common false positives (private/reserved IPs, version-number-looking IPs, file names that
look like domains, hashes that are really longer hex strings).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

_REFANG = [
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[at\]", re.I), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
]

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
URL_RE = re.compile(r"\bhttps?://[^\s<>\"'{}|\\^`\[\]]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![\w:])")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
HASH_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")

# Extensions that make a "domain" really a file name (report.pdf, payload.exe, config.json ...)
_FILE_TLDS = {
    "exe", "dll", "bin", "sh", "ps1", "bat", "cmd", "vbs", "js", "py", "pdf", "doc", "docx", "xls", "xlsx",
    "txt", "json", "xml", "csv", "zip", "rar", "tar", "gz", "7z", "iso", "img", "png", "jpg", "jpeg", "gif",
    "html", "htm", "php", "asp", "aspx", "jar", "msi", "lnk", "log", "ini", "cfg", "yml", "yaml", "md", "so",
}
_COMMON_TLDS = {
    "com", "net", "org", "io", "co", "info", "biz", "xyz", "top", "ru", "cn", "de", "uk", "fr", "in", "br", "jp",
    "kr", "nl", "it", "es", "ir", "ua", "tk", "ml", "ga", "cf", "gq", "cc", "ws", "me", "us", "ca", "au", "eu",
    "gov", "edu", "mil", "int", "online", "site", "club", "live", "shop", "app", "dev", "cloud", "tech", "pw",
    "su", "icu", "vip", "work", "link", "click", "fun", "store", "space", "website",
}
# Benign infrastructure that appears in nearly every report and is not an indicator itself.
_BENIGN_DOMAINS = {"example.com", "example.org", "example.net", "localhost", "schema.org", "w3.org"}


@dataclass
class Extraction:
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    hashes: dict[str, list[str]] = field(default_factory=lambda: {"md5": [], "sha1": [], "sha256": []})
    cves: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    private_ips_ignored: int = 0

    def counts(self) -> dict[str, int]:
        return {
            "ips": len(self.ips), "domains": len(self.domains), "urls": len(self.urls), "emails": len(self.emails),
            "md5": len(self.hashes["md5"]), "sha1": len(self.hashes["sha1"]), "sha256": len(self.hashes["sha256"]),
            "cves": len(self.cves), "techniques": len(self.techniques),
        }

    def total(self) -> int:
        return sum(self.counts().values())


def refang(text: str) -> str:
    for pat, rep in _REFANG:
        text = pat.sub(rep, text)
    return text


def defang(value: str) -> str:
    """Safe-to-share form of an indicator (so it is not clickable)."""
    return value.replace("http", "hxxp", 1).replace(".", "[.]") if value.startswith("http") else value.replace(".", "[.]")


def _uniq(items) -> list[str]:
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def _valid_ipv4(s: str) -> ipaddress.IPv4Address | None:
    parts = s.split(".")
    if len(parts) != 4 or any(len(p) > 1 and p.startswith("0") for p in parts):  # 01.02.03.04 is not an IP
        return None
    try:
        return ipaddress.IPv4Address(s)
    except ValueError:
        return None


def extract(text: str, include_private: bool = False) -> Extraction:
    """Extract and validate indicators from free text."""
    text = refang(text or "")
    out = Extraction()

    urls = [u.rstrip(".,);:'\"") for u in URL_RE.findall(text)]
    out.urls = _uniq(urls)

    emails = [e.lower() for e in EMAIL_RE.findall(text)]
    out.emails = _uniq(emails)

    ips = []
    for cand in IPV4_RE.findall(text):
        ip = _valid_ipv4(cand)
        if ip is None:
            continue
        if not include_private and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                                    or ip.is_reserved or ip.is_unspecified):
            out.private_ips_ignored += 1
            continue
        ips.append(str(ip))
    for cand in IPV6_RE.findall(text):
        try:
            ip6 = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        if include_private or not (ip6.is_private or ip6.is_loopback or ip6.is_link_local):
            ips.append(str(ip6))
    out.ips = _uniq(ips)

    # Domains: strip those that are only the host of a URL/email we already captured? No: keep them, they are IOCs.
    email_domains = {e.split("@", 1)[1] for e in out.emails}
    domains = []
    for m in DOMAIN_RE.findall(text):
        d = m.lower()
        tld = d.rsplit(".", 1)[1]
        if tld in _FILE_TLDS and tld not in _COMMON_TLDS:
            continue
        if d in _BENIGN_DOMAINS or _valid_ipv4(d) is not None:
            continue
        if tld not in _COMMON_TLDS and not (2 <= len(tld) <= 3):  # unknown long TLD: probably prose / filename
            continue
        domains.append(d)
    out.domains = _uniq(domains)

    for h in HASH_RE.findall(text):
        h = h.lower()
        key = {32: "md5", 40: "sha1", 64: "sha256"}[len(h)]
        if h not in out.hashes[key] and len(set(h)) > 4:  # skip degenerate "0000..." / "aaaa..."
            out.hashes[key].append(h)

    out.cves = _uniq(c.upper() for c in CVE_RE.findall(text))
    out.techniques = _uniq(TECH_RE.findall(text))
    _ = email_domains
    return out
