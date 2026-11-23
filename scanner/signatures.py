"""
Vulnerability signatures that work offline.

1. BUILTIN_RULES: a small set of well-known, high-impact vulnerabilities in
   common server software, matched by product and version. They give useful
   results even before the full NVD database has been downloaded.
   Version-based matches can be false positives when a Linux distribution
   back-ports a fix without changing the version number, so the findings say so.

2. SIGNATURES: your own curated advisories for ICS devices, matched against the
   Modbus device identity (vendor / product / firmware). Ships empty: add the
   equipment you run.
"""
from __future__ import annotations

from scanner.cve_feed import _cmp, version_tuple

BACKPORT_NOTE = ("Detected from the version number only; Linux distributions sometimes back-port the fix "
                 "without changing the version, so confirm the installed package version.")

# Each rule: product_key, list of version conditions (all must hold), details.
BUILTIN_RULES: list[dict] = [
    {
        "id": "CVE-2011-2523", "product": "vsftpd", "when": [("==", "2.3.4")], "severity": "CRITICAL",
        "title": "vsftpd 2.3.4 backdoor",
        "detail": "This vsftpd release was distributed with a backdoor that opens a root shell to anyone "
                  "who logs in with a specially crafted username.",
        "fix": "Replace it with a current vsftpd release from a trusted source and check the host for compromise.",
    },
    {
        "id": "CVE-2021-41773", "product": "apache_httpd", "when": [("==", "2.4.49")], "severity": "CRITICAL",
        "title": "Apache 2.4.49 path traversal / remote code execution",
        "detail": "Apache HTTP Server 2.4.49 lets attackers read files outside the web root and, with CGI "
                  "enabled, run commands. Widely exploited.",
        "fix": "Upgrade Apache HTTP Server to 2.4.51 or later.",
    },
    {
        "id": "CVE-2021-42013", "product": "apache_httpd", "when": [(">=", "2.4.49"), ("<=", "2.4.50")],
        "severity": "CRITICAL",
        "title": "Apache 2.4.49/2.4.50 path traversal / remote code execution",
        "detail": "The fix in 2.4.50 for CVE-2021-41773 was incomplete; both versions allow file reading and, "
                  "with CGI enabled, command execution. Widely exploited.",
        "fix": "Upgrade Apache HTTP Server to 2.4.51 or later.",
    },
    {
        "id": "CVE-2017-7269", "product": "iis", "when": [("==", "6.0")], "severity": "CRITICAL",
        "title": "IIS 6.0 WebDAV remote code execution",
        "detail": "IIS 6.0 (Windows Server 2003, end of life) has a buffer overflow in WebDAV that allows "
                  "remote code execution. Exploited in the wild.",
        "fix": "Retire the Windows Server 2003 host or isolate it; disable WebDAV.",
    },
    {
        "id": "CVE-2015-3306", "product": "proftpd", "when": [("==", "1.3.5")], "severity": "CRITICAL",
        "title": "ProFTPD 1.3.5 mod_copy unauthenticated file copy",
        "detail": "The mod_copy module lets unauthenticated users copy files on the server, which can lead "
                  "to remote code execution.",
        "fix": "Upgrade ProFTPD to 1.3.5a or later, or disable mod_copy.",
    },
    {
        "id": "CVE-2019-10149", "product": "exim", "when": [(">=", "4.87"), ("<=", "4.91")], "severity": "CRITICAL",
        "title": "Exim 4.87-4.91 remote command execution",
        "detail": "A flaw in recipient address handling lets attackers run commands as root. Exploited in the wild.",
        "fix": "Upgrade Exim to 4.92 or later.",
    },
    {
        "id": "CVE-2024-6387", "product": "openssh", "when": [(">=", "8.5"), ("<", "9.8")], "severity": "HIGH",
        "title": "OpenSSH \"regreSSHion\" remote code execution",
        "detail": "A race condition in OpenSSH 8.5p1 to 9.7p1 on glibc-based Linux can allow unauthenticated "
                  "remote code execution as root. " + BACKPORT_NOTE,
        "fix": "Upgrade OpenSSH to 9.8p1 or later (or the distribution's patched package).",
    },
    {
        "id": "CVE-2018-15473", "product": "openssh", "when": [("<=", "7.7")], "severity": "MEDIUM",
        "title": "OpenSSH username enumeration",
        "detail": "OpenSSH through 7.7 lets attackers find out which usernames exist, which helps password "
                  "guessing. " + BACKPORT_NOTE,
        "fix": "Upgrade OpenSSH; use key-based login and limit SSH to management hosts.",
    },
    {
        "id": "CVE-2021-23017", "product": "nginx", "when": [(">=", "0.6.18"), ("<=", "1.20.0")], "severity": "HIGH",
        "title": "nginx DNS resolver memory corruption",
        "detail": "nginx 0.6.18 to 1.20.0 can be crashed or possibly taken over through crafted DNS responses "
                  "when the 'resolver' directive is used. " + BACKPORT_NOTE,
        "fix": "Upgrade nginx to 1.20.1 / 1.21.0 or later.",
    },
]

_OPS = {
    "==": lambda c: c == 0, "<": lambda c: c < 0, "<=": lambda c: c <= 0,
    ">": lambda c: c > 0, ">=": lambda c: c >= 0,
}


def builtin_matches(product_key: str | None, version: str | None) -> list[dict]:
    """Built-in rules that apply to this product version."""
    have = version_tuple(version)
    if not product_key or have is None:
        return []
    out = []
    for rule in BUILTIN_RULES:
        if rule["product"] != product_key:
            continue
        if all(_OPS[op](_cmp(have, version_tuple(bound))) for op, bound in rule["when"]):
            out.append(rule)
    return out


# Your own ICS advisories, matched against Modbus device identity.
SIGNATURES: list[dict] = [
    # {
    #     "id": "ICSA-XX-XXX-01",
    #     "match": {"VendorName": "ExampleCorp", "MajorMinorRevision": "1.2"},
    #     "severity": "HIGH",
    #     "detail": "Firmware 1.2 is affected by <summary>.",
    #     "recommendation": "Upgrade to 1.3+ per vendor advisory ICSA-XX-XXX-01.",
    # },
]


def _matches(sig_match: dict, identity: dict) -> bool:
    flat = {str(k).lower(): str(v).lower() for k, v in identity.items()}
    joined = " ".join(flat.values())
    for key, want in sig_match.items():
        want_l = str(want).lower()
        key_l = str(key).lower()
        if key_l in flat:
            if want_l not in flat[key_l]:
                return False
        elif want_l not in joined:
            return False
    return True


def match_cves(identity: dict) -> list[dict]:
    """Curated ICS signatures whose criteria fit this Modbus identity."""
    if not identity:
        return []
    return [sig for sig in SIGNATURES if _matches(sig.get("match", {}), identity)]
