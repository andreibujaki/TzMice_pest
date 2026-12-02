"""Apple / iOS hunter — DNS, profiles, VPN/DNS overrides, sysdiagnose text (open-scope)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Optional, Sequence

from .common import (
    Findings,
    check_dns_against_iocs,
    grep_file_for_needles,
    iter_files,
    load_iocs,
    text_ioc_needles,
)


def _dns_cache_blob() -> str:
    # Best-effort across platforms when analyst laptop is macOS/Windows reviewing Apple estates
    chunks = []
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            chunks.append(proc.stdout or "")
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        # macOS dscacheutil / linux resolvectl — best effort
        for cmd in (
            ["dscacheutil", "-q", "host"],
            ["resolvectl", "statistics"],
            ["cat", "/etc/resolv.conf"],
        ):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
                if proc.stdout:
                    chunks.append(proc.stdout)
            except (OSError, subprocess.TimeoutExpired):
                continue
    try:
        chunks.append(Path("/etc/hosts").read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        pass
    if os.name == "nt":
        try:
            chunks.append(Path(r"C:\Windows\System32\drivers\etc\hosts").read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            pass
    return "\n".join(chunks)


def hunt(
    profile_roots: Optional[Sequence[str]] = None,
    skip_dns: bool = False,
    sysdiagnose_roots: Optional[Sequence[str]] = None,
) -> Findings:
    findings = Findings()
    iocs = load_iocs()
    needles = text_ioc_needles(iocs)
    domains = iocs.get("network", {}).get("domains", [])

    findings.add(
        "Info",
        "ios",
        "scope",
        "Apple surface is open-scope / infra hunt",
        "Confirmed TZRat samples are Android; this module checks C2 overlap, profiles, VPN/DNS overrides, sysdiagnose text, and DarkSword notes.",
        signal_id="",
    )

    # DNS cache review for p9a.xyz family
    cache = _dns_cache_blob()
    for domain in domains:
        if domain.lower() in cache.lower():
            findings.add(
                "High",
                "ios",
                "dns_cache",
                f"TZRat C2 domain in local DNS/hosts evidence: {domain}",
                "Analyst workstation DNS cache / hosts",
                domain,
                signal_id="dns",
            )
    if not skip_dns:
        check_dns_against_iocs(findings, "ios", iocs)

    related = iocs.get("related_hunt", {})
    shared_ip = related.get("shared_ip")
    if shared_ip:
        findings.add(
            "Medium",
            "ios",
            "related_hunt",
            "DarkSword infra overlap IP in pack",
            f"{shared_ip} hosted TZRat admin panels and a DarkSword panel (different ports) per ESET — not proven same actor",
            shared_ip,
            signal_id="related_hunt",
        )

    roots = [Path(p) for p in (profile_roots or [])]
    roots += [Path(p) for p in (sysdiagnose_roots or [])]

    if not roots:
        findings.add(
            "Info",
            "ios",
            "profiles",
            "No profile/sysdiagnose roots provided",
            "Pass --profile-root / --sysdiagnose-root with exports for deeper checks",
            signal_id="",
        )
        return findings

    exts = {".mobileconfig", ".xml", ".plist", ".txt", ".log", ".csv", ".json", ".pem", ".conf", ".mobile"}
    for path in iter_files(roots, exts):
        try:
            blob = path.read_text(encoding="utf-8", errors="ignore")[:400_000]
        except OSError:
            continue
        low = blob.lower()

        hits = grep_file_for_needles(path, needles)
        for hit in hits:
            findings.add(
                "High",
                "ios",
                "profile_string",
                f"TZRat/C2 IoC string in {path.name}",
                str(path),
                hit,
                signal_id="profile_string",
            )

        # unexpected VPN
        if "com.apple.vpn.managed" in low or "vpntype" in low or "<key>remotepaddress</key>" in low:
            # only elevate if also IoC-adjacent or unknown on-demand
            sev = "High" if any(d.lower() in low for d in domains) else "Medium"
            findings.add(
                sev,
                "ios",
                "vpn_profile",
                f"VPN configuration present in {path.name}",
                "Review for unexpected corporate/rogue VPN",
                str(path),
                signal_id="vpn_profile",
            )

        # DNS overrides
        if "dnsserver" in low or "supplementaldnstoservers" in low or "com.apple.dnsproxy" in low:
            sev = "High" if any(d.lower() in low for d in domains) else "Medium"
            findings.add(
                sev,
                "ios",
                "dns_override",
                f"DNS override / proxy settings in {path.name}",
                str(path),
                "",
                signal_id="dns_override",
            )

        # sideloading traces
        for marker in ("itms-services://", "manifest.plist", "enterprise app", "provisioning profile", "sideload"):
            if marker in low:
                findings.add(
                    "Low",
                    "ios",
                    "sideload",
                    f"Possible sideload/enterprise install trace in {path.name}",
                    marker,
                    str(path),
                    signal_id="",
                )
                break

    if not any(f.severity in ("Critical", "High") for f in findings.items):
        findings.add(
            "Info",
            "ios",
            "summary",
            "No high-confidence Apple-side TZRat infra hits in provided exports",
            "Keep hunting shared C2; do not treat absence as proof phones are clean",
            signal_id="",
        )
    return findings
