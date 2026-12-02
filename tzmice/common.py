"""Shared IoC loading, hashing, findings, scoring, and report helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, Set

from . import attack
from .scoring import CATEGORY_ALIASES, correlate, revise_severity

KIT_ROOT = Path(__file__).resolve().parent.parent
IOC_PATH = KIT_ROOT / "iocs" / "tzrat-iocs.json"
YARA_PATH = KIT_ROOT / "yara" / "tzrat.yar"
IOC_HISTORY = KIT_ROOT / "iocs" / "history"

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


@dataclass
class Finding:
    severity: str
    platform: str
    category: str
    title: str
    detail: str
    evidence: str = ""
    signal_id: str = ""
    mitre: str = ""
    tactic: str = ""
    technique: str = ""
    confidence: str = ""  # per-finding: Critical/High/Medium mapped
    event_time: str = ""  # ISO if known from bugreport/timeline
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


class Findings:
    def __init__(self) -> None:
        self.items: List[Finding] = []
        self._seen: Set[str] = set()
        self.timeline_events: List[dict] = []

    def add(
        self,
        severity: str,
        platform: str,
        category: str,
        title: str,
        detail: str,
        evidence: str = "",
        signal_id: str = "",
        event_time: str = "",
    ) -> None:
        sid = signal_id or CATEGORY_ALIASES.get(category, category)
        # Refine process signals
        if category == "process":
            blob = f"{title} {detail} {evidence}".lower()
            if "scrcpy" in blob:
                sid = "process_scrcpy"
            elif "adb" in blob:
                sid = "process_adb"
        if category == "filesystem":
            blob = f"{title} {detail} {evidence}".lower()
            if "libspake" in blob or "spake" in blob:
                sid = "filesystem_spake"
            elif "keylog" in blob:
                sid = "filesystem_keylog"
            elif "silence" in blob or "ka_silence" in blob:
                sid = "filesystem_silence"
            elif "scrcpy" in blob:
                sid = "filesystem_scrcpy"

        key = f"{severity}|{platform}|{category}|{title}|{evidence}|{sid}"
        if key in self._seen:
            return
        self._seen.add(key)

        atk = attack.lookup(sid) or {}
        conf = severity if severity in SEVERITY_RANK else "Info"
        f = Finding(
            severity=severity,
            platform=platform,
            category=category,
            title=title,
            detail=detail,
            evidence=evidence,
            signal_id=sid,
            mitre=atk.get("mitre", ""),
            tactic=atk.get("tactic", ""),
            technique=atk.get("technique", ""),
            confidence=conf,
            event_time=event_time,
        )
        self.items.append(f)
        color = {
            "Critical": "\033[91m",
            "High": "\033[95m",
            "Medium": "\033[93m",
            "Low": "\033[96m",
            "Info": "\033[90m",
        }.get(severity, "")
        reset = "\033[0m" if color else ""
        mitre_bit = f" [{f.mitre}]" if f.mitre else ""
        print(f"{color}[{severity}] {platform}/{category}: {title}{mitre_bit}{reset}")
        if detail:
            print(f"        {detail}")

        if event_time:
            self.add_timeline(event_time, title, detail, evidence, sid)

    def add_timeline(self, when: str, title: str, detail: str = "", evidence: str = "", signal_id: str = "") -> None:
        self.timeline_events.append(
            {
                "time": when,
                "title": title,
                "detail": detail,
                "evidence": evidence,
                "signal_id": signal_id,
            }
        )

    def signal_ids(self) -> Set[str]:
        return {i.signal_id for i in self.items if i.signal_id and i.severity != "Info"}

    def apply_correlation(self) -> dict:
        """Re-score severities for combo logic and compute confidence."""
        sids = self.signal_ids()
        score, assessment, breakdown = correlate(sids)
        # Optionally bump isolated Medium items that are alone
        for item in self.items:
            if item.severity == "Info":
                continue
            revised = revise_severity({item.signal_id} | (sids if item.signal_id in sids else set()), item.severity)
            # Only demote lone weak signals when overall combo is weak
            if item.signal_id in {"process_scrcpy", "process_adb"} and sids <= {"process_scrcpy", "process_adb", ""}:
                item.severity = "Medium"
                item.confidence = "Medium"
            elif "ioc_hash" in sids or "paired_device" in sids:
                if item.signal_id in sids and item.severity not in ("Critical",):
                    # keep individual; overall assessment carries combo weight
                    pass
        # Promote summary severity using combo
        if "ioc_hash" in sids or "paired_device" in sids or len(sids & {"package", "accessibility", "adb_port", "dns", "network_c2"}) >= 2:
            overall_sev = "Critical"
        elif score >= 60:
            overall_sev = "High"
        elif score >= 35:
            overall_sev = "Medium"
        elif score > 0:
            overall_sev = "Low"
        else:
            overall_sev = "Info"

        timeline = sorted(self.timeline_events, key=lambda e: e.get("time") or "")
        return {
            "confidence_score": score,
            "assessment": assessment,
            "evidence_breakdown": breakdown,
            "overall_severity": overall_sev,
            "timeline": timeline,
        }

    def max_rank(self) -> int:
        if not self.items:
            return 0
        return max(SEVERITY_RANK.get(i.severity, 0) for i in self.items)

    def exit_code(self) -> int:
        corr = self.apply_correlation()
        # Exit 2 on High/Critical overall or findings
        if corr["overall_severity"] in ("Critical", "High") or self.max_rank() >= SEVERITY_RANK["High"]:
            return 2
        return 0

    def to_report(self, platform: str, mode: str) -> dict:
        from . import __version__
        from .ioc_age import ioc_age_info

        corr = self.apply_correlation()
        age = ioc_age_info(load_iocs())
        why = [f"+{b['weight']} {b['signal']}" for b in corr["evidence_breakdown"]]
        return {
            "kit": "TzMice_pest",
            "version": __version__,
            "family": "TZRat",
            "platform": platform,
            "mode": mode,
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "finding_count": len(self.items),
            "max_severity": max(
                (i.severity for i in self.items),
                key=lambda s: SEVERITY_RANK.get(s, 0),
                default="None",
            ),
            "confidence_score": corr["confidence_score"],
            "assessment": corr["assessment"],
            "overall_severity": corr["overall_severity"],
            "evidence_breakdown": corr["evidence_breakdown"],
            "risk_explanation": why,
            "timeline": corr["timeline"],
            "findings": [i.to_dict() for i in self.items],
            **age,
        }


def load_iocs(path: Path = IOC_PATH) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def hash_file(path: Path, algos: Sequence[str] = ("sha1", "sha256", "md5")) -> dict:
    digests = {a: hashlib.new(a) for a in algos}
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            for h in digests.values():
                h.update(chunk)
    return {a: h.hexdigest().upper() for a, h in digests.items()}


def build_hash_indexes(iocs: dict) -> dict:
    idx = {"sha1": {}, "sha256": {}, "md5": {}}
    for entry in iocs.get("files", []):
        for algo in idx:
            value = entry.get(algo)
            if value:
                idx[algo][value.upper()] = entry
    return idx


def iter_files(roots: Iterable[Path], extensions: Optional[Set[str]] = None) -> Iterator[Path]:
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        if root.is_file():
            if extensions is None or root.suffix.lower() in extensions:
                yield root
            continue
        for dirpath, _, filenames in os.walk(root):
            for name in filenames:
                p = Path(dirpath) / name
                if extensions is None or p.suffix.lower() in extensions:
                    yield p


def scan_paths_for_hashes(
    findings: Findings,
    platform: str,
    roots: Sequence[Path],
    iocs: dict,
    extensions: Optional[Set[str]] = None,
) -> None:
    idx = build_hash_indexes(iocs)
    for path in iter_files(roots, extensions):
        try:
            digests = hash_file(path)
        except (OSError, PermissionError) as exc:
            findings.add("Info", platform, "hash", "Skipped unreadable file", str(path), str(exc), signal_id="")
            continue
        for algo, digest in digests.items():
            hit = idx[algo].get(digest)
            if hit:
                findings.add(
                    "Critical",
                    platform,
                    "ioc_hash",
                    f"Known TZRat sample ({algo})",
                    f"{path} matches {hit.get('filename')} / {hit.get('eset')}",
                    digest,
                    signal_id="ioc_hash",
                )


def text_ioc_needles(iocs: dict) -> List[str]:
    needles = []
    needles.extend(iocs.get("network", {}).get("domains", []))
    needles.extend(iocs.get("network", {}).get("ips", []))
    needles.extend(iocs.get("lures", []))
    host = iocs.get("host_clues", {})
    for key in ("paired_device_name", "package_needle", "keylog_db", "silent_audio", "native_lib"):
        val = host.get(key)
        if val:
            needles.append(str(val))
    needles.extend(host.get("string_prefixes", []))
    needles.extend(iocs.get("command_needles", []))
    seen = set()
    out = []
    for n in needles:
        n = n.strip()
        if not n or n.lower() in seen:
            continue
        seen.add(n.lower())
        out.append(n)
    return out


def scan_text_blob(
    findings: Findings,
    platform: str,
    category: str,
    label: str,
    blob: str,
    needles: Sequence[str],
    signal_id: str = "",
) -> None:
    lower = blob.lower()
    for needle in needles:
        if needle.lower() in lower:
            sid = signal_id
            if not sid:
                if re.search(r"\d+\.\d+\.\d+\.\d+", needle) or "." in needle and " " not in needle:
                    if any(needle.lower() == d.lower() for d in []):
                        pass
                    sid = "network_c2" if category in ("network", "dns", "dns_cache", "hosts") else CATEGORY_ALIASES.get(category, "apk_string")
                else:
                    sid = CATEGORY_ALIASES.get(category, "apk_string")
            if needle.lower() in ("tz-admin@android",):
                sid = "paired_device"
            elif "tianzeadmin" in needle.lower():
                sid = "package"
            elif needle.lower().endswith(".xyz") or needle.lower().endswith(".pw") or needle.lower().endswith(".sbs"):
                sid = "network_c2" if category != "apk_string" else "apk_string"
            elif "coindisco" in needle.lower():
                sid = "lure_url"
            findings.add(
                "High",
                platform,
                category,
                f"IoC string in {label}",
                f"Matched `{needle}`",
                needle,
                signal_id=sid,
            )


def resolve_hostname_safe(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({item[4][0] for item in infos})
    except OSError:
        return []


def check_dns_against_iocs(findings: Findings, platform: str, iocs: dict) -> None:
    bad_domains = iocs.get("network", {}).get("domains", [])
    bad_ips = set(iocs.get("network", {}).get("ips", []))
    for domain in bad_domains:
        addrs = resolve_hostname_safe(domain)
        if addrs:
            findings.add(
                "High",
                platform,
                "dns",
                f"TZRat C2 domain resolves: {domain}",
                f"A/AAAA -> {', '.join(addrs)}",
                domain,
                signal_id="dns",
            )
            for addr in addrs:
                if addr in bad_ips:
                    findings.add(
                        "Critical",
                        platform,
                        "dns",
                        f"Resolved IP is listed TZRat infra: {addr}",
                        domain,
                        addr,
                        signal_id="dns",
                    )


def grep_file_for_needles(path: Path, needles: Sequence[str], max_bytes: int = 2_000_000) -> List[str]:
    try:
        data = path.read_bytes()[:max_bytes]
    except (OSError, PermissionError):
        return []
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return []
    hits = []
    lower = text.lower()
    for needle in needles:
        if needle.lower() in lower:
            hits.append(needle)
    return hits


BANNER = r"""
 _____     __  __ _                ____           _
|_   _|__ |  \/  (_) ___ ___      |  _ \ ___  ___| |_
  | |/_  || |\/| | |/ __/ _ \_____| |_) / _ \/ __| __|
  | | ( || |  | | | (_|  __/_____|  __/  __/\__ \ |_
  |_|  \_,|_|  |_|_|\___\___|     |_|   \___||___/\__|
     TZRat hunter v3  ·  baseline · fleet · report · ir
"""


def print_banner() -> None:
    print(BANNER)


def print_confidence(report: dict) -> None:
    score = report.get("confidence_score", 0)
    assessment = report.get("assessment", "")
    print(f"\nConfidence: {score}/100")
    print(f"Assessment: {assessment}")
    breakdown = report.get("evidence_breakdown") or []
    if breakdown:
        print("Because:")
        for row in breakdown:
            print(f"  +{row.get('weight')} {row.get('signal')}")
    if report.get("ioc_pack_age_days") is not None:
        from .ioc_age import format_ioc_age

        print(format_ioc_age(report))
    if report.get("fleet_top"):
        print("\nTop riskiest devices:")
        for row in report["fleet_top"][:10]:
            print(f"  {row.get('device_id')}  {row.get('score')}")
    if report.get("timeline"):
        print("\nTimeline:")
        for ev in report["timeline"][:20]:
            print(f"  {ev.get('time', '?')}  {ev.get('title')}")
