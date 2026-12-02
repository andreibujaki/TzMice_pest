"""Linux host hunter — downloads, tmp staging, DNS, processes, systemd/cron light checks."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence

from .common import (
    Findings,
    check_dns_against_iocs,
    grep_file_for_needles,
    iter_files,
    load_iocs,
    scan_paths_for_hashes,
    scan_text_blob,
    text_ioc_needles,
)


def _default_roots() -> List[Path]:
    home = Path.home()
    roots = [
        home / "Downloads",
        home / "Desktop",
        home / "tmp",
        Path("/tmp"),
        Path("/var/tmp"),
        Path("/opt"),
    ]
    return [r for r in roots if r.exists()]


def _read_hosts() -> str:
    try:
        return Path("/etc/hosts").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _process_list() -> str:
    try:
        proc = subprocess.run(["ps", "aux"], capture_output=True, text=True, timeout=20, check=False)
        return proc.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _listening() -> str:
    for cmd in (["ss", "-tulpn"], ["netstat", "-tulpn"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
            if proc.returncode == 0:
                return proc.stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            continue
    return ""


def _cron_snippets() -> str:
    chunks = []
    home = Path.home()
    candidates = [
        home / ".crontab",
        Path("/etc/crontab"),
        Path("/etc/cron.d"),
    ]
    # user crontab
    try:
        proc = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode == 0:
            chunks.append(proc.stdout or "")
    except (OSError, subprocess.TimeoutExpired):
        pass
    for path in candidates:
        if path.is_file():
            try:
                chunks.append(path.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                pass
        elif path.is_dir():
            for child in path.iterdir():
                if child.is_file():
                    try:
                        chunks.append(child.read_text(encoding="utf-8", errors="ignore")[:50_000])
                    except OSError:
                        pass
    return "\n".join(chunks)


def hunt(roots: Optional[Sequence[str]] = None, skip_dns: bool = False) -> Findings:
    findings = Findings()
    iocs = load_iocs()
    needles = text_ioc_needles(iocs)

    scan_roots = [Path(p) for p in roots] if roots else _default_roots()
    findings.add("Info", "linux", "scope", "Sweep roots", ", ".join(str(r) for r in scan_roots) or "(none)")

    scan_paths_for_hashes(
        findings,
        "linux",
        scan_roots,
        iocs,
        extensions={".apk", ".xapk", ".so", ".elf", "", ".db", ".wav", ".jar", ".zip"},
    )

    for path in iter_files(scan_roots, {".apk", ".txt", ".log", ".json", ".conf", ".sh", ".service", ".yml", ".yaml"}):
        hits = grep_file_for_needles(path, needles)
        for hit in hits[:5]:
            findings.add(
                "High",
                "linux",
                "file_string",
                f"IoC string in {path.name}",
                str(path),
                hit,
            )

    hosts = _read_hosts()
    if hosts:
        scan_text_blob(findings, "linux", "hosts", "/etc/hosts", hosts, needles)

    if not skip_dns:
        check_dns_against_iocs(findings, "linux", iocs)

    procs = _process_list()
    for name in ("adb", "scrcpy", "scrcpy-server"):
        # match whole tokens loosely
        if f"/{name}" in procs or f" {name} " in procs or procs.strip().endswith(name):
            findings.add(
                "Medium",
                "linux",
                "process",
                f"{name} process observed",
                "May be legitimate Android development; correlate with IoCs",
                name,
            )

    listening = _listening()
    if ":5555" in listening:
        findings.add(
            "Medium",
            "linux",
            "network",
            "Listener on port 5555",
            "ADB default TCP port — verify expected developer use",
            "5555",
        )
    scan_text_blob(findings, "linux", "listen", "listening sockets", listening, iocs.get("network", {}).get("domains", []))

    cron = _cron_snippets()
    if cron:
        scan_text_blob(findings, "linux", "cron", "cron/systemd snippets", cron, needles)

    # Env proxy / suspicious shell history needles (home only, light)
    hist = Path.home() / ".bash_history"
    if hist.exists():
        hits = grep_file_for_needles(hist, needles + ["scrcpy", "adb connect"])
        for hit in hits[:3]:
            findings.add("Low", "linux", "history", "Needle in bash history", str(hist), hit)

    if not any(f.severity in ("Critical", "High") for f in findings.items):
        findings.add(
            "Info",
            "linux",
            "summary",
            "No high-confidence TZRat host indicators",
            "Pattern hunter only — complements AV/EDR",
        )
    return findings
