"""Update IoC pack from ESET malware-ioc (+ optional local overlays)."""

from __future__ import annotations

import json
import shutil
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .common import IOC_HISTORY, IOC_PATH, KIT_ROOT, load_iocs

RAW = {
    "readme": "https://raw.githubusercontent.com/eset/malware-ioc/master/tzrat/README.adoc",
    "sha1": "https://raw.githubusercontent.com/eset/malware-ioc/master/tzrat/samples.sha1",
    "sha256": "https://raw.githubusercontent.com/eset/malware-ioc/master/tzrat/samples.sha256",
    "md5": "https://raw.githubusercontent.com/eset/malware-ioc/master/tzrat/samples.md5",
}

CUSTOM_PATH = KIT_ROOT / "iocs" / "custom-iocs.json"


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "TzMice_pest/2.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _parse_hash_lines(text: str) -> list:
    return [ln.strip().upper() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _parse_readme_network(readme: str) -> dict:
    domains = []
    ips = []
    in_net = False
    for line in readme.splitlines():
        if "C&C server domains" in line or "Network indicators" in line:
            in_net = True
            continue
        if in_net:
            s = line.strip()
            if s.startswith("="):
                break
            if not s or s.startswith("----"):
                continue
            if all(c.isdigit() or c == "." for c in s):
                ips.append(s)
            elif "." in s and " " not in s:
                domains.append(s.lower())
    return {"domains": domains, "ips": ips}


def update(dry_run: bool = False) -> dict:
    IOC_HISTORY.mkdir(parents=True, exist_ok=True)
    current = load_iocs()
    stamp = datetime.now(timezone.utc).strftime("%Y.%m.%d")

    readme = _fetch(RAW["readme"])
    sha1s = _parse_hash_lines(_fetch(RAW["sha1"]))
    sha256s = _parse_hash_lines(_fetch(RAW["sha256"]))
    md5s = _parse_hash_lines(_fetch(RAW["md5"]))
    net = _parse_readme_network(readme)

    files = []
    for i, sha1 in enumerate(sha1s):
        files.append(
            {
                "sha1": sha1,
                "sha256": sha256s[i] if i < len(sha256s) else None,
                "md5": md5s[i] if i < len(md5s) else None,
                "filename": current.get("files", [{}])[i].get("filename", f"sample_{i}.apk")
                if i < len(current.get("files", []))
                else f"sample_{i}.apk",
                "role": "TZRat spyware",
                "eset": "Android/Spy.TZRat.A",
            }
        )

    # merge network — keep existing extras
    domains = sorted(set(net.get("domains") or []) | set(current.get("network", {}).get("domains", [])))
    ips = sorted(set(net.get("ips") or []) | set(current.get("network", {}).get("ips", [])))

    updated = dict(current)
    updated["updated"] = stamp
    updated["files"] = files or current.get("files", [])
    updated.setdefault("network", {})
    updated["network"]["domains"] = domains
    # keep prior IPs from blog that may not be in README short list
    updated["network"]["ips"] = ips or current.get("network", {}).get("ips", [])
    updated["ioc_pack_version"] = f"IOC Pack {stamp}"

    if CUSTOM_PATH.exists():
        custom = json.loads(CUSTOM_PATH.read_text(encoding="utf-8"))
        updated.setdefault("custom", {})
        updated["custom"] = custom
        # optional domain extras
        for d in custom.get("domains", []):
            if d not in updated["network"]["domains"]:
                updated["network"]["domains"].append(d)

    summary = {
        "version": updated["ioc_pack_version"],
        "files": len(updated.get("files", [])),
        "domains": len(updated["network"]["domains"]),
        "ips": len(updated["network"].get("ips", [])),
        "dry_run": dry_run,
    }

    if dry_run:
        return summary

    # version history snapshot
    hist = IOC_HISTORY / f"tzrat-iocs-{stamp}.json"
    if IOC_PATH.exists():
        shutil.copy2(IOC_PATH, hist)
    IOC_PATH.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    summary["wrote"] = str(IOC_PATH)
    summary["history_copy"] = str(hist)
    return summary
