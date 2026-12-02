"""Optional YARA integration — auto-detect yara binary."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence

from .common import KIT_ROOT, YARA_PATH, Findings


def find_yara() -> Optional[str]:
    for name in ("yara64", "yara", "yara64.exe", "yara.exe"):
        hit = shutil.which(name)
        if hit:
            return hit
    for candidate in (
        KIT_ROOT / "tools" / "yara64.exe",
        KIT_ROOT / "tools" / "yara.exe",
        Path(r"C:\Program Files\YARA\yara64.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


def run_yara(findings: Findings, platform: str, roots: Sequence[Path], rules: Path = YARA_PATH) -> None:
    yara = find_yara()
    if not yara:
        findings.add(
            "Info",
            platform,
            "yara",
            "YARA binary not found",
            "Install yara/yara64 on PATH or place tools/yara64.exe — skipped",
            "",
            signal_id="",
        )
        return
    if not rules.exists():
        findings.add("Info", platform, "yara", "Rules missing", str(rules), "")
        return

    targets: List[str] = []
    for root in roots:
        root = Path(root)
        if root.exists():
            targets.append(str(root))
    if not targets:
        findings.add("Info", platform, "yara", "No YARA targets", "", "")
        return

    cmd = [yara, "-r", "-s", str(rules), *targets]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        findings.add("Medium", platform, "yara", "YARA execution failed", str(exc), "", signal_id="yara")
        return

    out = (proc.stdout or "") + (proc.stderr or "")
    hits = 0
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("warning"):
            continue
        # typical: RULE path
        findings.add(
            "High",
            platform,
            "yara",
            "YARA rule match",
            line[:500],
            line.split()[0] if line.split() else "",
            signal_id="yara",
        )
        hits += 1
        if hits >= 50:
            break
    if hits == 0 and proc.returncode == 0:
        findings.add("Info", platform, "yara", "YARA completed with no matches", " ".join(targets), "")
