"""Package IR evidence into a single case ZIP."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .common import IOC_PATH, load_iocs
from .html_report import render as render_html
from .ioc_age import ioc_age_info
from .sarif import report_to_sarif


def build_case_bundle(
    out_zip: Path,
    report: dict,
    extra_files: Optional[Dict[str, Path]] = None,
    case_id: Optional[str] = None,
) -> Path:
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    iocs = load_iocs()
    age = ioc_age_info(iocs)
    report = dict(report)
    report.update(age)

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    case_id = case_id or f"case-{stamp}"
    meta = {
        "case_id": case_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "TzMice_pest",
        "tool_version": __version__,
        "ioc_pack_version": iocs.get("ioc_pack_version") or iocs.get("updated"),
        "ioc_pack_age_days": age.get("ioc_pack_age_days"),
        "confidence_score": report.get("confidence_score"),
        "assessment": report.get("assessment"),
    }

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("metadata.json", json.dumps(meta, indent=2))
        zf.writestr("findings.json", json.dumps(report, indent=2))
        zf.writestr("findings.sarif.json", json.dumps(report_to_sarif(report), indent=2))
        zf.writestr("timeline.json", json.dumps(report.get("timeline") or [], indent=2))
        zf.writestr("report.html", render_html(report, title=f"TzMice {case_id}"))
        zf.writestr(
            "ioc-version.json",
            json.dumps(
                {
                    "updated": iocs.get("updated"),
                    "ioc_pack_version": iocs.get("ioc_pack_version"),
                    **age,
                    "source": iocs.get("source"),
                },
                indent=2,
            ),
        )
        # copy small IoC pack reference
        if IOC_PATH.exists():
            zf.write(IOC_PATH, arcname="iocs/tzrat-iocs.json")
        for arc, path in (extra_files or {}).items():
            p = Path(path)
            if p.exists() and p.is_file():
                zf.write(p, arcname=arc)

    return out_zip
