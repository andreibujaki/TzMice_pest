"""SARIF 2.1.0 export for enterprise pipelines."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def report_to_sarif(report: dict) -> dict:
    results: List[dict] = []
    rules = {}
    for finding in report.get("findings", []):
        rule_id = finding.get("signal_id") or finding.get("category") or "tzmice"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.get("title", rule_id)[:80],
                "shortDescription": {"text": finding.get("technique") or finding.get("title") or rule_id},
                "fullDescription": {"text": finding.get("detail") or ""},
                "properties": {
                    "mitre": finding.get("mitre", ""),
                    "tactic": finding.get("tactic", ""),
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": LEVEL.get(finding.get("severity", "Info"), "note"),
                "message": {
                    "text": f"{finding.get('title')}: {finding.get('detail')}"
                },
                "properties": {
                    "severity": finding.get("severity"),
                    "platform": finding.get("platform"),
                    "evidence": finding.get("evidence"),
                    "confidence": finding.get("confidence"),
                    "mitre": finding.get("mitre"),
                    "event_time": finding.get("event_time"),
                },
            }
        )

    sarif: Dict[str, Any] = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TzMice_pest",
                        "version": report.get("version", "2.0.0"),
                        "informationUri": "https://github.com/eset/malware-ioc/tree/master/tzrat",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "confidence_score": report.get("confidence_score"),
                    "assessment": report.get("assessment"),
                    "overall_severity": report.get("overall_severity"),
                    "timeline": report.get("timeline"),
                },
            }
        ],
    }
    return sarif


def write_sarif(path: str, report: dict) -> None:
    Path(path).write_text(json.dumps(report_to_sarif(report), indent=2), encoding="utf-8")
    print(f"Wrote SARIF → {path}")
