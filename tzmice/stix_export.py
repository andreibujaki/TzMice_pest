"""Minimal STIX 2.1 bundle export for CERT/MSSP sharing."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .common import load_iocs


def _id(type_name: str) -> str:
    return f"{type_name}--{uuid.uuid4()}"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_stix_from_iocs() -> dict:
    iocs = load_iocs()
    objects: List[Dict[str, Any]] = []
    ts = _now()
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _id("identity"),
        "created": ts,
        "modified": ts,
        "name": "TzMice_pest",
        "identity_class": "system",
    }
    objects.append(identity)
    malware = {
        "type": "malware",
        "spec_version": "2.1",
        "id": _id("malware"),
        "created": ts,
        "modified": ts,
        "name": "TZRat",
        "is_family": True,
        "malware_types": ["spyware", "remote-access-trojan"],
        "description": "Android RAT documented by ESET (Silent takeover).",
    }
    objects.append(malware)

    for f in iocs.get("files", []):
        for algo in ("sha256", "sha1", "md5"):
            val = f.get(algo)
            if not val:
                continue
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": _id("indicator"),
                    "created": ts,
                    "modified": ts,
                    "name": f.get("filename") or "TZRat sample",
                    "pattern": f"[file:hashes.'{algo.upper()}' = '{val}']",
                    "pattern_type": "stix",
                    "valid_from": ts,
                    "labels": ["tzrat", "eset"],
                }
            )
            break

    for domain in iocs.get("network", {}).get("domains", []):
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _id("indicator"),
                "created": ts,
                "modified": ts,
                "name": f"TZRat C2 {domain}",
                "pattern": f"[domain-name:value = '{domain}']",
                "pattern_type": "stix",
                "valid_from": ts,
                "labels": ["tzrat", "c2"],
            }
        )

    for ip in iocs.get("network", {}).get("ips", []):
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _id("indicator"),
                "created": ts,
                "modified": ts,
                "name": f"TZRat infra {ip}",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "valid_from": ts,
                "labels": ["tzrat", "infra"],
            }
        )

    return {
        "type": "bundle",
        "id": _id("bundle"),
        "objects": objects,
    }


def build_stix_from_report(report: dict) -> dict:
    bundle = build_stix_from_iocs()
    ts = _now()
    # sighting-like note from assessment
    bundle["objects"].append(
        {
            "type": "note",
            "spec_version": "2.1",
            "id": _id("note"),
            "created": ts,
            "modified": ts,
            "content": (
                f"TzMice assessment: {report.get('assessment')} "
                f"(confidence {report.get('confidence_score')}/100, "
                f"platform={report.get('platform')}, mode={report.get('mode')})"
            ),
            "abstract": "TzMice_pest hunt result",
        }
    )
    return bundle


def write_stix(path: str, report: dict | None = None) -> None:
    data = build_stix_from_report(report) if report else build_stix_from_iocs()
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Wrote STIX → {path}")
