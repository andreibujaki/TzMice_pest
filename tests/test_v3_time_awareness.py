import json
from pathlib import Path

from tzmice.android import hunt
from tzmice.baseline import compare, create, snapshot_from_report
from tzmice.bundle import build_case_bundle
from tzmice.html_report import render
from tzmice.mdm import diff_inventories, hunt_csv
from tzmice.stix_export import build_stix_from_iocs

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "tzrat-simulated"


def test_baseline_compare_detects_new_paired_signal(tmp_path: Path):
    findings = hunt(bugreport=str(FIX / "bugreport.zip"), offline_only=True)
    report = findings.to_report("android", "test")
    # fake an older clean baseline
    old = snapshot_from_report(report)
    old["signal_ids"] = []
    old["confidence_score"] = 0
    create("test-clean", {"confidence_score": 0, "findings": [], "assessment": "none"}, extra=old)
    # overwrite via create with current then compare against mutated - use compare API
    create("test-current-base", {"confidence_score": 0, "findings": []}, extra=old)
    result = compare("test-current-base", report)
    assert result["change_count"] >= 1
    assert any(c["kind"] == "added" for c in result["changes"])


def test_fleet_ranking():
    findings = hunt_csv(FIX / "devices.csv", top=5)
    report = findings.to_report("mdm", "test")
    from tzmice.mdm import attach_fleet_to_report

    report = attach_fleet_to_report(report, findings)
    assert report["fleet_top"]
    assert report["fleet_top"][0]["score"] >= report["fleet_top"][-1]["score"]
    assert report.get("risk_explanation") is not None


def test_mdm_diff(tmp_path: Path):
    old = tmp_path / "old.csv"
    new = tmp_path / "new.csv"
    old.write_text(
        "device_id,paired_devices,adb_port,accessibility_services,packages,dns_cache\n"
        "pixel-lab-1,,,com.android.chrome,\n",
        encoding="utf-8",
    )
    new.write_text(
        "device_id,paired_devices,adb_port,accessibility_services,packages,dns_cache\n"
        "pixel-lab-1,tz-admin@android,5555,com.tianzeadmin.chrome/.A11y,com.tianzeadmin.chrome,v3.p9a.xyz\n",
        encoding="utf-8",
    )
    result = diff_inventories(old, new)
    assert result["change_count"] >= 1
    assert any("paired_devices" in (c.get("field") or "") or "tz-admin" in c.get("detail", "") for c in result["device_changes"])


def test_html_and_bundle(tmp_path: Path):
    findings = hunt(bugreport=str(FIX / "bugreport.zip"), offline_only=True)
    report = findings.to_report("android", "test")
    html = render(report)
    assert "Confidence" not in html or "100/100" in html or "/100" in html
    assert "Why this score" in html
    assert "ATT&CK" in html
    zpath = tmp_path / "case-test.zip"
    build_case_bundle(zpath, report, case_id="case-test")
    assert zpath.exists() and zpath.stat().st_size > 100


def test_stix_bundle():
    bundle = build_stix_from_iocs()
    assert bundle["type"] == "bundle"
    assert any(o.get("type") == "malware" for o in bundle["objects"])
    assert any(o.get("type") == "indicator" for o in bundle["objects"])


def test_risk_explanation_present():
    findings = hunt(bugreport=str(FIX / "bugreport.zip"), offline_only=True)
    report = findings.to_report("android", "test")
    assert report["risk_explanation"]
    assert any(x.startswith("+") for x in report["risk_explanation"])
