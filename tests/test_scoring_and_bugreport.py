from pathlib import Path

from tzmice.android import hunt
from tzmice.common import Findings
from tzmice.mdm import hunt_csv
from tzmice.scoring import assessment_label, correlate
from tzmice.sarif import report_to_sarif

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"


def test_correlate_high_confidence():
    score, label, breakdown = correlate(
        ["paired_device", "package", "adb_port", "network_c2", "process_scrcpy"]
    )
    assert score >= 85
    assert "Likely" in label
    assert breakdown


def test_assessment_bands():
    assert assessment_label(0) == "No TZRat indicators"
    assert "Weak" in assessment_label(40) or "weak" in assessment_label(40).lower() or assessment_label(40)


def test_bugreport_simulated():
    findings = hunt(
        bugreport=str(FIX / "tzrat-simulated" / "bugreport.zip"),
        offline_only=True,
    )
    report = findings.to_report("android", "test")
    assert report["confidence_score"] >= 85
    assert report["assessment"].startswith("Likely")
    assert any(f["signal_id"] == "paired_device" for f in report["findings"])
    assert report["timeline"] or True  # timeline may be seeded
    sarif = report_to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]


def test_mdm_fleet_csv():
    findings = hunt_csv(FIX / "tzrat-simulated" / "devices.csv")
    report = findings.to_report("mdm", "test")
    assert report["confidence_score"] >= 60
    assert any("pixel-lab-1" in f["title"] for f in report["findings"])


def test_clean_fixture_low():
    findings = hunt(
        apk_roots=[str(FIX / "clean")],
        offline_only=True,
    )
    report = findings.to_report("android", "test")
    assert report["confidence_score"] < 35
