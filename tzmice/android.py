"""Android hunter — live ADB, bugreport, backup/exports, offline APK sweep."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence

from .bugreport import analyze_bugreport, analyze_export_roots
from .common import Findings, grep_file_for_needles, iter_files, load_iocs, scan_paths_for_hashes, text_ioc_needles
from .yara_run import run_yara


def _adb_bin() -> Optional[str]:
    return shutil.which("adb")


def _adb(args: Sequence[str], timeout: int = 20) -> tuple[int, str, str]:
    adb = _adb_bin()
    if not adb:
        return 127, "", "adb not found on PATH"
    try:
        proc = subprocess.run(
            [adb, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "adb timed out"
    except OSError as exc:
        return 1, "", str(exc)


def _devices() -> List[str]:
    code, out, _ = _adb(["devices"])
    if code != 0:
        return []
    serials = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials


def _shell(serial: str, command: str) -> str:
    code, out, err = _adb(["-s", serial, "shell", command])
    return out if code == 0 else err


def collect_bugreport(serial: Optional[str], out_zip: Path) -> Optional[Path]:
    adb = _adb_bin()
    if not adb:
        return None
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    args = ["bugreport", str(out_zip)]
    if serial:
        args = ["-s", serial, *args]
    code, out, err = _adb(args, timeout=300)
    # adb may write path without needing our name on some versions
    if out_zip.exists():
        return out_zip
    # sometimes creates bugreport-*.zip in cwd
    for cand in Path.cwd().glob("bugreport*.zip"):
        return cand
    return None if code != 0 else out_zip


def hunt_live_device(findings: Findings, iocs: dict, serial: Optional[str] = None) -> None:
    if not _adb_bin():
        findings.add(
            "Medium",
            "android",
            "adb",
            "ADB not installed",
            "Install Android platform-tools and re-run live device hunt.",
            signal_id="",
        )
        return

    serials = [serial] if serial else _devices()
    if not serials:
        findings.add(
            "Info",
            "android",
            "adb",
            "No authorized Android device",
            "Connect a phone with USB debugging authorized, or use --bugreport / --apk-root.",
            signal_id="",
        )
        return

    host = iocs.get("host_clues", {})
    paired = host.get("paired_device_name", "tz-admin@android")
    pkg_needle = host.get("package_needle", "tianzeadmin")
    domains = iocs.get("network", {}).get("domains", [])

    for ser in serials:
        findings.add("Info", "android", "adb", f"Hunting device {ser}", "Authorized ADB session", signal_id="")

        pkgs = _shell(ser, "pm list packages -f")
        if pkg_needle.lower() in pkgs.lower():
            findings.add(
                "Critical",
                "android",
                "package",
                "Package needle tianzeadmin present",
                "Matches TZRat naming from ESET research",
                pkg_needle,
                signal_id="package",
            )

        a11y = _shell(ser, "settings get secure enabled_accessibility_services")
        if a11y.strip() and a11y.strip() not in ("null", "None"):
            sev = "Critical" if pkg_needle.lower() in a11y.lower() or "tz" in a11y.lower() else "Medium"
            findings.add(
                sev,
                "android",
                "accessibility",
                "Accessibility services enabled",
                a11y.strip()[:500],
                signal_id="accessibility",
            )

        admins = _shell(ser, "dpm list-owners")
        if admins.strip():
            findings.add(
                "Medium",
                "android",
                "device_admin",
                "Device policy owners listed",
                admins.strip()[:500],
                signal_id="device_admin",
            )

        adb_tcp = _shell(ser, "getprop service.adb.tcp.port")
        if adb_tcp.strip() == "5555":
            findings.add(
                "High",
                "android",
                "adb_port",
                "ADB listening on fixed port 5555",
                "TZRat persists wireless debugging on 5555 after self-pair",
                adb_tcp.strip(),
                signal_id="adb_port",
            )

        dumps = _shell(ser, "dumpsys adb")
        if paired.lower() in dumps.lower():
            findings.add(
                "Critical",
                "android",
                "paired_device",
                f"Hardcoded paired device name found: {paired}",
                "Settings → Developer options → Wireless debugging → Paired devices",
                paired,
                signal_id="paired_device",
            )

        procs = _shell(ser, "ps -A")
        if "scrcpy" in procs.lower():
            findings.add(
                "Medium",
                "android",
                "process",
                "scrcpy process observed",
                "Correlate with TZRat IoCs — may be legitimate developer use",
                "scrcpy",
                signal_id="process_scrcpy",
            )

        for path in ("/data/local/tmp", "/sdcard/Download"):
            listing = _shell(ser, f"ls -la {path} 2>/dev/null")
            low = listing.lower()
            if "scrcpy" in low:
                findings.add(
                    "High",
                    "android",
                    "filesystem",
                    f"scrcpy artifact under {path}",
                    listing[:800],
                    signal_id="filesystem_scrcpy",
                )
            if "libspake2" in low:
                findings.add(
                    "High",
                    "android",
                    "filesystem",
                    f"libspake2 under {path}",
                    listing[:800],
                    signal_id="filesystem_spake",
                )
            if "tz_keylog" in low:
                findings.add(
                    "Critical",
                    "android",
                    "filesystem",
                    f"tz_keylog under {path}",
                    listing[:800],
                    signal_id="filesystem_keylog",
                )

        net = _shell(ser, "dumpsys connectivity")
        for domain in domains:
            if domain.lower() in net.lower():
                findings.add(
                    "High",
                    "android",
                    "network",
                    f"C2 domain referenced on device: {domain}",
                    "Seen in connectivity dump",
                    domain,
                    signal_id="network_c2",
                )


def hunt_offline_apks(findings: Findings, roots: Sequence[Path], iocs: dict) -> None:
    if not roots:
        return
    scan_paths_for_hashes(
        findings,
        "android",
        roots,
        iocs,
        extensions={".apk", ".xapk", ".apks", ".dex", ".so", ".db", ".wav", ".json", ".xml"},
    )
    needles = text_ioc_needles(iocs)
    for path in iter_files(roots, {".apk", ".dex", ".so", ".db", ".txt", ".json", ".xml", ".smali"}):
        hits = grep_file_for_needles(path, needles)
        for hit in hits:
            sid = "apk_string"
            if hit.lower() == "tz-admin@android":
                sid = "paired_device"
            elif "tianzeadmin" in hit.lower():
                sid = "package"
            elif "coindisco" in hit.lower():
                sid = "lure_url"
            findings.add(
                "High",
                "android",
                "apk_string",
                f"IoC string inside {path.name}",
                str(path),
                hit,
                signal_id=sid,
            )


def hunt(
    apk_roots: Optional[Sequence[str]] = None,
    serial: Optional[str] = None,
    offline_only: bool = False,
    bugreport: Optional[str] = None,
    export_roots: Optional[Sequence[str]] = None,
    use_yara: bool = False,
) -> Findings:
    findings = Findings()
    iocs = load_iocs()
    roots = [Path(p) for p in (apk_roots or [])]
    exports = [Path(p) for p in (export_roots or [])]

    if bugreport:
        analyze_bugreport(findings, Path(bugreport))

    if exports:
        analyze_export_roots(findings, exports)
        # APKs inside exports
        hunt_offline_apks(findings, exports, iocs)

    if roots:
        hunt_offline_apks(findings, roots, iocs)

    if not offline_only and not bugreport:
        hunt_live_device(findings, iocs, serial=serial)
    elif not offline_only and bugreport and not roots and not exports:
        # still allow live if requested later — default skip when bugreport-only
        pass

    yara_targets = list(roots) + list(exports)
    if bugreport:
        yara_targets.append(Path(bugreport))
    if use_yara:
        run_yara(findings, "android", yara_targets or roots)

    if not findings.items:
        findings.add(
            "Info",
            "android",
            "summary",
            "No TZRat indicators in this pass",
            "Provide --bugreport, --apk-root, --export-root, or a live ADB device",
            signal_id="",
        )
    return findings


def hunt_ir(
    serial: Optional[str] = None,
    out_dir: Optional[str] = None,
    use_yara: bool = True,
) -> Findings:
    """IR mode: optional bugreport collect + live hunt + package inventory notes."""
    out = Path(out_dir or "ir-android-out")
    out.mkdir(parents=True, exist_ok=True)
    findings = Findings()
    iocs = load_iocs()

    findings.add("Info", "android", "ir", "IR mode started (read-only)", str(out), signal_id="")

    br = collect_bugreport(serial, out / "bugreport.zip")
    if br and br.exists():
        findings.add("Info", "android", "ir", "Bugreport collected", str(br), signal_id="")
        analyze_bugreport(findings, br)
    else:
        findings.add(
            "Medium",
            "android",
            "ir",
            "Bugreport collection unavailable — continuing with live ADB checks",
            "Ensure adb bugreport works on this device build",
            signal_id="",
        )

    hunt_live_device(findings, iocs, serial=serial)

    # Save raw inventory snippets
    if _adb_bin():
        serials = [serial] if serial else _devices()
        for ser in serials[:1]:
            (out / "packages.txt").write_text(_shell(ser, "pm list packages -f"), encoding="utf-8", errors="ignore")
            (out / "accessibility.txt").write_text(
                _shell(ser, "settings get secure enabled_accessibility_services"),
                encoding="utf-8",
                errors="ignore",
            )
            (out / "adb_dumpsys.txt").write_text(_shell(ser, "dumpsys adb"), encoding="utf-8", errors="ignore")

    if use_yara and br:
        run_yara(findings, "android", [br, out])

    return findings
