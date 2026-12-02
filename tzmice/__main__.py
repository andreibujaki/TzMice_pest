"""CLI: bait | trap | sweep | ir | baseline | export | update-iocs | watch | report"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import android, ios, linux, mdm, windows
from .common import print_banner, print_confidence
from .html_report import write_html
from .sarif import write_sarif


def _write_json(path: str, payload: dict) -> None:
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nWrote findings → {path}")


def _emit(
    report: dict,
    output_json: str = "",
    output_sarif: str = "",
    output_html: str = "",
    output_bundle: str = "",
    output_stix: str = "",
) -> None:
    print_confidence(report)
    if output_json:
        _write_json(output_json, report)
    if output_sarif:
        write_sarif(output_sarif, report)
    if output_html:
        write_html(output_html, report)
    if output_stix:
        from .stix_export import write_stix

        write_stix(output_stix, report)
    if output_bundle:
        from .bundle import build_case_bundle

        path = build_case_bundle(Path(output_bundle), report)
        print(f"Wrote evidence bundle → {path}")
    print(
        f"Findings: {report['finding_count']}  max={report['max_severity']}  "
        f"overall={report.get('overall_severity')}"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tzmice",
        description="TzMice_pest v3 — time-aware TZRat confidence hunter (read-only).",
    )
    p.add_argument("--version", action="version", version=f"TzMice_pest {__version__}")
    p.add_argument("--no-banner", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_global(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--no-banner", action="store_true")

    def add_outputs(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--output-json", default="")
        sp.add_argument("--output-sarif", default="")
        sp.add_argument("--output-html", default="", help="Visual investigator HTML report")
        sp.add_argument("--output-bundle", default="", help="Case evidence ZIP")
        sp.add_argument("--output-stix", default="", help="STIX 2.1 JSON")

    bait = sub.add_parser("bait", help="Show loaded IoC bait + freshness")
    add_global(bait)
    bait.add_argument("--json", action="store_true")

    trap = sub.add_parser("trap", help="Run one platform trap")
    add_global(trap)
    add_outputs(trap)
    trap.add_argument("platform", choices=["android", "windows", "linux", "ios", "apple", "mdm"])
    trap.add_argument("--apk-root", action="append", default=[])
    trap.add_argument("--export-root", action="append", default=[])
    trap.add_argument("--bugreport", default="")
    trap.add_argument("--serial", default=None)
    trap.add_argument("--offline-only", action="store_true")
    trap.add_argument("--root", action="append", default=[])
    trap.add_argument("--profile-root", action="append", default=[])
    trap.add_argument("--sysdiagnose-root", action="append", default=[])
    trap.add_argument("--input", default="", help="MDM CSV path")
    trap.add_argument("--top", type=int, default=10, help="Fleet top-N for mdm")
    trap.add_argument("--skip-dns", action="store_true")
    trap.add_argument("--use-yara", action="store_true")
    trap.add_argument("--baseline-save", default="", help="Save report snapshot as named baseline")
    trap.add_argument("--device-id", default="", help="Device id for history recording")

    sweep = sub.add_parser("sweep", help="Host-appropriate traps + optional mobile extras")
    add_global(sweep)
    add_outputs(sweep)
    sweep.add_argument("--apk-root", action="append", default=[])
    sweep.add_argument("--export-root", action="append", default=[])
    sweep.add_argument("--bugreport", default="")
    sweep.add_argument("--serial", default=None)
    sweep.add_argument("--offline-only", action="store_true")
    sweep.add_argument("--root", action="append", default=[])
    sweep.add_argument("--profile-root", action="append", default=[])
    sweep.add_argument("--sysdiagnose-root", action="append", default=[])
    sweep.add_argument("--skip-dns", action="store_true")
    sweep.add_argument("--skip-android", action="store_true")
    sweep.add_argument("--skip-ios", action="store_true")
    sweep.add_argument("--use-yara", action="store_true")

    ir = sub.add_parser("ir", help="IR mode — evidence bundle by default")
    add_global(ir)
    add_outputs(ir)
    ir.add_argument("platform", choices=["android"])
    ir.add_argument("--serial", default=None)
    ir.add_argument("--out-dir", default="ir-android-out")
    ir.add_argument("--bugreport", default="")
    ir.add_argument("--use-yara", action="store_true", default=True)
    ir.add_argument("--no-yara", action="store_true")
    ir.add_argument("--case-id", default="")

    baseline = sub.add_parser("baseline", help="Create/compare historical baselines")
    add_global(baseline)
    baseline_sub = baseline.add_subparsers(dest="baseline_cmd", required=True)
    b_list = baseline_sub.add_parser("list", help="List baselines")
    add_global(b_list)
    b_create = baseline_sub.add_parser("create", help="Create baseline from a findings JSON")
    add_global(b_create)
    b_create.add_argument("--name", required=True)
    b_create.add_argument("--from-json", required=True, help="Prior trap/ir findings JSON")
    b_cmp = baseline_sub.add_parser("compare", help="Compare baseline to current JSON")
    add_global(b_cmp)
    b_cmp.add_argument("--name", required=True)
    b_cmp.add_argument("--to-json", required=True)
    b_cmp.add_argument("--output-json", default="")

    mdm_diff = sub.add_parser("mdm-diff", help="Differential MDM inventory (yesterday vs today)")
    add_global(mdm_diff)
    mdm_diff.add_argument("--old", required=True, help="Previous devices.csv")
    mdm_diff.add_argument("--new", required=True, help="Current devices.csv")
    mdm_diff.add_argument("--output-json", default="")
    mdm_diff.add_argument("--baseline-name", default="", help="Optional named fleet baseline")

    export = sub.add_parser("export", help="Export sigma | stix")
    add_global(export)
    export.add_argument("kind", choices=["sigma", "stix"])
    export.add_argument("--out-dir", default="export/sigma")
    export.add_argument("--output", default="export/tzrat-stix.json")
    export.add_argument("--from-json", default="", help="Optional findings JSON for STIX note")

    upd = sub.add_parser("update-iocs", help="Refresh IoCs from ESET malware-ioc")
    add_global(upd)
    upd.add_argument("--dry-run", action="store_true")

    watch = sub.add_parser("watch", help="Lab-only read-only Android ADB watch loop")
    add_global(watch)
    watch.add_argument("platform", choices=["android"])
    watch.add_argument("--serial", default=None)
    watch.add_argument("--interval", type=int, default=60)
    watch.add_argument("--iterations", type=int, default=10)
    watch.add_argument("--output-jsonl", default="watch-android.jsonl")

    hist = sub.add_parser("history", help="Show device score history / trend")
    add_global(hist)
    hist.add_argument("--device-id", required=True)

    report = sub.add_parser("report", help="Research credit, ATT&CK pointers, limits")
    add_global(report)

    return p


def cmd_bait(as_json: bool) -> int:
    from .common import IOC_PATH, load_iocs
    from .ioc_age import format_ioc_age, ioc_age_info

    iocs = load_iocs()
    if as_json:
        print(json.dumps({**iocs, **ioc_age_info(iocs)}, indent=2))
        return 0
    print(f"IoC pack: {IOC_PATH}")
    print(f"Family:   {iocs.get('family')}  detection={iocs.get('detection')}")
    print(f"Updated:  {iocs.get('updated')}  pack={iocs.get('ioc_pack_version', 'n/a')}")
    print(format_ioc_age(ioc_age_info(iocs)))
    print(f"Scope:    {iocs.get('scope_note')}")
    print("\nSamples:")
    for f in iocs.get("files", []):
        print(f"  - {f.get('filename')}: sha1={f.get('sha1')}")
    print("\nC2 domains:")
    for d in iocs.get("network", {}).get("domains", []):
        print(f"  - {d}")
    return 0


def cmd_report() -> int:
    print(
        f"""
TzMice_pest v{__version__} — time-aware confidence hunter
=======================================================
Research: ESET Silent takeover (TZRat)
IoCs:     https://github.com/eset/malware-ioc/tree/master/tzrat

v3 focus: what *changed* over time, not only what exists now
  - baseline create/compare
  - MDM differential + fleet risk ranking
  - HTML investigator report + evidence ZIP bundles
  - STIX export, IOC age warnings, device history, lab watch

Authorized defensive use only. Read-only. No C2 probing.
""".strip()
    )
    return 0


def _android_kwargs(args: argparse.Namespace) -> dict:
    return dict(
        apk_roots=args.apk_root or None,
        serial=getattr(args, "serial", None),
        offline_only=getattr(args, "offline_only", False),
        bugreport=getattr(args, "bugreport", "") or None,
        export_roots=getattr(args, "export_root", None) or None,
        use_yara=getattr(args, "use_yara", False),
    )


def _run_platform(platform: str, args: argparse.Namespace):
    platform = "ios" if platform == "apple" else platform
    if platform == "android":
        return android.hunt(**_android_kwargs(args))
    if platform == "windows":
        return windows.hunt(roots=args.root or None, skip_dns=args.skip_dns)
    if platform == "linux":
        return linux.hunt(roots=args.root or None, skip_dns=args.skip_dns)
    if platform == "ios":
        return ios.hunt(
            profile_roots=args.profile_root or None,
            skip_dns=args.skip_dns,
            sysdiagnose_roots=getattr(args, "sysdiagnose_root", None) or None,
        )
    if platform == "mdm":
        if not args.input:
            raise SystemExit("trap mdm requires --input devices.csv")
        return mdm.hunt_csv(Path(args.input), top=getattr(args, "top", 10))
    raise SystemExit(f"unknown platform: {platform}")


def _maybe_baseline_and_history(args: argparse.Namespace, report: dict, findings) -> dict:
    if getattr(args, "platform", "") == "mdm":
        report = mdm.attach_fleet_to_report(report, findings)
    if getattr(args, "baseline_save", ""):
        from .baseline import create

        info = create(args.baseline_save, report)
        print(f"Saved baseline '{args.baseline_save}' → {info['path']}")
    device_id = getattr(args, "device_id", "") or getattr(args, "serial", None) or ""
    if device_id:
        from .history_store import record_run, trend_label

        sids = [f.get("signal_id") for f in report.get("findings", []) if f.get("signal_id")]
        record_run(
            device_id,
            int(report.get("confidence_score") or 0),
            str(report.get("assessment") or ""),
            [s for s in sids if s],
            snapshot={"mode": report.get("mode")},
            platform=str(report.get("platform") or ""),
        )
        print(f"History: {trend_label(device_id)}")
    return report


def cmd_trap(args: argparse.Namespace) -> int:
    findings = _run_platform(args.platform, args)
    report = findings.to_report(args.platform, "trap")
    report = _maybe_baseline_and_history(args, report, findings)
    _emit(
        report,
        args.output_json,
        args.output_sarif,
        args.output_html,
        args.output_bundle,
        args.output_stix,
    )
    return findings.exit_code()


def cmd_sweep(args: argparse.Namespace) -> int:
    host = sys.platform
    reports = []
    max_code = 0

    if host.startswith("win"):
        f = windows.hunt(roots=args.root or None, skip_dns=args.skip_dns)
        reports.append(f.to_report("windows", "sweep"))
        max_code = max(max_code, f.exit_code())
    elif host.startswith("linux"):
        f = linux.hunt(roots=args.root or None, skip_dns=args.skip_dns)
        reports.append(f.to_report("linux", "sweep"))
        max_code = max(max_code, f.exit_code())
    else:
        f = ios.hunt(
            profile_roots=args.profile_root or None,
            skip_dns=args.skip_dns,
            sysdiagnose_roots=args.sysdiagnose_root or None,
        )
        reports.append(f.to_report("ios", "sweep-host-darwin"))
        max_code = max(max_code, f.exit_code())

    if not args.skip_android:
        f = android.hunt(**_android_kwargs(args))
        reports.append(f.to_report("android", "sweep"))
        max_code = max(max_code, f.exit_code())

    if not args.skip_ios and not host.startswith("darwin"):
        f = ios.hunt(
            profile_roots=args.profile_root or None,
            skip_dns=args.skip_dns,
            sysdiagnose_roots=args.sysdiagnose_root or None,
        )
        reports.append(f.to_report("ios", "sweep"))
        max_code = max(max_code, f.exit_code())

    best = max(reports, key=lambda r: r.get("confidence_score", 0)) if reports else {}
    bundle = {
        "kit": "TzMice_pest",
        "version": __version__,
        "mode": "sweep",
        "host_platform": host,
        "confidence_score": best.get("confidence_score", 0),
        "assessment": best.get("assessment", "No TZRat indicators"),
        "evidence_breakdown": best.get("evidence_breakdown", []),
        "risk_explanation": best.get("risk_explanation", []),
        "finding_count": sum(r["finding_count"] for r in reports),
        "max_severity": best.get("max_severity", "None"),
        "overall_severity": best.get("overall_severity", "Info"),
        "timeline": best.get("timeline", []),
        "findings": best.get("findings", []),
        "reports": reports,
        **{k: best.get(k) for k in ("ioc_pack_age_days", "ioc_pack_stale", "ioc_pack_updated") if k in best},
    }
    _emit(
        bundle,
        args.output_json,
        args.output_sarif,
        args.output_html,
        args.output_bundle,
        args.output_stix,
    )
    print(f"\nSweep complete — {len(reports)} trap(s)")
    return max_code


def cmd_ir(args: argparse.Namespace) -> int:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    use_yara = not args.no_yara

    if args.bugreport:
        findings = android.hunt(
            bugreport=args.bugreport,
            serial=args.serial,
            offline_only=True,
            use_yara=use_yara,
        )
        findings.add("Info", "android", "ir", "IR mode using provided bugreport", args.bugreport, signal_id="")
        extras = {"bugreport/bugreport.zip": Path(args.bugreport)} if Path(args.bugreport).exists() else {}
    else:
        findings = android.hunt_ir(serial=args.serial, out_dir=str(out), use_yara=use_yara)
        extras = {}
        br = out / "bugreport.zip"
        if br.exists():
            extras["bugreport/bugreport.zip"] = br
        for name in ("packages.txt", "accessibility.txt", "adb_dumpsys.txt"):
            p = out / name
            if p.exists():
                extras[f"inventory/{name}"] = p

    report = findings.to_report("android", "ir")
    json_path = args.output_json or str(out / "ir-findings.json")
    sarif_path = args.output_sarif or str(out / "ir-findings.sarif")
    html_path = args.output_html or str(out / "report.html")
    case_id = args.case_id or f"case-{Path(out).name}"
    bundle_path = args.output_bundle or str(out / f"{case_id}.zip")
    _emit(report, json_path, sarif_path, html_path, "", args.output_stix)
    from .bundle import build_case_bundle

    build_case_bundle(Path(bundle_path), report, extra_files=extras, case_id=case_id)
    print(f"Wrote evidence bundle → {bundle_path}")
    (out / "timeline.json").write_text(json.dumps(report.get("timeline", []), indent=2), encoding="utf-8")
    print(f"IR bundle directory → {out}")
    return findings.exit_code()


def cmd_baseline(args: argparse.Namespace) -> int:
    from . import baseline
    from .history_store import list_baselines

    if args.baseline_cmd == "list":
        names = list_baselines()
        print("\n".join(names) if names else "(no baselines)")
        return 0
    if args.baseline_cmd == "create":
        data = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        info = baseline.create(args.name, data)
        print(json.dumps(info, indent=2))
        return 0
    if args.baseline_cmd == "compare":
        current = json.loads(Path(args.to_json).read_text(encoding="utf-8"))
        result = baseline.compare(args.name, current)
        print(json.dumps(result, indent=2))
        if args.output_json:
            _write_json(args.output_json, result)
        return 2 if result.get("change_count", 0) else 0
    return 2


def cmd_mdm_diff(args: argparse.Namespace) -> int:
    result = mdm.diff_inventories(Path(args.old), Path(args.new), baseline_name=args.baseline_name)
    print(json.dumps(result, indent=2))
    if args.output_json:
        _write_json(args.output_json, result)
    # print high-signal changes
    for ch in result.get("device_changes", [])[:30]:
        print(f"[{ch.get('kind')}] {ch.get('device_id')}: {ch.get('detail')}")
    return 2 if result.get("change_count", 0) else 0


def cmd_export(args: argparse.Namespace) -> int:
    if args.kind == "sigma":
        from .sigma_export import export

        for p in export(Path(args.out_dir)):
            print(f"Wrote {p}")
        return 0
    if args.kind == "stix":
        from .stix_export import write_stix

        report = None
        if args.from_json:
            report = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        write_stix(args.output, report)
        return 0
    return 2


def cmd_update(args: argparse.Namespace) -> int:
    from .ioc_update import update

    try:
        summary = update(dry_run=args.dry_run)
    except Exception as exc:
        print(f"update-iocs failed: {exc}")
        return 1
    print(json.dumps(summary, indent=2))
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    from .watch import watch_android

    try:
        watch_android(
            serial=args.serial,
            interval=args.interval,
            iterations=args.iterations,
            out_jsonl=args.output_jsonl,
        )
    except Exception as exc:
        print(f"watch failed: {exc}")
        return 1
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    from .history_store import load_history, trend_label

    rows = load_history(args.device_id)
    print(json.dumps(rows, indent=2))
    print(trend_label(args.device_id))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.no_banner:
        print_banner()

    if args.cmd == "bait":
        return cmd_bait(args.json)
    if args.cmd == "report":
        return cmd_report()
    if args.cmd == "trap":
        return cmd_trap(args)
    if args.cmd == "sweep":
        return cmd_sweep(args)
    if args.cmd == "ir":
        return cmd_ir(args)
    if args.cmd == "baseline":
        return cmd_baseline(args)
    if args.cmd == "mdm-diff":
        return cmd_mdm_diff(args)
    if args.cmd == "export":
        return cmd_export(args)
    if args.cmd == "update-iocs":
        return cmd_update(args)
    if args.cmd == "watch":
        return cmd_watch(args)
    if args.cmd == "history":
        return cmd_history(args)
    parser.error(f"unknown command {args.cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
