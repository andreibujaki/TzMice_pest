# TzMice_pest v2 changelog

**Version:** 2.0.0 · **Date:** 2026-12-02

## Why v2

v1 answered “what IoCs and host clues did ESET publish?” with four platform traps. That was enough for a first kit. Real IR and SOC use needed **correlation**, **offline Android evidence**, **ATT&CK-native findings**, and **fleet/monitoring exports**.

## What changed

| Area | v1 | v2 |
|------|----|----|
| Scoring | Per-finding severity only | Additive confidence 0–100 + assessment label |
| Android IR | Live ADB + APK roots | **`--bugreport`**, `--export-root`, `ir android` |
| Findings schema | title/detail/evidence | + `signal_id`, `mitre`, `tactic`, `technique`, `confidence`, `event_time` |
| Timeline | None | Built from bugreport-adjacent timestamps |
| Fleet | One device at a time | `trap mdm --input devices.csv` |
| Apple | DNS + string grep | DNS cache, VPN/DNS override, sysdiagnose roots |
| Monitoring | Manual | `export sigma` |
| Pipelines | JSON | JSON + **SARIF 2.1.0** |
| YARA | Manual | `--use-yara` auto-detect |
| IoCs | Static JSON | `update-iocs` + `custom-iocs.json` + history |
| Tests | Fixture smoke by hand | `fixtures/` tiers + `pytest` |
| Severity | Artifact-first Critical | Combo-aware Critical/High/Medium ladder |

## Headline workflow

```text
adb bugreport bugreport.zip
python tzmice.py trap android --bugreport bugreport.zip --output-json br.json --output-sarif br.sarif
```

Example lab result on `fixtures/tzrat-simulated/bugreport.zip`:

- Confidence: **100/100**
- Assessment: **Likely TZRat**
- ATT&CK tags on findings (e.g. T1626, T1453, T1663)
- Timeline entries when timestamps exist in dump text

## Breaking / report shape notes

- JSON reports now include `version`, `confidence_score`, `assessment`, `overall_severity`, `evidence_breakdown`, `timeline`.
- Exit code `2` still means actionable Critical/High (overall or max finding).
- Lone `scrcpy`/`adb` defaults toward **Medium** unless correlated.

## Not in scope (still)

- Malware reproduction / ADB self-pair PoC  
- Live C2 interaction beyond passive DNS  
- Claiming TZRat implants on iOS without evidence  
