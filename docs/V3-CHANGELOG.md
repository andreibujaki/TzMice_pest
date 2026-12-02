# TzMice_pest v3 changelog

**Version:** 3.0.0 · **Date:** 2026-12-02

## Theme

v2 made TzMice a legitimate IR hunter (confidence, bugreport, ATT&CK, MDM, Sigma/SARIF).  
**v3 adds time-awareness:** what *changed* on a device or across a fleet, not only what exists right now.

## Must-haves delivered

| Feature | Command / output |
|---------|------------------|
| Baseline comparison | `baseline create` / `baseline compare` / `--baseline-save` |
| Fleet risk ranking | `trap mdm` → Top N devices by score |
| HTML investigator report | `--output-html report.html` |
| Differential MDM | `mdm-diff --old yesterday.csv --new today.csv` |
| Evidence bundle ZIP | `--output-bundle case.zip` (IR mode default) |

## Also included

| Feature | Notes |
|---------|--------|
| Risk explanations | `Because: +60 paired_device …` + `risk_explanation` in JSON |
| IOC aging | `IOC pack age: N days` (+ stale warning after 90) |
| Device history | `state/history/*.jsonl` · `history --device-id` · trend label |
| STIX 2.1 export | `export stix` |
| Lab watch mode | `watch android` (read-only ADB polling) |

## Deferred to v4 (platform)

- Native Intune / Workspace ONE / Jamf API ingestion  
- Splunk / Sentinel / Elastic connectors  
- ATT&CK Navigator layer export  

## Example

```powershell
python tzmice.py trap android --bugreport .\bugreport.zip --baseline-save phone-week0 --output-html .\r.html --output-bundle .\case.zip
python tzmice.py baseline compare --name phone-week0 --to-json .\later.json
python tzmice.py mdm-diff --old .\inv-yesterday.csv --new .\inv-today.csv
python tzmice.py trap mdm --input .\inv-today.csv
```
