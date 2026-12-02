# TzMice_pest operator guide (v3)

Authorized defensive use only. Read-only. Do not probe live C2 beyond normal DNS.

## Threat picture (before you hunt)

How TZRat attacks in real life — use these when briefing or scoping IR. Full narrative: [ATTACK-FLOW.md](./ATTACK-FLOW.md) · long-form: [LinkedIn article](../LinkedIn-TzMice-Detection-Article.md).

![TZRat threat chain](./diagrams/linkedin-tzrat-diagram-threat-chain.jpg)

![TZRat operator toolkit](./diagrams/linkedin-tzrat-diagram-components.jpg)

![Silent screen stream path](./diagrams/linkedin-tzrat-diagram-silent-stream.jpg)

## Prerequisites

- Python 3.10+
- Optional: `adb`, `yara`/`yara64`

```powershell
cd D:\CYBERSEC\TzMice_pest
python tzmice.py report
python tzmice.py bait   # also prints IOC pack age
```

## v3 quick map

| Goal | Command |
|------|---------|
| Score a bugreport + HTML + ZIP | `trap android --bugreport br.zip --output-html r.html --output-bundle case.zip` |
| Save / compare baseline | `baseline create` / `baseline compare` or `--baseline-save` |
| Rank fleet | `trap mdm --input today.csv --top 10` |
| Diff inventories | `mdm-diff --old yesterday.csv --new today.csv` |
| Device trend | `history --device-id pixel-1` |
| Lab watch | `watch android --interval 60 --iterations 10` |
| STIX share | `export stix --output tzrat-stix.json` |

---

## 1. Live Android USB

```powershell
adb devices
python tzmice.py trap android --serial <SERIAL> --device-id <SERIAL> --output-json .\phone.json --output-html .\phone.html
```

## 2. Offline bugreport (preferred IR)

```powershell
adb bugreport .\bugreport.zip
python tzmice.py trap android --bugreport .\bugreport.zip `
  --output-json .\br.json --output-html .\br.html --output-sarif .\br.sarif --output-bundle .\case-2026-12-02.zip
```

## 3. Export / backup folders

```powershell
python tzmice.py trap android --export-root .\seized-export --offline-only --output-json .\export.json
```

## 4. IR mode (auto evidence bundle)

```powershell
python tzmice.py ir android --out-dir .\ir-android-out --case-id case-2026-12-02
```

ZIP contains: `metadata.json`, `findings.json`, `findings.sarif.json`, `timeline.json`, `report.html`, `ioc-version.json`, optional bugreport/inventory files.

## 5. Baselines (time-awareness)

```powershell
# From a live/offline hunt
python tzmice.py trap android --bugreport .\br1.zip --baseline-save phone-week0 --output-json .\w0.json

# Later
python tzmice.py baseline compare --name phone-week0 --to-json .\w1.json --output-json .\delta.json

# Or from JSON only
python tzmice.py baseline create --name phone-week0 --from-json .\w0.json
python tzmice.py baseline list
```

Detects new signals (e.g. `tz-admin@android` appeared), score changes, inventory field changes when present in snapshots.

## 6. MDM fleet ranking

```powershell
python tzmice.py trap mdm --input .\devices.csv --top 10 --output-html .\fleet.html --output-json .\fleet.json
```

Prints:

```text
Top riskiest devices:
  Device A  96
  Device B  87
```

### CSV columns (flexible)

`device_id` / `serial` · `paired_devices` · `adb_port` · `accessibility_services` · `packages` · `dns_cache`

## 7. Differential MDM monitoring

```powershell
python tzmice.py mdm-diff --old .\yesterday.csv --new .\today.csv --output-json .\diff.json
```

Alerts on new paired device, accessibility service, package, DNS indicator, ADB port changes, new/removed devices.

## 8. Staging PC / Apple

```powershell
python tzmice.py trap windows --output-json .\win.json --output-html .\win.html
python tzmice.py trap ios --profile-root .\profiles --sysdiagnose-root .\sysdiagnose
```

## 9. Sigma / STIX / IoC update

```powershell
python tzmice.py export sigma --out-dir .\export\sigma
python tzmice.py export stix --output .\export\tzrat-stix.json
python tzmice.py export stix --from-json .\br.json --output .\export\sighting-stix.json
python tzmice.py update-iocs --dry-run
```

IOC age prints on every hunt; stale warning after **90 days**.

## 10. History & lab watch

```powershell
python tzmice.py history --device-id pixel-lab-1
python tzmice.py watch android --interval 60 --iterations 5 --output-jsonl .\watch.jsonl
```

Watch is **lab-only**, read-only ADB sampling of accessibility / ADB port / paired-device clues.

## 11. Interpreting results

| Field | Meaning |
|-------|---------|
| `confidence_score` | 0–100 correlated weight |
| `risk_explanation` / Because | Human-readable `+weight signal` lines |
| `assessment` | Likely / Suspicious / Weak / … |
| `fleet_top` | Ranked MDM devices |
| `ioc_pack_age_days` | Freshness |
| `timeline` | Ordered events when recoverable |
| Exit `2` | Actionable Critical/High **or** baseline/mdm-diff changes |

## 12. Lab validation

```powershell
python -m pytest tests -q
python tzmice.py trap android --bugreport .\fixtures\tzrat-simulated\bugreport.zip --output-html .\fixtures\tzrat-simulated\report.html
python tzmice.py trap mdm --input .\fixtures\tzrat-simulated\devices.csv
```

## Privacy & IR hygiene

Document consent before USB · preserve bugreport + case ZIP before wipe · no interactive C2 · authorized hosts/devices only  

## Credit

ESET Research — *Silent takeover* · [malware-ioc/tzrat](https://github.com/eset/malware-ioc/tree/master/tzrat)
