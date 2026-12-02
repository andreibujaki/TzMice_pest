# TzMice_pest v3 — time-aware TZRat confidence hunter

**Article:** [Building a Practical Detection Kit for TZRat Silent Screen Streaming](./LinkedIn-TzMice-Detection-Article.md)  
**Guides:** [OPERATOR-GUIDE](./docs/OPERATOR-GUIDE.md) · [ATTACK-FLOW](./docs/ATTACK-FLOW.md) · [V3-CHANGELOG](./docs/V3-CHANGELOG.md) · [V2-CHANGELOG](./docs/V2-CHANGELOG.md) · [ATT&CK](./docs/ATTACK-mapping.md)

## How TZRat attacks in real life

Defensive diagrams of the public ESET narrative (sideload → Accessibility → ADB self-pair → silent scrcpy → C2). Full write-up with Mermaid + hunt mapping: [docs/ATTACK-FLOW.md](./docs/ATTACK-FLOW.md). Article: [LinkedIn-TzMice-Detection-Article.md](./LinkedIn-TzMice-Detection-Article.md).

```powershell
python tools\render_tzrat_diagrams.py
```

### Figure 1 — Threat chain

![TZRat threat chain](./docs/diagrams/linkedin-tzrat-diagram-threat-chain.jpg)

### Figure 2 — Operator toolkit

![TZRat operator toolkit](./docs/diagrams/linkedin-tzrat-diagram-components.jpg)

### Figure 3 — Silent stream bypass

![Silent screen stream path](./docs/diagrams/linkedin-tzrat-diagram-silent-stream.jpg)

Read-only multi-platform hunter for **TZRat** (ESET, Dec 2026).

- **v1** — IoC / artifact traps  
- **v2** — confidence scoring, bugreport IR, ATT&CK, MDM, Sigma/SARIF  
- **v3** — **what changed over time**: baselines, fleet ranking, HTML reports, MDM diffs, evidence ZIPs  

```
  bait | trap | ir | sweep | baseline | mdm-diff | watch | history
  export sigma|stix | update-iocs | report
```

## Headline workflows

### Bugreport IR + manager HTML + case ZIP

```powershell
adb bugreport .\bugreport.zip
python tzmice.py trap android --bugreport .\bugreport.zip `
  --output-json .\br.json --output-html .\br.html --output-bundle .\case-2026-12-02.zip
```

```text
Confidence: 92/100
Assessment: Likely TZRat
Because:
  +60 paired_device
  +30 adb_port
  +20 network_c2
```

### Baseline vs current

```powershell
python tzmice.py trap android --bugreport .\br1.zip --baseline-save phone-week0 --output-json .\w0.json
python tzmice.py baseline compare --name phone-week0 --to-json .\w1.json
```

### Fleet ranking + differential MDM

```powershell
python tzmice.py trap mdm --input .\today.csv --top 10 --output-html .\fleet.html
python tzmice.py mdm-diff --old .\yesterday.csv --new .\today.csv --output-json .\diff.json
```

### IR mode (auto bundle)

```powershell
python tzmice.py ir android --out-dir .\ir-android-out --case-id case-2026-12-02
```

Produces JSON, SARIF, HTML, timeline, IoC version metadata, and `case-*.zip`.

## Confidence + severity (unchanged core)

| Evidence | Weight |
|----------|--------|
| Known hash | +80 |
| `tz-admin@android` | +60 |
| `tianzeadmin` | +40 |
| ADB 5555 | +30 |
| Accessibility / keylog | +25 |
| C2 domain | +20 |
| scrcpy / libspake2 | +15 |

**Critical** = hash / tz-admin / multiple strong artifacts · **High** = package / a11y+5555 / C2 · **Medium** = lone scrcpy/adb

## Platforms

| Trap | Role |
|------|------|
| Android | Live ADB, bugreport, exports, YARA, timeline |
| Windows / Linux | Staging hosts |
| Apple | Open-scope DNS/profiles/VPN/sysdiagnose |
| MDM | Fleet CSV ranking + history |

## Lab

```powershell
python -m pytest tests -q
python tzmice.py trap android --bugreport .\fixtures\tzrat-simulated\bugreport.zip --output-html .\fixtures\tzrat-simulated\report.html
```

Exit `0` = clean of Critical/High · `2` = actionable (or baseline/mdm-diff with changes).

## Limits

Read-only · no malware PoC · no live C2 probing · Apple stays open-scope · authorized use only  

## License

MIT — see [LICENSE](./LICENSE).

## Disclaimer

Authorized defensive use only. This project does not include malware samples, exploits, or C2 clients. Validate on lab fixtures before production use.

## Credit

Discovery research: [ESET Silent takeover](https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/) · IoCs: [malware-ioc/tzrat](https://github.com/eset/malware-ioc/tree/master/tzrat)
