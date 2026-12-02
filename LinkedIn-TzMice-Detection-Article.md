# Building a Practical Detection Kit for TZRat Silent Screen Streaming

**A long-form article about a read-only, multi-platform hunter for TZRat—what ESET published, what TzMice_pest checks, how confidence scoring and bugreport IR work, how to deploy it on phones and staging hosts, and where it helps.**

*Toolkit version documented here: 3.0.0 (December 2026).*

---

## Opening: the cast that never asks permission

Most security stories about mobile spyware follow a familiar script. An implant phones home. Analysts map domains. Blocklists grow. Play Protect catches the APK. Everyone moves on.

ESET Research’s December 2026 report, *Silent takeover: New Android malware secretly streams screens*, breaks that script in a way that should make every Android fleet owner uncomfortable. A financially motivated operator fielded a remote-access trojan ESET named **TZRat**. It does not politely request MediaProjection. It abuses **Accessibility Services**, automates **wireless Android Debug Bridge (ADB)** pairing with *itself*, then unpacks the legitimate open-source tool **scrcpy** and runs it as the shell user (UID 2000). The result is a live video feed of the victim’s screen to the operator’s command-and-control channel—without the consent dialog and without the visible cast indicator defenders are trained to notice.

There is a clinical elegance to that last piece. Defenders who only audit “did the user allow screen recording?” are looking at the door the malware stopped using. The developer channel is open. A trusted paired peer named `tz-admin@android` sits under Wireless debugging. Port 5555 stays listening. scrcpy streams without the status-bar cast icon. Accessibility and device-admin defenses fight uninstall. Over a hundred websocket commands cover keylogging, phishing overlays, remote unlock, and factory wipe.

That combination—social-engineered Accessibility, ADB self-pairing, and legitimate-tool abuse for silent streaming—is exactly the kind of problem where “we have Play Protect” is not a complete answer. Play Protect matters. ESET’s detections and App Defense Alliance disclosure are what brought known TZRat samples into default protection. But defenders who manage handsets, BYOD intake, or incident response still need something they can *run*: a readable, auditable, read-only check that looks for the specific footprints this campaign leaves on devices, bugreports, staging PCs, and mobile-inventory exports—and a reporting model that does not overclaim eradication.

That is why we built **TzMice_pest**—a multi-platform detection kit with shared IoCs, confidence scoring, Android bugreport IR, Windows/Linux staging traps, Apple open-scope infra checks, MDM fleet ranking, baseline comparison, HTML/SARIF/STIX outputs, and case evidence bundles. It does not reproduce the malware. It does not contact attacker infrastructure beyond ordinary DNS resolution. Findings become JSON, HTML investigator reports, SARIF, optional STIX, and ZIP case packs.

This article explains the threat in professional language, walks through how the tool works check by check, describes practical deployment for phones and estates, and discusses who benefits and what the tool deliberately does *not* claim to do.

If you secure Android fleets, investigate sideloaded “Chrome” APKs, run IR after financially motivated mobile compromise, or simply want a concrete response to a public research write-up instead of a vague “monitor for anomalous mobile behavior” slide, this is for you.

---

## Part I — What TZRat is, without the folklore

### Attribution, geography, and motive

ESET attributes TZRat activity to a Chinese-speaking threat actor with **medium confidence**, citing Chinese strings in the code and a Chinese-language admin panel associated with a “Tianze” label. Tianze Technology appears to be a real company name that does not sell Android apps; operators may abuse the name for legitimacy. Confirmed geographic sightings in the public report include Romania (late September and early October 2026) and the UAE (late September 2026). First sample intake was 22 September 2026 via an external feed. Distribution was not confirmed; Chrome impersonation was. Motive is financial: credential theft and remote control around crypto and banking workflows.

Treat language clues as hunting context, not courtroom theater.

### Capabilities that matter operationally

TZRat is an Android RAT built to steal financial information. Publicly described capabilities include:

- Accessibility-driven UI automation across dozens of languages and OEM skins  
- Keylogging with multilingual password-field classification  
- Lock-screen PIN and pattern capture  
- Phishing overlays and WebView lures (including a hardcoded Romanian crypto-purchase lure path)  
- Camera, microphone, GPS, SMS, contacts, and file exfiltration  
- Anti-uninstall via device administrator rights and Accessibility auto-cancel  
- Silent media persistence (`ka_silence.wav` at low volume)  
- More than one hundred websocket commands (ESET Appendix A)

### Why ADB self-pairing changes hunting

Since Android 11, wireless debugging requires a pairing ritual designed for a human and a computer. TZRat collapses both roles onto the phone: unlock Developer options, enable wireless debugging, scrape the six-digit code via Accessibility, and complete SPAKE2 pairing with a bundled `libspake2.so` over loopback. A trusted peer named **`tz-admin@android`** appears under Paired devices.

From that point the operator gains shell as UID 2000, coordinate taps without Accessibility, silent `WRITE_SECURE_SETTINGS`, Accessibility re-enable, ADB persistence on port **5555** tunneled over C2, and scrcpy streaming without MediaProjection UI. Other families have used wireless-debugging self-pairing; TZRat’s public fingerprints for this step include the hardcoded paired name and scrcpy-as-shell streaming (contrasted with older minicap approaches that struggle on Android 14+).

### C2 and DarkSword: confirmed versus open-scope

Samples registered to `https://v3.p9a.xyz` and continued over websocket without additional encryption. ESET published admin-panel domains and IPs in the blog and in [malware-ioc/tzrat](https://github.com/eset/malware-ioc/tree/master/tzrat). Separately, infrastructure associated with `v5.p9a.xyz` overlapped an IP that also hosted a **DarkSword** iOS exploit-chain admin panel on another port. ESET states clearly: no solid proof of operational connection. TzMice_pest encodes that discipline: Android samples are confirmed; shared IP is hunt context for Apple/network modules; overclaiming “TZRat on iPhone” is refused.

### Real-life attack path (diagrams)

The three figures below compress how TZRat behaves once a victim sideloads a Chrome-looking APK. They are defensive illustrations of the public ESET narrative—not attack instructions. Source files live under [`docs/diagrams/`](./docs/diagrams/). A Mermaid companion and hunt mapping live in [`docs/ATTACK-FLOW.md`](./docs/ATTACK-FLOW.md).

**Figure 1 — Threat chain.** Delivery → Accessibility social engineering → overlay cover → Developer options automation → ADB self-pair → `tz-admin@android` → shell UID 2000 / port 5555 → silent scrcpy → C2 → financial impact.

![TZRat threat chain — how the intrusion works in real life](./docs/diagrams/linkedin-tzrat-diagram-threat-chain.jpg)

**Figure 2 — Operator toolkit.** After Accessibility and self-pair succeed, the implant combines shell taps, silent streaming, keylogging, phishing overlays, sensors/SMS, remote unlock, and optional wipe into a financially motivated remote-access kit.

![TZRat operator toolkit after Accessibility and ADB self-pair](./docs/diagrams/linkedin-tzrat-diagram-components.jpg)

**Figure 3 — Why the cast icon never appears.** Normal MediaProjection produces a consent dialog and a status-bar cast indicator. TZRat bypasses that path: Accessibility scrapes the pairing code, the phone pairs to itself over loopback, and scrcpy runs as the shell user into a C2 relay—so checklists that only ask “did the user allow screen recording?” miss the intrusion.

![Silent screen stream path — why MediaProjection checklists fail against TZRat](./docs/diagrams/linkedin-tzrat-diagram-silent-stream.jpg)

Regenerate the JPEGs after edits (writes into `docs/diagrams/`):

```powershell
pip install pillow
python tools\render_tzrat_diagrams.py
```

---

## Part II — Design principles of the TzMice_pest kit

We set non-negotiable rules before writing the first trap.

### 1. Read-only by default

The kit does not uninstall apps, revoke Accessibility, factory-reset phones, or send exploit traffic to TZRat C2. Collection and comparison first; remediation under IR or MDM control later.

### 2. Complement Play Protect and EDR; do not pretend to replace them

ESET’s `Android/Spy.TZRat.A` and Play Protect coverage for known samples are part of the public story. TzMice_pest exists for host-side pattern gaps, offline bugreport IR, staging-PC hunts, and inventory analytics.

### 3. Correlate evidence into confidence

Isolated Medium findings create alert fatigue. Distinct evidence classes add weight (for example +60 for `tz-admin@android`, +40 for `tianzeadmin`, +30 for ADB port 5555). Reports print `Confidence: N/100`, an assessment label, and a because-list operators can defend in review.

### 4. Prefer offline evidence for IR

Live USB is useful. Seized phones and legal holds often arrive as bugreports and export folders. `trap android --bugreport` and `ir android` are first-class paths, not afterthoughts.

### 5. Make indicators portable and refreshable

Hashes, domains, host clues, and command needles live in `iocs/tzrat-iocs.json`. `update-iocs` refreshes from ESET’s malware-ioc tree. `custom-iocs.json` holds organization overlays. History snapshots land under `iocs/history/`. IOC pack age is surfaced on every hunt.

### 6. Time-awareness over point-in-time alone

Baselines, MDM differentials, fleet risk ranking, and device history exist so analysts see what *changed*, not only what exists now.

### 7. Honest limits in the exit model

Exit `0` means no Critical/High findings—not “this device was never watched.” Exit `2` means actionable findings (or material baseline/inventory change). In-memory-only or rooted stealth stages may evade. That honesty is part of usefulness.

### 8. Creativity with restraint

The flashy move would be a malware reproduction. The useful move is a transparent Python CLI—`bait`, `trap`, `ir`, `baseline`, `mdm-diff`, `export`, `update-iocs`, `watch`, `history`, `report`—mapped onto a public research narrative.

---

## Part III — How the detection kit works, check by check

Think of `python tzmice.py` as a short pipeline. It loads indicators, runs one or more traps, correlates evidence, optionally records baselines/history, and emits JSON, HTML, SARIF, STIX, and/or a case ZIP.

### Stage 0 — Load the bait

`python tzmice.py bait` prints the IoC pack: sample hashes, C2 domains, host clues (`tz-admin@android`, `tianzeadmin`, `tz_keylog.db`, `libspake2.so`, port 5555), DarkSword overlap notes, and IOC age.

### Check 1 — Android live ADB

Authorized USB debugging: package inventory for `tianzeadmin`, Accessibility and device-admin state, `service.adb.tcp.port`, `dumpsys adb` for the paired-device string, process/fs clues for scrcpy and SPAKE artifacts, connectivity dumps for C2 domains.

### Check 2 — Android bugreport / export offline IR

Parses text members of `adb bugreport` archives and export trees for the same signals, seeds timelines from nearby timestamps, and supports `--use-yara` when a YARA binary is present.

### Check 3 — Windows / Linux staging hosts

Hash and string sweeps of Downloads/Desktop/temp, hosts and DNS cache, contextual `adb`/`scrcpy` process observations (Medium unless correlated), Chrome-named APK heuristics.

### Check 4 — Apple open-scope

DNS/hosts review for published domains, profile and sysdiagnose text greps, unexpected VPN/DNS overrides, DarkSword shared-IP context labeled as infra overlap only.

### Check 5 — MDM fleet ranking

CSV inventory import with flexible headers. Per-device scoring and a Top-N risk list for SOC prioritization.

### Check 6 — MDM differential and baselines

`mdm-diff` compares yesterday’s inventory to today’s. `baseline create/compare` and `--baseline-save` capture point-in-time snapshots for later delta analysis.

### Check 7 — Correlation, ATT&CK, and outputs

Findings carry severity, `signal_id`, MITRE technique fields, optional `event_time`, and evidence. Reports include confidence score, assessment, risk explanation, timeline, fleet ranking when applicable, and IOC age. HTML investigator reports target humans; SARIF targets pipelines; STIX targets CERT/MSSP sharing; case ZIPs package metadata, findings, timeline, HTML, and IoC version for the ticket.

### Sample CLI excerpt (illustrative)

```text
# python tzmice.py trap android --bugreport bugreport.zip --output-html report.html --output-bundle case.zip
Confidence: 100/100
Assessment: Likely TZRat
Because:
  +60 paired_device
  +40 package
  +30 adb_port
  +25 accessibility
  +20 network_c2
[CRITICAL] android/paired_device  tz-admin@android [T1626]
[CRITICAL] android/package        tianzeadmin [T1655.001]
[HIGH]     android/adb_port       5555 [T1626]
exit=2
```

---

## Part IV — Mapping tool checks to TZRat tradecraft

A detection tool is only as credible as its mapping to the threat. Read the rows below against **Figure 1** (threat chain), **Figure 2** (operator toolkit), and **Figure 3** (silent stream bypass) in Part I.

1. **TZRat behavior:** ADB self-pair; paired peer `tz-admin@android` *(Fig. 1 steps 5–6)*  
   **What defenders often miss:** Checking only for cast icons *(Fig. 3)*  
   **TzMice check:** `dumpsys adb` / bugreport paired-device string  

2. **TZRat behavior:** Persist ADB on port 5555 *(Fig. 1 step 7)*  
   **What defenders often miss:** Assuming wireless debugging dies with Wi-Fi changes  
   **TzMice check:** `service.adb.tcp.port` / inventory `adb_port`  

3. **TZRat behavior:** scrcpy as shell user for silent stream *(Fig. 1 step 8 / Fig. 3)*  
   **What defenders often miss:** Treating scrcpy as always benign  
   **TzMice check:** process/fs clues + correlation weights  

4. **TZRat behavior:** Chrome-impersonating APK / `tianzeadmin` *(Fig. 1 step 1 / Fig. 2)*  
   **What defenders often miss:** Trusting the icon  
   **TzMice check:** package list + hash IoCs + offline APK sweep  

5. **TZRat behavior:** Accessibility + device admin + anti-uninstall *(Fig. 1 step 2 / Fig. 2 persistence)*  
   **What defenders often miss:** “User approved something once”  
   **TzMice check:** accessibility / policy owners + MDM inventory fields  

6. **TZRat behavior:** `tz_keylog.db`, `ka_silence.wav`, `libspake2.so` *(Fig. 2 credential theft / persistence)*  
   **What defenders often miss:** Looking only for the APK filename  
   **TzMice check:** artifact/string hunts + optional YARA  

7. **TZRat behavior:** Websocket C2 to `v3.p9a.xyz` and sibling panels *(Fig. 1 step 9 / Fig. 2)*  
   **What defenders often miss:** Phone-only thinking  
   **TzMice check:** DNS/hosts on Windows/Linux/Apple + domain needles  

8. **TZRat behavior:** Possible DarkSword infra overlap  
   **What defenders often miss:** Ignoring iOS entirely *or* asserting same actor  
   **TzMice check:** labeled related-hunt findings, not attribution theater  

This mapping is a teaching device. When you brief a CISO, each row says: “ESET described this (see the figures); our tool looks here.”

### MITRE ATT&CK bridge (Mobile)

| Technique | ID | TZRat manifestation | TzMice contribution |
|-----------|----|---------------------|---------------------|
| Abuse Elevation Control Mechanism | T1626 | ADB self-pair, port 5555, SPAKE | `paired_device`, `adb_port`, `filesystem_spake` |
| Device Administrator Permissions | T1626.001 | Device admin anti-uninstall | `device_admin` |
| Abuse Accessibility Features | T1453 | UI automation / text theft | `accessibility` |
| Masquerading | T1655.001 | Chrome impersonation | `ioc_hash`, `package`, YARA |
| Keylogging | T1417.001 | `tz_keylog.db` | `filesystem_keylog` |
| Remote Access Software | T1663 | Bundled scrcpy | `process_scrcpy`, `filesystem_scrcpy` |
| Web Protocols | T1437.001 | HTTPS + websocket C2 | `network_c2`, `dns` |
| Foreground Persistence | T1541 | Silent audio loop | `filesystem_silence` |

Keep ESET’s ATT&CK table as the authoritative narrative; keep this bridge as the toolkit mapping. Details: `docs/ATTACK-mapping.md`.

---

## Part V — How to deploy it

### Package contents to treat as a unit

Copy the folder so relative paths resolve: `tzmice.py`, `tzmice/`, `iocs/`, `yara/`, `fixtures/`, `docs/`, `README.md`, optional `Scan-TzMice.ps1`.

### Pattern A — Bugreport IR (preferred)

```powershell
adb bugreport .\bugreport.zip
python tzmice.py trap android --bugreport .\bugreport.zip `
  --output-json .\br.json --output-html .\br.html --output-sarif .\br.sarif --output-bundle .\case.zip
```

Preserve the ZIP before MDM wipe.

### Pattern B — IR mode

```powershell
python tzmice.py ir android --out-dir .\ir-android-out --case-id case-2026-12-02
```

### Pattern C — Live USB

Authorized debugging only. `python tzmice.py trap android --serial <SERIAL> --output-html .\phone.html`

### Pattern D — Staging PC

`python tzmice.py trap windows --output-html .\pc.html`

### Pattern E — MDM fleet and differential

```powershell
python tzmice.py trap mdm --input .\today.csv --top 10 --output-html .\fleet.html
python tzmice.py mdm-diff --old .\yesterday.csv --new .\today.csv --output-json .\diff.json
```

### Pattern F — Baselines

```powershell
python tzmice.py trap android --bugreport .\br1.zip --baseline-save week0 --output-json .\w0.json
python tzmice.py baseline compare --name week0 --to-json .\w1.json
```

### Pattern G — Monitoring exports

`python tzmice.py export sigma --out-dir .\export\sigma`  
`python tzmice.py export stix --output .\export\tzrat-stix.json`  
`python tzmice.py update-iocs`

### Privileges and privacy

USB debugging and bugreport collection have privacy implications. Document consent or MDM policy. Elevation is not required for offline APK/bugreport parsing on an analyst workstation.

### What not to deploy

Do not wire the scanner to auto-wipe devices. Detection first; change control for remediation. Do not probe live C2 interactively.

---

## Part VI — Who finds this useful, and how

### Mobile / MDM administrators

Concrete ADB and inventory checks: paired devices, Accessibility, port 5555, package needles, fleet Top-N, day-over-day diffs.

### SOC analysts

Confidence-scored JSON/SARIF with ATT&CK IDs; Sigma starters for DNS/proxy; clear exit codes for automation.

### Incident responders

Bugreport-first offline IR, timelines, case ZIP bundles, baseline deltas, evidence preservation before wipe.

### Desktop engineering

Staging-host sweeps where fake Chrome APKs land before the handset.

### Leadership and risk owners

HTML investigator reports with score gauge, because-list, and plain assessment—mapped to a public research narrative rather than a vague “mobile risk” slide.

---

## Part VII — How to talk about this without overclaiming

**Stakes:** live screen content, banking sessions, lock-screen secrets, SMS, remote wipe capability.

**Discipline:** you do not claim the scanner sees every rooted stealth variant. You claim it hunts footprints ESET made public and that operators leave when they persist pairing, packages, and staging APKs—and that v3 shows what changed since the last baseline.

**Practical next steps:**

1. Read ESET’s public post and malware-ioc/tzrat.  
2. Inventory sideload paths and MDM export quality.  
3. Run a lab bugreport fixture this week.  
4. Add C2 domains to DNS monitoring in detect-only mode.  
5. Preserve evidence before wipe on Critical / “Likely TZRat.”

---

## Part VIII — Limitations, restated

1. Confirmed public samples are Android; other platforms are staging/infra hunts.  
2. Without authorization, live ADB checks cannot run.  
3. Some filesystem clues need privileges beyond a normal `adb shell`.  
4. `adb`/`scrcpy` alone are often legitimate.  
5. Play Protect may already catch known samples; novel rebuilds may lag.  
6. In-memory-only stages may leave sparse disk evidence.  
7. Active C2 interaction is out of scope.  
8. Clean scan ≠ never compromised.  
9. Native Intune/Jamf APIs and SIEM connectors remain future work (v4 platform track).

A tool that states these limits is more useful than a brochure that promises omniscience.

---

## Part IX — A week-one adoption plan

**Day 1:** Read ESET; skim malware-ioc/tzrat; read `docs/V3-CHANGELOG.md`.  
**Day 2:** Run `fixtures/tzrat-simulated`; confirm high confidence.  
**Day 3:** Lab bugreport + HTML + case ZIP.  
**Day 4:** `export sigma` into detect-only monitoring.  
**Day 5:** Privacy/legal wording for USB and bugreport retention.  
**Day 6:** One normalized MDM CSV through fleet trap + optional `mdm-diff`.  
**Day 7:** Leadership slide: threat, confidence bands, bugreport-first IR, monthly sampling.

---

## Appendix A — Quick command card

```text
python tzmice.py bait
python tzmice.py trap android --bugreport .\bugreport.zip --output-html .\report.html --output-bundle .\case.zip
python tzmice.py ir android --out-dir .\ir-out --case-id case-2026-12-02
python tzmice.py trap windows --output-html .\pc.html
python tzmice.py trap mdm --input .\devices.csv --top 10 --output-html .\fleet.html
python tzmice.py mdm-diff --old .\yesterday.csv --new .\today.csv
python tzmice.py baseline compare --name week0 --to-json .\later.json
python tzmice.py export sigma --out-dir .\export\sigma
python tzmice.py export stix --output .\export\tzrat-stix.json
python tzmice.py update-iocs --dry-run
python -m pytest tests -q
```

Exit codes: `0` = no Critical/High; `2` = actionable findings or material diffs.

---

## Appendix B — Glossary

| Term | Meaning |
|------|---------|
| TZRat | ESET’s name for this Android RAT family |
| TzMice_pest | This defensive detection kit |
| ADB | Android Debug Bridge—developer control channel abused for privilege |
| scrcpy | Legitimate screen-mirror tool abused for silent streaming |
| Accessibility Services | Assistive feature abused for taps/text theft/UI automation |
| Bugreport | Android diagnostic archive; primary offline IR input |
| Confidence score | Correlated 0–100 evidence weight |
| MDM | Mobile device management / EMM inventory |
| IoC | Indicator of compromise |
| IR | Incident response |

---

## References and further reading

- Lukas Stefanko, ESET Research — *Silent takeover: New Android malware secretly streams screens* (1 Dec 2026)  
- ESET malware-ioc — `tzrat` IoCs: https://github.com/eset/malware-ioc/tree/master/tzrat  
- This repository: `README.md`, `docs/OPERATOR-GUIDE.md`, `docs/ATTACK-FLOW.md`, `docs/diagrams/`, `docs/V3-CHANGELOG.md`, `docs/ATTACK-mapping.md`, `tzmice.py`, `iocs/tzrat-iocs.json`, `yara/tzrat.yar`, `tools/render_tzrat_diagrams.py`

---

## About the tool (short summary)

**TzMice_pest** is a read-only Python detection kit for TZRat patterns described in ESET’s public research: IoC hashes and C2 domains, ADB self-pair artifacts, Accessibility and device-admin clues, scrcpy/SPAKE/keylog indicators, confidence scoring with risk explanations, Android bugreport IR, Windows/Linux staging traps, Apple open-scope infra checks, MDM fleet ranking and differentials, baselines and device history, HTML/SARIF/STIX/case-ZIP outputs, optional YARA, and IoC refresh. It is designed for authorized defenders, IR teams, MDM operators, and analysts who need a concrete, inspectable pass after reading the public report.

---

## Closing

ESET’s research shows how far financially motivated Android spyware has moved into developer privilege and legitimate-tool abuse. TzMice_pest is a sober response: load public indicators, ask ADB and inventories the questions the research implies, weigh evidence into a score a human can defend, show what changed since the last baseline, and refuse to pretend that every ghost in memory is visible.

If you take one action after reading: capture one authorized Android bugreport, run `trap android --bugreport` with HTML and case ZIP output, and read the assessment. If it is clean, you have a baseline artifact. If it is not, you have a head start that threat-intel slides alone would not have given you.

Stay curious. Stay authorized. Defend the handset with the same seriousness the operators invested in bypassing the cast icon.

---

*Authorized defensive use only. This article does not provide malware, exploits, or attack instructions. Validate on lab fixtures, follow privacy and change process, and preserve forensic evidence before remediation.*
