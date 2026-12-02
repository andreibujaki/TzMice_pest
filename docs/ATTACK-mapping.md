# TZRat — MITRE ATT&CK mapping (Mobile) · TzMice_pest v3

Source: ESET TZRat blog, ATT&CK v20.  
Findings emit `mitre` / `tactic` / `technique` from `signal_id` (see `tzmice/attack.py`). HTML reports and case bundles surface the same mapping for investigators.

Visual attack flow (threat chain, toolkit, silent stream): [ATTACK-FLOW.md](./ATTACK-FLOW.md) · JPEGs in [diagrams/](./diagrams/).

## Research techniques (ESET narrative)

| Tactic | ID | Name | Kit signal / notes |
|--------|----|------|-------------------|
| Execution | T1623.001 | Unix Shell | ADB shell / UID 2000 · `process_adb` |
| Privilege Escalation | T1626 | Abuse Elevation Control Mechanism | ADB self-pair, port 5555, SPAKE · `paired_device`, `adb_port`, `filesystem_spake` |
| Privilege Escalation | T1626.001 | Device Administrator Permissions | `device_admin` |
| Defense Evasion | T1541 | Foreground Persistence | `ka_silence.wav` · `filesystem_silence` |
| Defense Evasion | T1516 | Input Injection | `input tap` via shell (narrative) |
| Defense Evasion | T1628.001 | Suppress Application Icon | disguise_* commands (string hunt) |
| Defense Evasion | T1628.002 | User Evasion | cover overlays (narrative) |
| Defense Evasion | T1629.001 | Prevent Application Removal | anti_uninstall_* (string hunt) |
| Defense Evasion | T1655.001 | Masquerading | Chrome APK / `tianzeadmin` · `ioc_hash`, `package`, `apk_string`, `yara` |
| Credential Access | T1417.002 | GUI Input Capture | phishing / lure URL · `lure_url` |
| Collection | T1417.001 | Keylogging | `tz_keylog.db` · `filesystem_keylog` |
| Collection | T1453 | Abuse Accessibility Features | `accessibility` |
| Collection | T1513 | Screen Capture | scrcpy stream (narrative + process) |
| Command and Control | T1437.001 | Web Protocols | C2 domains/DNS · `network_c2`, `dns`, `hosts`, `profile_string` |
| Command and Control | T1663 | Remote Access Software | bundled scrcpy · `process_scrcpy`, `filesystem_scrcpy` |
| Impact | T1662 | Data Destruction | `factory_reset` command (string hunt) |

## v2 `signal_id` → ATT&CK (emitted in JSON/SARIF)

| signal_id | mitre | tactic |
|-----------|-------|--------|
| `ioc_hash` | T1655.001 | Defense Evasion |
| `paired_device` | T1626 | Privilege Escalation |
| `package` | T1655.001 | Defense Evasion |
| `adb_port` | T1626 | Privilege Escalation |
| `accessibility` | T1453 | Collection |
| `device_admin` | T1626.001 | Privilege Escalation |
| `process_scrcpy` / `filesystem_scrcpy` | T1663 | Command and Control |
| `process_adb` | T1623.001 | Execution |
| `filesystem_spake` | T1626 | Privilege Escalation |
| `filesystem_keylog` | T1417.001 | Collection |
| `filesystem_silence` | T1541 | Defense Evasion |
| `network_c2` / `dns` / `hosts` | T1437.001 | Command and Control |
| `apk_string` / `yara` | T1655.001 | Defense Evasion |
| `lure_url` | T1417.002 | Credential Access |
| `vpn_profile` | T1464 | Defense Evasion (Apple open-scope) |
| `dns_override` | T1437.001 | Command and Control |
| `related_hunt` | T1437.001 | Command and Control |

## Example finding shape (v2)

```json
{
  "severity": "Critical",
  "platform": "android",
  "category": "paired_device",
  "title": "Hardcoded paired device name found: tz-admin@android",
  "signal_id": "paired_device",
  "mitre": "T1626",
  "tactic": "Privilege Escalation",
  "technique": "Abuse Elevation Control Mechanism",
  "confidence": "Critical",
  "event_time": "2026-09-26 22:23:44.000"
}
```
