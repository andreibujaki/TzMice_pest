"""ATT&CK Mobile mappings for TzMice finding signals."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

# signal_id -> (technique_id, tactic, technique_name)
ATTACK: Dict[str, Tuple[str, str, str]] = {
    "ioc_hash": ("T1655.001", "Defense Evasion", "Masquerading: Match Legitimate Name or Location"),
    "paired_device": ("T1626", "Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "package": ("T1655.001", "Defense Evasion", "Masquerading"),
    "adb_port": ("T1626", "Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "accessibility": ("T1453", "Collection", "Abuse Accessibility Features"),
    "device_admin": ("T1626.001", "Privilege Escalation", "Device Administrator Permissions"),
    "process_scrcpy": ("T1663", "Command and Control", "Remote Access Software"),
    "process_adb": ("T1623.001", "Execution", "Unix Shell"),
    "filesystem_spake": ("T1626", "Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "filesystem_keylog": ("T1417.001", "Collection", "Keylogging"),
    "filesystem_silence": ("T1541", "Defense Evasion", "Foreground Persistence"),
    "filesystem_scrcpy": ("T1663", "Command and Control", "Remote Access Software"),
    "network_c2": ("T1437.001", "Command and Control", "Web Protocols"),
    "dns": ("T1437.001", "Command and Control", "Web Protocols"),
    "hosts": ("T1437.001", "Command and Control", "Web Protocols"),
    "apk_string": ("T1655.001", "Defense Evasion", "Masquerading"),
    "file_string": ("T1437.001", "Command and Control", "Web Protocols"),
    "profile_string": ("T1437.001", "Command and Control", "Web Protocols"),
    "vpn_profile": ("T1464", "Defense Evasion", "Hide Network Activity"),  # mobile-adjacent
    "dns_override": ("T1437.001", "Command and Control", "Web Protocols"),
    "lure_url": ("T1417.002", "Credential Access", "GUI Input Capture"),
    "related_hunt": ("T1437.001", "Command and Control", "Web Protocols"),
    "yara": ("T1655.001", "Defense Evasion", "Masquerading"),
    "timeline": ("T1453", "Collection", "Abuse Accessibility Features"),
}


def lookup(signal_id: str) -> Optional[Dict[str, str]]:
    row = ATTACK.get(signal_id)
    if not row:
        return None
    tid, tactic, name = row
    return {"mitre": tid, "tactic": tactic, "technique": name}
