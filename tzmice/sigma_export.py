"""Generate starter Sigma rules from the IoC pack."""

from __future__ import annotations

from pathlib import Path
from typing import List

from .common import KIT_ROOT, load_iocs


def render_rules() -> List[str]:
    iocs = load_iocs()
    domains = iocs.get("network", {}).get("domains", [])
    docs: List[str] = []

    # DNS
    selection_domains = "\n".join(f"            - '*{d}*'" for d in domains)
    docs.append(
        f"""title: TZRat C2 DNS Query
id: tzmice-tzrat-dns
status: experimental
description: DNS query matching ESET TZRat C2 domains (TzMice_pest export)
references:
  - https://github.com/eset/malware-ioc/tree/master/tzrat
logsource:
  category: dns
detection:
    selection:
        query|contains:
{selection_domains}
    condition: selection
falsepositives:
  - Shared infrastructure / sinkhole research
level: high
tags:
  - attack.command_and_control
  - attack.t1437.001
"""
    )

    # Process scrcpy + adb together (weak alone)
    docs.append(
        """title: Suspicious scrcpy Process (TZRat context)
id: tzmice-tzrat-scrcpy
status: experimental
description: scrcpy execution — correlate with TZRat IoCs (paired device, APK, C2)
references:
  - https://github.com/eset/malware-ioc/tree/master/tzrat
logsource:
  category: process_creation
  product: windows
detection:
    selection:
        Image|endswith:
            - '\\scrcpy.exe'
            - '\\adb.exe'
    condition: selection
falsepositives:
  - Android developers
level: medium
tags:
  - attack.command_and_control
  - attack.t1663
"""
    )

    docs.append(
        """title: TZRat-like Chrome APK Download Name
id: tzmice-tzrat-chrome-apk
status: experimental
description: File create/download of chrome.apk outside Play — hunt staging hosts
logsource:
  category: file_event
  product: windows
detection:
    selection:
        TargetFilename|endswith: '\\chrome.apk'
    condition: selection
falsepositives:
  - Legitimate sideload testing
level: medium
tags:
  - attack.defense_evasion
  - attack.t1655.001
"""
    )

    # Network outbound to domains (proxy)
    or_domains = " OR ".join(f'c-uri contains "{d}"' for d in domains[:8])
    docs.append(
        f"""title: TZRat C2 HTTP/S Domain (Proxy)
id: tzmice-tzrat-proxy
status: experimental
description: Proxy/web logs hitting published TZRat admin/C2 domains
logsource:
  category: proxy
detection:
    selection:
        c-uri|contains:
{selection_domains}
    condition: selection
falsepositives:
  - Threat intel enrichment crawlers
level: high
tags:
  - attack.command_and_control
  - attack.t1437.001
"""
    )
    return docs


def export(out_dir: Path) -> List[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for i, doc in enumerate(render_rules(), 1):
        # title line -> filename
        title_line = doc.splitlines()[0]
        slug = title_line.replace("title:", "").strip().lower().replace(" ", "-")
        for ch in '\\/:*?"<>|':
            slug = slug.replace(ch, "-")
        path = out_dir / f"{i:02d}-{slug[:60]}.yml"
        path.write_text(doc, encoding="utf-8")
        written.append(path)
    # also write bundled
    bundle = out_dir / "tzrat-sigma-bundle.yml"
    bundle.write_text("\n---\n".join(render_rules()), encoding="utf-8")
    written.append(bundle)
    return written
