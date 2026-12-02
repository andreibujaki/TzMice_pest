# TZRat real-life attack flow

Based on ESET Research (*Silent takeover*, Dec 2026). Defensive documentation only.

## Diagrams (JPEG)

Palette: AryaNet / Bit & Arya mascot tokens — scarlet `#FF1515`, violet `#280B3F`, orange `#FF7206`, soft `#F497A0`, surfaces `#F7F5F8` / `#EFEAF3`.

Regenerate:

```powershell
pip install pillow
python tools\render_tzrat_diagrams.py
```

| File | Meaning |
|------|---------|
| `linkedin-tzrat-diagram-threat-chain.jpg` | End-to-end intrusion steps |
| `linkedin-tzrat-diagram-components.jpg` | Operator toolkit after compromise |
| `linkedin-tzrat-diagram-silent-stream.jpg` | Why the cast icon never appears |

## Threat chain (Mermaid)

```mermaid
flowchart TD
  A[Fake Chrome APK sideloaded] --> B[User enables Accessibility]
  B --> C[Fake Chrome / update overlay]
  C --> D[Automate Developer options]
  D --> E[Wireless debugging + pairing code scrape]
  E --> F[ADB self-pair via SPAKE2 / libspake2.so]
  F --> G[Trusted peer: tz-admin@android]
  G --> H[Shell UID 2000 + ADB port 5555]
  H --> I[scrcpy stream without cast icon]
  H --> J[Websocket C2 v3.p9a.xyz]
  I --> J
  J --> K[Keylog / phishing / remote unlock / SMS]
  J --> L[Optional factory wipe]
```

## Silent stream bypass (Mermaid)

```mermaid
flowchart LR
  subgraph Normal["Normal Android path"]
    MP[MediaProjection API] --> Consent[User consent dialog]
    Consent --> Icon[Cast / recording indicator]
  end

  subgraph TZRat["TZRat bypass"]
    A11y[Accessibility automation] --> Pair[ADB self-pair]
    Pair --> Shell[Shell user UID 2000]
    Shell --> Scrcpy[scrcpy server]
    Scrcpy --> C2[Relay to operator C2]
  end

  Normal -.->|bypassed| TZRat
```

## Real-life victim journey

1. Victim installs a Chrome-looking APK outside Play.  
2. Accessibility is granted (required social engineering step).  
3. Under a fake loading/update screen, settings are changed.  
4. The phone pairs to itself as `tz-admin@android`.  
5. Operator receives a live screen feed and remote control.  
6. Banking / crypto sessions, OTPs, and lock-screen secrets can be stolen.  
7. Uninstall is obstructed via device admin + Accessibility clicks.

## Defender touchpoints (TzMice_pest)

| Attack step | What to hunt |
|-------------|--------------|
| Sideload | APK hashes / Chrome-named drops on PC |
| Accessibility | Enabled services tied to unknown packages |
| Self-pair | `tz-admin@android` in dumpsys / bugreport |
| Privilege | ADB TCP port `5555` |
| Stream | scrcpy / `libspake2.so` artifacts |
| C2 | Published domains/IPs from ESET IoCs |
