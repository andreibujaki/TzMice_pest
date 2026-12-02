# TZRat real-life attack flow

Based on ESET Research (*Silent takeover*, Dec 2026). Defensive documentation only.

Palette: AryaNet / Bit & Arya mascot tokens — scarlet `#FF1515`, violet `#280B3F`, orange `#FF7206`, soft `#F497A0`, surfaces `#F7F5F8` / `#EFEAF3`.

Regenerate the JPEGs:

```powershell
pip install pillow
python tools\render_tzrat_diagrams.py
```

---

## Figure 1 — Threat chain

End-to-end intrusion: sideloaded fake Chrome → Accessibility → settings automation → ADB self-pair as `tz-admin@android` → shell UID 2000 / port 5555 → silent scrcpy → C2 at `v3.p9a.xyz` → financial impact.

![TZRat threat chain — how the intrusion works in real life](./diagrams/linkedin-tzrat-diagram-threat-chain.jpg)

---

## Figure 2 — Operator toolkit

What the operator can do after Accessibility and ADB self-pair succeed: shell taps, silent streaming, credential theft, persistence, phishing overlays, sensors/SMS, remote unlock, optional wipe, and financial fraud.

![TZRat operator toolkit after Accessibility and ADB self-pair](./diagrams/linkedin-tzrat-diagram-components.jpg)

---

## Figure 3 — Silent screen stream path

Why MediaProjection / cast-icon checklists fail: TZRat bypasses the normal consent path by self-pairing and running scrcpy as the shell user into a C2 relay, so no cast indicator appears.

![Silent screen stream path — why MediaProjection checklists fail against TZRat](./diagrams/linkedin-tzrat-diagram-silent-stream.jpg)

---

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

| Attack step (see figures) | What to hunt |
|---------------------------|--------------|
| Sideload (Fig. 1 step 1) | APK hashes / Chrome-named drops on PC |
| Accessibility (Fig. 1 step 2) | Enabled services tied to unknown packages |
| Self-pair (Fig. 1 steps 5–6) | `tz-admin@android` in dumpsys / bugreport |
| Privilege (Fig. 1 step 7) | ADB TCP port `5555` |
| Stream (Fig. 1 step 8 / Fig. 3) | scrcpy / `libspake2.so` artifacts |
| C2 (Fig. 1 step 9 / Fig. 2) | Published domains/IPs from ESET IoCs |
