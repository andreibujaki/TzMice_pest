#!/usr/bin/env python3
"""Render TZRat real-life attack diagrams (JPEG, no Mermaid runtime required)."""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[1] / "docs" / "diagrams"

# AryaNet / Bit & Arya mascot sheet tokens (D:\Marcsel\Mascot beaver-mascot-bible.md)
def _hex(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


SCARLET = _hex("#FF1515")       # --mn-primary
PRIMARY_DARK = _hex("#CF1135")  # polo shade
VIOLET = _hex("#280B3F")        # --mn-ink
DEEP_INK = _hex("#1A0729")
ORANGE = _hex("#FF7206")        # --mn-accent
SOFT = _hex("#F497A0")          # --mn-accent-soft
SURFACE = _hex("#F7F5F8")
SURFACE2 = _hex("#EFEAF3")
TEXT = _hex("#1F1F1F")
MUTED_HEX = _hex("#5C5666")
WHITE = _hex("#FFFFFF")

BG = SURFACE
INK = TEXT
MUTED = MUTED_HEX
LINE = VIOLET
ATTACK = SCARLET          # attacker / impact
TOOLKIT = ORANGE          # on-device automation
VICTIM = SOFT             # victim-visible UI (no teal/cyan)
C2 = VIOLET               # C2 / silent stream
CARD = WHITE
BORDER = DEEP_INK


def font(size: int, bold: bool = False):
    candidates = [
        "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
    ]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def text_size(draw, text, fnt):
    box = draw.textbbox((0, 0), text, font=fnt)
    return box[2] - box[0], box[3] - box[1]


def wrap(draw, text, fnt, max_w):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if text_size(draw, trial, fnt)[0] <= max_w:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [text]


def rounded(draw, xy, fill, outline, radius=14, width=2):
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)


def node(draw, x, y, w, h, title, subtitle, accent, title_f, sub_f):
    fill = tuple(int(CARD[i] * 0.92 + accent[i] * 0.08) for i in range(3))
    rounded(draw, (x, y, x + w, y + h), fill=fill, outline=BORDER, radius=14, width=2)
    draw.rectangle((x, y, x + 8, y + h), fill=accent)
    pad = 18
    max_w = w - pad * 2 - 4
    ty = y + 14
    for line in wrap(draw, title, title_f, max_w):
        draw.text((x + pad, ty), line, font=title_f, fill=INK)
        ty += text_size(draw, line, title_f)[1] + 2
    if subtitle:
        for line in wrap(draw, subtitle, sub_f, max_w):
            draw.text((x + pad, ty + 4), line, font=sub_f, fill=MUTED)
            ty += text_size(draw, line, sub_f)[1] + 2
    return x, y, w, h


def arrow(draw, x1, y1, x2, y2, color=LINE, width=3):
    draw.line((x1, y1, x2, y2), fill=color, width=width)
    ang = math.atan2(y2 - y1, x2 - x1)
    size = 12
    left = (x2 - size * math.cos(ang - 0.45), y2 - size * math.sin(ang - 0.45))
    right = (x2 - size * math.cos(ang + 0.45), y2 - size * math.sin(ang + 0.45))
    draw.polygon([(x2, y2), left, right], fill=color)


def title_block(draw, text, sub, w, title_f, sub_f):
    draw.text((40, 28), text, font=title_f, fill=VIOLET)
    draw.text((40, 72), sub, font=sub_f, fill=MUTED)
    draw.line((40, 104, w - 40, 104), fill=SURFACE2, width=3)


def save(img: Image.Image, name: str):
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    img.convert("RGB").save(path, "JPEG", quality=92, optimize=True)
    print(f"wrote {path} ({path.stat().st_size} bytes)")


def render_threat_chain():
    """Vertical real-life intrusion path."""
    W, H = 1100, 1680
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    tf, sf, hf, hs = font(24, True), font(17), font(34, True), font(18)
    title_block(
        d,
        "TZRat threat chain",
        "How the intrusion works in real life (based on ESET public research)",
        W,
        hf,
        hs,
    )

    steps = [
        ("1  Delivery", "Sideloaded fake Chrome APK (not Google Play)", ATTACK),
        ("2  Social engineering", "User enables Accessibility Services", ATTACK),
        ("3  Cover overlay", "Fake Chrome loading / update screen while setup runs", TOOLKIT),
        ("4  Settings automation", "Unlock Developer options; enable wireless debugging", TOOLKIT),
        ("5  ADB self-pairing", "Scrapes 6-digit code; SPAKE2 via libspake2.so on loopback", ATTACK),
        ("6  Trusted peer appears", "Paired device: tz-admin@android", ATTACK),
        ("7  Privilege channel", "Shell UID 2000; port 5555; silent WRITE_SECURE_SETTINGS", ATTACK),
        ("8  Silent screen stream", "scrcpy as shell user — no cast icon / MediaProjection UI", C2),
        ("9  Operator C2", "Register to v3.p9a.xyz; websocket commands (100+)", C2),
        ("10 Impact", "Keylog, phishing overlays, remote unlock, SMS, possible wipe", ATTACK),
    ]

    y = 130
    boxes = []
    for title, sub, accent in steps:
        box = node(d, 120, y, 860, 110, title, sub, accent, tf, sf)
        boxes.append(box)
        y += 145

    for i in range(len(boxes) - 1):
        ax, ay, aw, ah = boxes[i]
        bx, by, bw, bh = boxes[i + 1]
        arrow(d, ax + aw // 2, ay + ah, bx + bw // 2, by, color=LINE)

    d.text(
        (40, H - 48),
        "Scarlet = attacker / impact   Orange = on-device automation   Violet = C2 / silent stream   (AryaNet palette)",
        font=sf,
        fill=MUTED,
    )
    save(img, "linkedin-tzrat-diagram-threat-chain.jpg")


def render_components():
    """What the operator gains after compromise."""
    W, H = 1600, 980
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    tf, sf, hf, hs = font(22, True), font(16), font(34, True), font(18)
    title_block(
        d,
        "TZRat operator toolkit",
        "Capabilities after Accessibility + ADB self-pair (ESET narrative)",
        W,
        hf,
        hs,
    )

    boxes = {}
    y0 = 140
    boxes["apk"] = node(d, 40, y0, 280, 96, "Fake Chrome APK", "sideload / lure", ATTACK, tf, sf)
    boxes["a11y"] = node(d, 380, y0, 300, 96, "Accessibility Service", "taps + read screen text", TOOLKIT, tf, sf)
    boxes["adb"] = node(d, 740, y0, 320, 96, "ADB self-pair", "tz-admin@android + SPAKE2", ATTACK, tf, sf)
    boxes["c2"] = node(d, 1120, y0, 420, 96, "C2 websocket", "v3.p9a.xyz registration", C2, tf, sf)

    y1 = 340
    boxes["shell"] = node(d, 80, y1, 280, 96, "Shell UID 2000", "adb_local_shell / input tap", ATTACK, tf, sf)
    boxes["scrcpy"] = node(d, 420, y1, 300, 96, "scrcpy stream", "no cast icon / consent UI", C2, tf, sf)
    boxes["key"] = node(d, 780, y1, 300, 96, "Credential theft", "tz_keylog.db + PIN/pattern", ATTACK, tf, sf)
    boxes["persist"] = node(d, 1140, y1, 380, 96, "Persistence", "device admin + anti-uninstall + silent WAV", TOOLKIT, tf, sf)

    y2 = 560
    boxes["phish"] = node(d, 120, y2, 300, 96, "Phishing overlays", "fake login / cover screens", ATTACK, tf, sf)
    boxes["sensors"] = node(d, 480, y2, 320, 96, "Sensors & messaging", "cam / mic / GPS / SMS", TOOLKIT, tf, sf)
    boxes["unlock"] = node(d, 860, y2, 300, 96, "Remote unlock", "replay stolen PIN/pattern", ATTACK, tf, sf)
    boxes["wipe"] = node(d, 1220, y2, 300, 96, "Destructive option", "factory_reset command", ATTACK, tf, sf)

    y3 = 760
    boxes["money"] = node(d, 520, y3, 560, 96, "Financial fraud outcome", "session hijack / OTP / banking abuse", ATTACK, tf, sf)

    def link(a, b, color=LINE, from_side="right", to_side="left"):
        ax, ay, aw, ah = boxes[a]
        bx, by, bw, bh = boxes[b]
        if from_side == "right":
            x1, y1 = ax + aw, ay + ah // 2
        elif from_side == "bottom":
            x1, y1 = ax + aw // 2, ay + ah
        else:
            x1, y1 = ax + aw // 2, ay
        if to_side == "left":
            x2, y2 = bx, by + bh // 2
        elif to_side == "top":
            x2, y2 = bx + bw // 2, by
        else:
            x2, y2 = bx + bw // 2, by + bh
        arrow(d, x1, y1, x2, y2, color=color)

    link("apk", "a11y", ATTACK)
    link("a11y", "adb", TOOLKIT)
    link("adb", "c2", C2)
    link("adb", "shell", ATTACK, "bottom", "top")
    link("adb", "scrcpy", C2, "bottom", "top")
    link("a11y", "key", ATTACK, "bottom", "top")
    link("adb", "persist", TOOLKIT, "bottom", "top")
    link("key", "phish", ATTACK, "bottom", "top")
    link("shell", "sensors", TOOLKIT, "bottom", "top")
    link("key", "unlock", ATTACK, "bottom", "top")
    link("c2", "wipe", ATTACK, "bottom", "top")
    link("phish", "money", ATTACK, "bottom", "top")
    link("unlock", "money", ATTACK, "bottom", "top")
    link("sensors", "money", TOOLKIT, "bottom", "top")

    d.text(
        (40, 920),
        "Scarlet = attack / impact   Orange = on-device features   Violet = silent stream / C2   (AryaNet palette)",
        font=sf,
        fill=MUTED,
    )
    save(img, "linkedin-tzrat-diagram-components.jpg")


def render_silent_stream():
    """Focus diagram: why the cast icon never appears."""
    W, H = 1500, 900
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    tf, sf, hf, hs = font(22, True), font(16), font(34, True), font(18)
    title_block(
        d,
        "Silent screen stream path",
        "Why MediaProjection checklists fail against TZRat",
        W,
        hf,
        hs,
    )

    boxes = {}
    boxes["user"] = node(d, 40, 160, 260, 100, "Victim phone UI", "user sees fake Chrome overlay", VICTIM, tf, sf)
    boxes["a11y"] = node(d, 380, 160, 280, 100, "Accessibility automation", "reads pairing code from screen", TOOLKIT, tf, sf)
    boxes["pair"] = node(d, 740, 160, 300, 100, "Self-pair over loopback", "phone acts as its own PC", ATTACK, tf, sf)
    boxes["trust"] = node(d, 1120, 160, 320, 100, "Trusted ADB session", "tz-admin@android + UID 2000", ATTACK, tf, sf)

    boxes["normal"] = node(
        d, 80, 420, 520, 120, "Normal Android path (blocked for abuse)", "MediaProjection → consent dialog → cast icon", VICTIM, tf, sf
    )
    boxes["bypass"] = node(
        d, 700, 420, 720, 120, "TZRat bypass path", "scrcpy launched as shell user → local socket → C2 relay", C2, tf, sf
    )

    boxes["op"] = node(d, 500, 680, 500, 100, "Operator watches live screen", "no cast indicator on status bar", ATTACK, tf, sf)

    def link(a, b, color=LINE, from_side="right", to_side="left"):
        ax, ay, aw, ah = boxes[a]
        bx, by, bw, bh = boxes[b]
        if from_side == "right":
            x1, y1 = ax + aw, ay + ah // 2
        elif from_side == "bottom":
            x1, y1 = ax + aw // 2, ay + ah
        else:
            x1, y1 = ax + aw // 2, ay
        if to_side == "left":
            x2, y2 = bx, by + bh // 2
        elif to_side == "top":
            x2, y2 = bx + bw // 2, by
        else:
            x2, y2 = bx + bw // 2, by + bh
        arrow(d, x1, y1, x2, y2, color=color)

    link("user", "a11y", VICTIM)
    link("a11y", "pair", TOOLKIT)
    link("pair", "trust", ATTACK)
    link("trust", "bypass", C2, "bottom", "top")
    # X mark style note on normal path
    ax, ay, aw, ah = boxes["normal"]
    d.line((ax + 20, ay + 20, ax + aw - 20, ay + ah - 20), fill=ATTACK, width=4)
    d.line((ax + aw - 20, ay + 20, ax + 20, ay + ah - 20), fill=ATTACK, width=4)
    link("bypass", "op", ATTACK, "bottom", "top")

    d.text(
        (40, 840),
        "Soft pink = victim-visible UI   Orange = automation   Violet = silent stream   Scarlet X = bypassed control   (AryaNet palette)",
        font=sf,
        fill=MUTED,
    )
    save(img, "linkedin-tzrat-diagram-silent-stream.jpg")


def main():
    render_threat_chain()
    render_components()
    render_silent_stream()


if __name__ == "__main__":
    main()
