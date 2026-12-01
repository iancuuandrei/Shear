"""Compose the raw capture into the KubeCut demo video: the app inside a window on a warm
obsidian background, a camera that zooms into each beat, a large cursor, captions, a corner
label and an end card. Adapted from the demo-video skill (look A).

usage: python tools/demo/compose.py <capture dir> <out.mp4> [--preview] [--no-captions]
Environment: FFMPEG (path to ffmpeg), FIGTREE_TTF (Figtree, SIL OFL 1.1; see Figtree-OFL.txt),
CRF (default 16), PRESET (default slow), LABEL for the corner label.
"""
import json
import os
import subprocess
import sys

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

SRC, DST = sys.argv[1], sys.argv[2]
PREVIEW = "--preview" in sys.argv
CAPTIONS_ON = "--no-captions" not in sys.argv
# Figtree (SIL OFL 1.1), the site's interface font. Not in git: download it once, see README.md.
FONT = os.environ.get("FIGTREE_TTF", os.path.join(os.path.dirname(os.path.abspath(__file__)), "Figtree.ttf"))
FFMPEG = os.environ.get("FFMPEG", "ffmpeg")
END_CARD = 3.0

OW, OH, FPS = 1920, 1080, 60
WIN_X, WIN_Y, WIN_W, BAR, CON_H = 240, 50, 1440, 40, 900
RADIUS = 14
TITLE = "KubeCut web workbench"
SI_LABEL = os.environ.get("LABEL", "Screen recording of the KubeCut web app")

tl = json.load(open(os.path.join(SRC, "timeline.json")))
END = tl["end"]
PAGE_W = tl["page"][0]
S0 = WIN_W / PAGE_W


def font(size, weight=600):
    f = ImageFont.truetype(FONT, size)
    try:
        f.set_variation_by_axes([weight])
    except Exception:
        pass
    return f


def ease(u):
    u = max(0.0, min(1.0, u))
    return 4 * u * u * u if u < 0.5 else 1 - pow(-2 * u + 2, 3) / 2


# ---------- static scene, drawn once at 2x ----------
def build_scene():
    k = 2
    w, h = OW * k, OH * k
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    d = np.clip((xx / w) * 0.62 + (yy / h) * 0.38, 0, 1)[..., None]
    c0, c1, c2 = (np.array(c, np.float32) for c in ((44, 46, 52), (27, 28, 32), (15, 16, 18)))
    g = np.where(d < 0.5, c0 + (c1 - c0) * (d / 0.5), c1 + (c2 - c1) * ((d - 0.5) / 0.5))
    glow = np.exp(-(((xx - 0.08 * w) / (0.5 * w)) ** 2 + ((yy - 0.02 * h) / (0.6 * h)) ** 2))[..., None]
    g = np.clip(g + glow * 10, 0, 255).astype(np.uint8)
    img = Image.fromarray(g, "RGB")
    global PLAIN
    PLAIN = cv2.resize(cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR), (OW, OH), interpolation=cv2.INTER_AREA)

    box = [WIN_X * k, WIN_Y * k, (WIN_X + WIN_W) * k, (WIN_Y + BAR + CON_H) * k]
    sh = Image.new("L", (w, h), 0)
    ImageDraw.Draw(sh).rounded_rectangle([box[0], box[1] + 26 * k, box[2], box[3] + 26 * k], RADIUS * k, fill=150)
    sh = sh.filter(ImageFilter.GaussianBlur(34 * k))
    img.paste(Image.new("RGB", (w, h), (0, 0, 0)), (0, 0), sh)

    d2 = ImageDraw.Draw(img)
    d2.rounded_rectangle(box, RADIUS * k, fill=(29, 31, 35), outline=(51, 54, 62), width=k)
    d2.line([box[0], (WIN_Y + BAR) * k - 1, box[2], (WIN_Y + BAR) * k - 1], fill=(36, 39, 45), width=k)
    cy = (WIN_Y + BAR / 2) * k
    for i, col in enumerate(((92, 96, 106), (92, 96, 106), (92, 96, 106))):
        cx = (WIN_X + 22 + i * 20) * k
        d2.ellipse([cx - 6.5 * k, cy - 6.5 * k, cx + 6.5 * k, cy + 6.5 * k], fill=col)
    f = font(15 * k, 500)
    tw = d2.textlength(TITLE, font=f)
    d2.text(((WIN_X + WIN_W / 2) * k - tw / 2, cy), TITLE, font=f, fill=(130, 134, 146), anchor="lm")

    m = Image.new("L", (w, h), 0)
    dm = ImageDraw.Draw(m)
    dm.rounded_rectangle(box, RADIUS * k, fill=255)
    dm.rectangle([0, 0, w, (WIN_Y + BAR) * k - 1], fill=0)
    bg2 = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
    m2 = np.array(m)
    return ({1: cv2.resize(bg2, (OW, OH), interpolation=cv2.INTER_AREA), 2: bg2},
            {1: cv2.resize(m2, (OW, OH), interpolation=cv2.INTER_AREA), 2: m2})


def build_cursor(hpx=320):
    pts = [(0, 0), (0, 0.82), (0.19, 0.645), (0.325, 0.96), (0.45, 0.905), (0.315, 0.6), (0.565, 0.6)]
    pad = hpx * 0.14
    size = int(hpx + pad * 2)
    P = [(pad + x * hpx, pad + y * hpx) for x, y in pts]
    sh = Image.new("L", (size, size), 0)
    ImageDraw.Draw(sh).polygon([(x + hpx * 0.015, y + hpx * 0.05) for x, y in P], fill=120)
    sh = sh.filter(ImageFilter.GaussianBlur(hpx * 0.045))
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(Image.new("RGBA", (size, size), (0, 0, 0, 255)), (0, 0), sh)
    d = ImageDraw.Draw(img)
    d.polygon(P, fill=(255, 255, 255, 255))
    d.line(P + [P[0]], fill=(255, 255, 255, 255), width=int(hpx * 0.085), joint="curve")
    d.polygon(P, fill=(12, 12, 14, 255))
    return np.array(img), pad / size, hpx / size  # rgba, tip offset as a share, arrow height as a share


def build_caption(text):
    f = font(33, 600)
    tmp = ImageDraw.Draw(Image.new("L", (10, 10)))
    tw = int(tmp.textlength(text, font=f))
    padx, hh = 26, 56
    img = Image.new("RGBA", (tw + padx * 2, hh), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, tw + padx * 2 - 1, hh - 1], 16, fill=(244, 244, 240, 240))
    d.text((padx, hh / 2 - 1), text, font=f, fill=(17, 18, 20, 255), anchor="lm")
    return np.array(img)


def build_label():
    f = font(15, 500)
    tmp = ImageDraw.Draw(Image.new("L", (10, 10)))
    tw = int(tmp.textlength(SI_LABEL, font=f))
    img = Image.new("RGBA", (tw + 20, 26), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, tw + 19, 25], 8, fill=(0, 0, 0, 120))
    d.text((10, 12), SI_LABEL, font=f, fill=(255, 255, 255, 235), anchor="lm")
    return np.array(img)


def build_end_card(bg_frame):
    """Product name, one sentence, the address: held for the last seconds (skill rule 4)."""
    img = Image.fromarray(cv2.cvtColor(bg_frame, cv2.COLOR_BGR2RGB))
    d = ImageDraw.Draw(img)
    cx, cy = OW / 2, OH / 2
    # The split-cube monogram from scripts/generate-visuals.mjs, scaled from its 60x60 box.
    k, ox, oy = 2.0, cx - 205, cy - 112
    P = lambda pts, dx=0, dy=0: [(ox + (x + dx) * k, oy + (y + dy) * k) for x, y in pts]
    ink, acc = (244, 244, 240), (79, 139, 255)
    d.polygon(P([(28, 4), (5, 17), (5, 45), (28, 58), (46, 48), (46, 35), (28, 45), (14, 37), (14, 22), (28, 14)]), fill=ink)
    d.polygon(P([(28, 7.5), (48.5, 19.5), (48.5, 35.5), (28, 23.5)], 5.5, -3.5), fill=acc)
    d.polygon(P([(28, 7.5), (48.5, 19.5), (39, 25), (18.5, 13)], 5.5, -3.5), fill=(56, 99, 186))
    d.text((ox + 128, oy + 60), "KubeCut", font=font(92, 700), fill=ink, anchor="lm")
    d.text((cx, cy + 40), "Kubernetes and AWS IAM attack paths, cut to zero.", font=font(38, 500), fill=(181, 184, 193), anchor="mm")
    d.text((cx, cy + 100), "iancuuandrei.github.io/kubecut", font=font(30, 500), fill=(130, 134, 146), anchor="mm")
    d.text((cx, cy + 150), "Relate by Neo4j, running as WebAssembly in your browser", font=font(24, 500), fill=(92, 96, 106), anchor="mm")
    return cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)


def blend(dst, rgba, x, y, alpha=1.0):
    """Alpha-blend an RGBA (RGB order) sprite onto a BGR frame at integer x, y."""
    h, w = rgba.shape[:2]
    x0, y0, x1, y1 = max(x, 0), max(y, 0), min(x + w, dst.shape[1]), min(y + h, dst.shape[0])
    if x1 <= x0 or y1 <= y0:
        return
    s = rgba[y0 - y:y1 - y, x0 - x:x1 - x]
    a = (s[..., 3:4].astype(np.float32) / 255.0) * alpha
    roi = dst[y0:y1, x0:x1].astype(np.float32)
    dst[y0:y1, x0:x1] = (roi + (s[..., 2::-1].astype(np.float32) - roi) * a).astype(np.uint8)


# ---------- camera ----------
def scene_xy(px, py):
    return WIN_X + px * S0, WIN_Y + BAR + py * S0


segs = []


def cam_at(t):
    z, cx, cy = 1.0, OW / 2, OH / 2
    for s in segs:
        if t < s["t"]:
            break
        e = ease((t - s["t"]) / s["dur"])
        z0, x0, y0 = s["from"]
        z1, x1, y1 = s["to"]
        z, cx, cy = z0 + (z1 - z0) * e, x0 + (x1 - x0) * e, y0 + (y1 - y0) * e
    return z, cx, cy


for kf in tl["cams"]:
    start = cam_at(kf["t"])
    if kf["x"] is None:
        to = (kf["z"], OW / 2, OH / 2)
    else:
        sx, sy = scene_xy(kf["x"], kf["y"])
        hx, hy = OW / 2 / kf["z"], OH / 2 / kf["z"]
        to = (kf["z"], min(max(sx, hx), OW - hx), min(max(sy, hy), OH - hy))
    segs.append({"t": kf["t"], "dur": kf["dur"], "from": start, "to": to})

cur = np.array(tl["cursor"], np.float64)


def cursor_at(t):
    return float(np.interp(t, cur[:, 0], cur[:, 1])), float(np.interp(t, cur[:, 0], cur[:, 2]))


def click_scale(t):
    s = 1.0
    for c in tl["clicks"]:
        u = (t - c + 0.05) / 0.28
        if 0 <= u <= 1:
            s = min(s, 1 - 0.2 * np.sin(np.pi * u))
    return s


# ---------- render ----------
bg, mask = build_scene()
cur_img, tip, arrow_share = build_cursor()
caps = [(a, b, build_caption(txt)) for a, b, txt in tl["captions"]] if CAPTIONS_ON else []
label = build_label()
frames = tl["frames"]
step = 6 if PREVIEW else 1
size = "960x540" if PREVIEW else f"{OW}x{OH}"
cmd = [FFMPEG, "-v", "error", "-y", "-f", "rawvideo", "-pix_fmt", "bgr24", "-s", f"{OW}x{OH}",
       "-r", str(FPS // step), "-i", "-", "-an", "-c:v", "libx264", "-preset", os.environ.get("PRESET", "slow"),
       "-crf", "23" if PREVIEW else os.environ.get("CRF", "16"), "-pix_fmt", "yuv420p", "-s", size, "-movflags", "+faststart",
       "-metadata", "title=KubeCut: guided demo",
       "-metadata", "comment=Screen recording of the KubeCut web app (Relate by Neo4j as WebAssembly). "
                    "Scripted cursor, camera zoom and captions added in tools/demo/compose.py.",
       DST]
ff = subprocess.Popen(cmd, stdin=subprocess.PIPE)

fi, raw_full, raw_half = -1, None, None
total = int(round(END * FPS))
end_card = build_end_card(PLAIN)
for n in range(0, total + int(END_CARD * FPS), step):
    if n >= total:
        t = (n - total) / FPS
        a = min(1.0, t / 0.45)
        frame = (last.astype(np.float32) * (1 - a) + end_card.astype(np.float32) * a).astype(np.uint8)
        ff.stdin.write(frame.tobytes())
        continue
    t = n / FPS
    j = fi
    while j + 1 < len(frames) and frames[j + 1]["t"] <= t:
        j += 1
    j = max(j, 0)
    if j != fi:
        fi = j
        raw_full = cv2.imread(os.path.join(SRC, "frames", frames[fi]["f"]))
        raw_half = None
    z, cx, cy = cam_at(t)
    tx, ty = OW / 2 - cx * z, OH / 2 - cy * z
    k = 1 if z < 1.12 else 2
    M = np.float32([[z / k, 0, tx], [0, z / k, ty]])
    out = cv2.warpAffine(bg[k], M, (OW, OH), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
    m = cv2.warpAffine(mask[k], M, (OW, OH), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT)
    s = z * WIN_W / raw_full.shape[1]
    if s < 0.62:
        if raw_half is None:
            raw_half = cv2.resize(raw_full, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA)
        src, sc = raw_half, s * 2
    else:
        src, sc = raw_full, s
    Mc = np.float32([[sc, 0, tx + WIN_X * z], [0, sc, ty + (WIN_Y + BAR) * z]])
    flag = cv2.INTER_LINEAR if abs(sc - 1) > 0.002 else cv2.INTER_NEAREST
    con = cv2.warpAffine(src, Mc, (OW, OH), flags=flag, borderMode=cv2.BORDER_REPLICATE)
    ys, xs = np.where(m.any(axis=1))[0], np.where(m.any(axis=0))[0]
    if len(ys) and len(xs):
        y0, y1, x0, x1 = ys[0], ys[-1] + 1, xs[0], xs[-1] + 1
        a = m[y0:y1, x0:x1, None].astype(np.float32) / 255.0
        roi = out[y0:y1, x0:x1].astype(np.float32)
        out[y0:y1, x0:x1] = (roi + (con[y0:y1, x0:x1].astype(np.float32) - roi) * a).astype(np.uint8)

    px, py = cursor_at(t)
    sx, sy = scene_xy(px, py)
    ox, oy = sx * z + tx, sy * z + ty
    arrow_h = 31 * z * click_scale(t)
    side = max(8, int(round(arrow_h / arrow_share)))
    spr = cv2.resize(cur_img, (side, side), interpolation=cv2.INTER_AREA)
    blend(out, spr, int(round(ox - tip * side)), int(round(oy - tip * side)))

    for a0, a1, im in caps:
        if a0 <= t <= a1:
            al = min(1.0, (t - a0) / 0.22, (a1 - t) / 0.22)
            rise = int(round((1 - ease(min(1.0, (t - a0) / 0.3))) * 10))
            blend(out, im, (OW - im.shape[1]) // 2, OH - 14 - im.shape[0] + rise, al)
    blend(out, label, OW - label.shape[1] - 14, 12)
    last = out
    ff.stdin.write(out.tobytes())
ff.stdin.close()
ff.wait()
print("wrote", DST)
