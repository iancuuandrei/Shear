"""Record the KubeCut guided demo in the real web app with a scripted cursor.

usage: python tools/demo/record.py <capture dir> [base url]
Writes frames/*.jpg (the page at 2x, from the Chrome screencast) and timeline.json (frame
times, cursor path, clicks, camera keyframes, captions). tools/demo/compose.py turns it into
the video. Adapted from the demo-video skill (look A, floating window).

Every number in a caption is what the app shows at that moment for acme-prod-eks
(7 steps, 17 paths, 4 changes, 71.4% to 0%, 2 new paths in the PR).
Start the app first: npm run dev:web (or serve packages/web/dist).
"""
import asyncio
import base64
import json
import math
import os
import sys
import time

from playwright.async_api import async_playwright

OUT = sys.argv[1]
BASE = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:5179/"
W, H, DPR = 1440, 900, 2
END = 46.0

CAPTIONS = [
    (0.3, 6.6, "Someone on the internet can become cluster-admin in 7 steps."),
    (7.4, 15.4, "The obvious fix closes nothing. The attacker takes a detour."),
    (16.0, 27.4, "KubeCut's plan: 4 verified changes take exposure from 71.4% to 0%."),
    (27.8, 33.2, "Every fix points at a file and a line, as a script."),
    (33.6, 40.2, "A risky PR opens 2 new paths. The check blocks it."),
    (40.6, 45.8, "All of it is Cypher on Relate, running in your browser."),
]


def ease(u):
    u = max(0.0, min(1.0, u))
    return 4 * u * u * u if u < 0.5 else 1 - pow(-2 * u + 2, 3) / 2


class Rec:
    def __init__(self, page, cdp):
        self.page, self.cdp = page, cdp
        self.t0 = None
        self.frames, self.cursor, self.clicks, self.cams, self.notes = [], [], [], [], []
        self.mx, self.my = 900.0, 520.0
        self.n = 0
        self.on = False

    def now(self):
        return time.time() - self.t0

    async def on_frame(self, ev):
        try:
            await self.cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})
        except Exception:
            pass
        if not self.on:
            return
        t = ev["metadata"]["timestamp"] - self.t0
        name = f"{self.n:05d}.jpg"
        self.n += 1
        with open(os.path.join(OUT, "frames", name), "wb") as f:
            f.write(base64.b64decode(ev["data"]))
        self.frames.append({"t": t, "f": name})

    async def at(self, t):
        d = t - self.now()
        if d > 0:
            await asyncio.sleep(d)
        elif d < -0.25:
            self.notes.append(f"late by {-d:.2f}s at step {t}")

    async def move(self, x, y, dur):
        x0, y0 = self.mx, self.my
        dist = math.hypot(x - x0, y - y0)
        nx, ny = (-(y - y0) / dist, (x - x0) / dist) if dist > 1 else (0, 0)
        bend = min(40.0, dist * 0.07)
        start = self.now()
        while True:
            u = (self.now() - start) / dur
            e = ease(u)
            arc = math.sin(math.pi * e) * bend
            px, py = x0 + (x - x0) * e + nx * arc, y0 + (y - y0) * e + ny * arc
            await self.page.mouse.move(px, py)
            self.cursor.append([round(self.now(), 4), round(px, 2), round(py, 2)])
            if u >= 1:
                break
            await asyncio.sleep(1 / 70)
        self.mx, self.my = x, y

    async def click(self):
        self.clicks.append(round(self.now(), 4))
        await self.page.mouse.down()
        await asyncio.sleep(0.07)
        await self.page.mouse.up()

    async def key(self, k):
        await self.page.keyboard.press(k)

    def cam(self, z, x=None, y=None, dur=1.0):
        self.cams.append({"t": round(self.now(), 4), "z": z, "x": x, "y": y, "dur": dur})

    async def center(self, selector, dx=0.5, dy=0.5):
        b = await self.page.locator(selector).first.bounding_box()
        return b["x"] + b["width"] * dx, b["y"] + b["height"] * dy


async def main():
    os.makedirs(os.path.join(OUT, "frames"), exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="chrome", headless=True, args=["--force-device-scale-factor=2"])
        ctx = await browser.new_context(viewport={"width": W, "height": H}, device_scale_factor=DPR)
        page = await ctx.new_page()
        cdp = await ctx.new_cdp_session(page)
        r = Rec(page, cdp)
        cdp.on("Page.screencastFrame", lambda ev: asyncio.ensure_future(r.on_frame(ev)))

        # Warm the engine once so the recorded load is instant, then start clean.
        await page.goto(BASE + "?theme=dark", wait_until="load")
        await page.wait_for_selector(".status", timeout=60000)
        await page.wait_for_timeout(1500)
        await page.mouse.move(r.mx, r.my)
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92, "maxWidth": W * DPR,
                                                "maxHeight": H * DPR, "everyNthFrame": 1})
        await page.wait_for_timeout(500)
        r.t0 = time.time()
        r.on = True
        await page.mouse.move(r.mx + 1, r.my)
        r.cursor.append([0.0, r.mx, r.my])

        # 1. The hook: the status line and the red path. Then start the guided demo.
        await r.at(0.4)
        x, y = await r.center("header .btn:has-text('Guided demo')")
        await r.move(x, y, 1.4)
        await r.at(2.0)
        await r.click()
        await r.at(2.6)
        r.cam(1.28, 640, 520, 1.1)
        x, y = await r.center("g.g-node[aria-label='ClusterAdmin cluster-admin']", 0.3, 0.5)
        await r.move(x, y + 40, 1.4)

        # 2. The obvious fix, and the detour Relate reveals.
        await r.at(7.0)
        await r.key("ArrowRight")
        r.cam(1.0, dur=0.8)
        await r.at(9.6)
        r.cam(1.3, 520, 600, 1.0)
        try:
            x, y = await r.center("g.g-node[aria-label='Secret gateway-legacy-token']")
            await r.move(x, y + 6, 1.2)
        except Exception as e:  # noqa: BLE001
            r.notes.append(f"detour node not found: {e}")
        await r.at(12.6)
        x, y = await r.center(".callout .btn:has-text('Show the detour')")
        await r.move(x, y, 1.0)

        # 3. The plan: four changes, exposure falls, grade F to A.
        await r.at(15.8)
        await r.move(1100, 500, 0.8)
        await r.key("ArrowRight")
        r.cam(1.0, dur=0.8)
        await r.at(17.2)
        r.cam(1.32, 1120, 300, 1.2)
        x, y = await r.center(".panel .section-title:has-text('Fix plan')", 0.5, 0.5)
        await r.move(x + 120, y + 60, 1.2)
        await r.at(27.6)
        r.cam(1.0, dur=0.8)

        # 4. The fix plan page and its script.
        await r.key("ArrowRight")
        await r.at(29.0)
        await r.move(720, 420, 1.0)

        # 5. The PR check.
        await r.at(33.4)
        await r.key("ArrowRight")
        await r.at(35.6)
        r.cam(1.3, 720, 360, 1.0)
        try:
            x, y = await r.center(".verdict-title")
            await r.move(x - 40, y + 18, 1.0)
        except Exception as e:  # noqa: BLE001
            r.notes.append(f"verdict not found: {e}")

        # 6. The Cypher behind it.
        await r.at(40.4)
        r.cam(1.0, dur=0.8)
        await r.key("ArrowRight")
        await r.at(42.2)
        try:
            x, y = await r.center(".result-head .timing")
            await r.move(x, y + 14, 1.0)
        except Exception as e:  # noqa: BLE001
            r.notes.append(f"timing not found: {e}")
        await r.at(END + 0.3)
        r.on = False
        await cdp.send("Page.stopScreencast")
        await browser.close()

    json.dump({"end": END, "page": [W, H], "dpr": DPR, "frames": r.frames, "cursor": r.cursor,
               "clicks": r.clicks, "cams": r.cams, "captions": CAPTIONS, "notes": r.notes},
              open(os.path.join(OUT, "timeline.json"), "w"))
    n = len(r.frames)
    print(f"frames={n} avg_fps={n / END:.1f} notes={r.notes}")


asyncio.run(main())
