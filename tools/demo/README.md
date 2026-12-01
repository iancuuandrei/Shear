# Demo video tooling

Records the real web app with a scripted cursor, then composes a 1920x1080, 60 fps video: the app in a window on a warm obsidian background, a camera that zooms into each beat, captions and an end card. Adapted from the demo-video skill's "floating window" look. The script it follows is in [docs/demo-script.md](../../docs/demo-script.md), part A.

Needs Python 3 with `playwright`, `opencv-python-headless`, `numpy`, `pillow`, Chrome, and `ffmpeg`. The Figtree font (SIL OFL 1.1, licence in `Figtree-OFL.txt`) is not committed: download `Figtree[wght].ttf` from Google Fonts and point `FIGTREE_TTF` at it.

```bash
npm run dev:web                                   # in another terminal, port 5173 by default
python tools/demo/record.py .demo-capture http://localhost:5173/
FIGTREE_TTF=/path/to/Figtree.ttf python tools/demo/compose.py .demo-capture video/out/kubecut-demo.mp4 --preview   # quick check
FIGTREE_TTF=/path/to/Figtree.ttf python tools/demo/compose.py .demo-capture video/out/kubecut-demo.mp4
```

Set `FFMPEG` if `ffmpeg` is not on the path. `video/out/` and `.demo-capture/` are ignored by git.
