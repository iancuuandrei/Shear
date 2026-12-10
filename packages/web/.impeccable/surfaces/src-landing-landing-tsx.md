---
version: 1
slug: "src-landing-landing-tsx"
primary_target: "src/landing/Landing.tsx"
related_targets: ["src/landing"]
---

# Landing page (packages/web/src/landing)

Scope: the public site root at iancuuandrei.github.io/Shear/. Mode: Persuade. Visitors: security and platform engineers, hackathon judges. Action: run the live demo (workbench at #/app, guided demo at ?demo=1). Proof: committed benchmark JSON and a real audit of stores/acme-prod-eks.rl via scripts/build-site-story.mjs. Constraint: no hand-typed numbers; no em or en dashes.

## Direction contract

THESIS: One measured comparison owns the page: a scanner's wall of findings beside the single path an attacker actually takes, then that path closed to zero. Refuses the category default of headline, product screenshot and a grid of feature cards.

OWN-WORLD: Shear's warm obsidian and paper neutrals with ink type; Hanken Grotesk 700 display, Geist text, Geist Mono only for commands and file:line. Colour is signal only: one red attack line, green cuts, amber detour. Hairline column rules, node cards with line icons, the wall of findings as thin grey bars fading out.

STORY: The visitor reads the headline, sees 10,745 findings against one 7-step path, watches the obvious fix fail and four changes take exposure from 71.4% to 0%, then sees how it works, the accuracy chart and where it runs, and opens the demo.

FIRST VIEWPORT: Nav (mark, Shear, How it works, Proof, Docs, GitHub, theme, Open the demo). Left-aligned headline at about 64px with one sentence and two buttons, primary first. Below, full width, two columns on a hairline: left "What a scanner reports" with 10,745 and the fading wall; right "What an attacker can do" with the 7-node chain in red. Along the bottom, a four-stop timeline with a playhead and a large exposure figure.

FORM: Scanner vs Shear split, position 4 of 7 on my ordered list, seed:bb32948d65a343a9. Raised from signals-instruments-drum-machine-step-row: one story timeline with a playhead that always shows the current stage.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

Signature interaction: the timeline playhead autoplays The path, The obvious fix, The plan, Zero; the right column re-renders from the engine snapshot at each stop (detour in amber, cuts in green) while the left wall filters to the 2 reachable findings and then the 1 proven one; clicking a stop takes control and stops autoplay. Motion grammar: one playhead, eased state changes, flow dots only on the live path, nothing on scroll.

Approved composition: .impeccable/mocks/decision/split.html (code-led, the chosen sketch).

## User steers after the first build (10 Dec)
- Nav links removed; the nav is the mark, GitHub, theme and "Guided demo".
- The site must be useful, not only a showcase: the first viewport is now a working tool (files or folder, kubectl JSON, pasted YAML, samples) with a live report and handoff to the workbench. The Scanner vs Shear split moved to the second section as the explanation; it keeps its timeline, now above the split, at a fixed height.
- The 12 unpatched zero-days are promoted as their own section after How it works, read from benchmarks/results/v2-latest.json suite 14.

