# Shear design system (web)

Same world as the README visuals rendered by `scripts/generate-visuals.mjs`: Swiss editorial, warm paper and warm obsidian, one cobalt accent, numbers set large and tabular, anchored by the 4-path Rolling S-Wave Shearwater mark (`favicon.svg` and `Brand.tsx`). Tokens live in `src/styles/theme.css`.

## Colour
Neutrals carry the page. Four hues, each with one meaning:

| Token | Dark | Light | Meaning |
|---|---|---|---|
| `--accent` | `#4F8BFF` | `#1D4ED8` | The brand mark and focus rings. Buttons stay neutral: the one primary action per screen is filled with ink (`--primary-bg`) |
| `--danger` | `#FF5C6A` | `#C8102E` | A live path that reaches Tier Zero |
| `--safe` | `#3ECF8E` | `#047857` | A cut link, secured Tier Zero, a passing gate |
| `--warn` | `#F5A524` | `#B45309` | A fallback detour Relate revealed |

Neutrals (dark / light): canvas `#111214` / `#F8F8F6`, surface `#17191D` / `#FFFFFF`, elevated `#1D2026` / `#F1F0EC`, ink `#F4F4F0` / `#111110`, ink-2 `#B5B8C1` / `#464540`, muted `#828692` / `#73726B`, hairline `#262930` / `#E4E3DD`, strong `#383D47` / `#CECDC6`.

Soft fills are the status colour at 7 to 13 % opacity. No gradients, glows or neon. Dark is the default; the choice persists in `localStorage` under `shear-theme` and can be forced with `?theme=light`.

## Type
- Hanken Grotesk 700 for headings, the grade letter and large figures, tabular numerals, tracking no tighter than -0.045em.
- Geist for interface text. Scale 11.5 / 12.5 / 13.5 / 15 / 21 / 26 px.
- Geist Mono only for code, Cypher, file:line references, cut ids and timings.
- Sentence case everywhere. No eyebrows, no all-caps labels.

## Graph
- Six columns, read left to right: entry points, workloads, identities and secrets, RBAC roles, nodes and cloud IAM, Tier Zero.
- The layout is anchored on the pre-cut paths, so cutting never reshuffles the picture: severed links turn green and dashed, neutralised assets fade, detour assets appear in amber.
- Recommended cuts are cobalt scissor handles on the edge itself. Applied cuts become green scissor marks.
- Motion only shows state: the focused path carries a slow flow toward Tier Zero, a cut mark lands with a short turn, the exposure figure counts down. Everything respects `prefers-reduced-motion`.

## Components
Buttons 32 px (26 px small), radius 6. Floating surfaces radius 10, with an offset soft shadow. Focus is a 2 px accent ring with 2 px offset on every control. Transitions 150 ms ease-out on colour; layout moves 520 ms ease-in-out.

## Landing page (`src/landing`)
The site root. Persuade mode, but the first screen is a working tool: the workbench opens at `#/app`, the guided demo at `?demo=1`. Its surface brief lives in `.impeccable/surfaces/src-landing-landing-tsx.md`.

- First screen: one headline, one sentence, then the tool. Left, three ways in (files or a folder, the output of one kubectl command with a copy button, pasted YAML) and one-click samples. Right, a live report from the Relate WebAssembly engine started right after first paint: grade, exposure, paths, then "Open in the workbench" (hands the same files over through `src/utils/handoff.ts`), the fix script, SARIF and the Markdown report, then the shortest path with kinds and the first three changes with file and line.
- Then, as explanation: the scanner vs attacker story with its four-stop timeline (fixed height so stages never move the page); the full graph with Map, Test, Cut; the 12 unpatched zero-days (Shear closes every row, Trivy, Grype and Kubescape suggest no fix); accuracy bars with one line of scale figures; where it runs; the closing call.
- Every figure is imported, never typed: the story from `src/landing/story.json` (regenerate with `npm run generate:site-story`, which audits `stores/acme-prod-eks.rl`), the benchmarks from `benchmarks/results/*.json` through `src/data/benchmarkSnapshots.ts`, and the report from the engine in the tab.
- Display type is Hanken Grotesk 700 at up to 52 px for the hero and 48 px for section heads. Body copy is 16 to 19 px Geist. Section spacing is 128 px (96 px under 980 px).
- Colour follows the app: red only on the path being shown and a reachable crown jewel, green on cuts and closed rows, amber on the detour. Nothing else on the page carries a hue.
- Phone: the tool stacks (report under the input), mode and timeline labels shorten, the graph scrolls sideways with an edge fade and a swipe hint.
