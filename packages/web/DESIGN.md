# Shear design system (web)

Same world as the README visuals rendered by `scripts/generate-visuals.mjs`: Swiss editorial, warm paper and warm obsidian, one cobalt accent, numbers set large and tabular, anchored by the 4-path Rolling S-Wave Shearwater mark (`favicon.svg` and `Brand.tsx`). Tokens live in `src/styles/theme.css`.

## Colour
Neutrals carry the page. Four hues, each with one meaning:

| Token | Dark | Light | Meaning |
|---|---|---|---|
| `--accent` | `#4F8BFF` | `#1D4ED8` | Shear evidence: recommended cuts, primary actions, Relate timings |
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
