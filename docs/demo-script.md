# Demo video script (Devpost, about 110 seconds)

Silent with burned-in captions, or read the captions as the voice-over. Every number below is what the product prints for `acme-prod-eks` (checked on 1 Dec 2026). Record the browser at 1440x900 or larger, dark theme, and a terminal with a large font.

A 49-second cut of part A, recorded from the real app with a scripted cursor, is produced by `tools/demo/record.py` and `tools/demo/compose.py` (see [tools/demo/README.md](../tools/demo/README.md)).

## Part A: the browser (0:00 to 0:50)

Open the live demo, or `npm run dev:web`. The app loads `acme-prod-eks` by itself.

| Time | Click | On screen | Caption |
|---|---|---|---|
| 0:00 | Nothing. Let the page sit. | Status line: "Someone on the internet can become cluster-admin in 7 steps." The one red line in the graph is that path. Exposure 71.4%, grade F. | Someone on the internet can become cluster-admin in 7 steps. |
| 0:04 | **Guided demo** (top right) | Side panel opens the path: Internet, edge-gateway, its token, pods/exec, release-deployer, a role that can bind cluster-admin. | Each hop is a line in the YAML, found by Relate in this tab. |
| 0:09 | **Next** (or the right arrow key) | The demo turns off the token mount on edge-gateway, the fix most people try first. Relate re-runs every path: still 17. Amber hops appear through `Secret/gateway-legacy-token`. Callout: "The attacker found a detour". | The obvious fix closes nothing. The attacker takes a detour. |
| 0:17 | Hover the amber `gateway-legacy-token` node | Only the detour paths stay lit. | A flat alert list would have marked this fixed. |
| 0:20 | **Next** | The 4 plan changes apply one at a time. Scissor marks land on the graph, the plan rows turn green, exposure counts down 71.4% to 28.6% to 14.3% to 0%, grade F to D to A. | 4 verified changes take exposure from 71.4% to 0%. |
| 0:32 | **Next** | Fix plan page: each change with its file and line; the script opens below. | Every fix points at a file and a line, as a script. |
| 0:38 | **Next** | PR check runs on a PR that adds pods/exec "for quick production debugging": "Blocked: 2 new paths to Tier Zero", 50% to 100% exposure. | A risky PR opens 2 new paths. The check blocks it. |
| 0:45 | **Next** | Query tab: the Cypher 25 shortest-path query and its 17 rows, timed in milliseconds inside Relate WebAssembly. | All of it is Cypher on Relate, running in your browser. |

## Part B: the same engine in a terminal (0:50 to 1:35)

Cut to a terminal at the repo root. Type each command; let the output sit for two seconds.

| Time | Command | What it prints | Caption |
|---|---|---|---|
| 0:50 | `node packages/cli/dist/index.js summary stores/acme-prod-eks.rl` | `acme-prod-eks  [F] Critical Exposure`, `71.4% (5/7 footholds -> Tier Zero)`, `17 paths`, the top 3 choke points, Relate time in milliseconds | One .rl file. No server, no cluster access. |
| 1:02 | `node packages/cli/dist/index.js explain stores/acme-prod-eks.rl automount:edge/deployment/edge-gateway` | `Paths 17 -> 17 (-0 eliminated, 5 fallback detours)`, the before and after chains, the companion cut | Relate tests the fix in a transaction and rolls it back. |
| 1:14 | `node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --out fix-plan.sh` | `Wrote 4-step remediation plan to fix-plan.sh (71.4% -> 0% exposure).` | The same 4 changes, as a dry-run script. |
| 1:22 | `node packages/cli/dist/index.js diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new` | `KubeCut PR Security Diff: FAIL`, `Tier Zero Exposure: 50% -> 100% (+50%)`, the 2 new chains, non-zero exit | The PR check fails CI with a non-zero exit. |

## Part C: close (1:35 to 1:50)

| Time | On screen | Caption |
|---|---|---|
| 1:35 | Back in the browser, toggle the light theme (`t`), then the end card: KubeCut mark, "Kubernetes and AWS IAM attack paths, cut to zero.", the demo address | Kubernetes and AWS IAM attack paths, cut to zero. |
| 1:43 | Hold the end card | Relate by Neo4j, in your browser and in one file. |

## Checks before publishing

- The graph shows one red line at a time. If more are red, a node was left hovered: move the cursor off the graph.
- Captions contain no em or en dashes.
- No personal data, tokens or home-folder paths in the terminal (use a clean prompt).
- The address on the end card works: GitHub Pages must be enabled once (Settings > Pages > Source: GitHub Actions).
