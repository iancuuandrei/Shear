# Demo video script (about 115 seconds)

The submitted video is the motion piece in [`video/remotion`](../video/remotion/README.md): silent, 1920x1080, every figure read from the CLI and the benchmark results. This page is the same story as a live recording, for a screen capture or a voice-over. It follows the README and the site in the same order:

1. **Every path.** One real path from the internet to cluster-admin, out of 17.
2. **Fewest changes.** The obvious fix fails; 4 changes close everything.
3. **The gate.** A risky pull request is blocked, in CI and inside a coding agent.

Then how Relate makes it possible, how to try it, and the proof.

Record the browser at 1440x900 or larger in the dark theme, and a terminal with a large font and a clean prompt.

## Part A: the problem and the first two chapters, in the browser (0:00 to 0:55)

Open [iancuuandrei.github.io/Shear](https://iancuuandrei.github.io/Shear/). The tool audits the sample cluster as soon as the page loads.

| Time | Do | On screen | Caption |
|---|---|---|---|
| 0:00 | Nothing. Let the page sit. | The report: grade F, 71.4% Tier Zero exposure, 17 paths, the shortest path with each step's kind. | Someone on the internet can take over this cluster. Here is how. |
| 0:06 | Click **Guided demo** (top right). | The workbench opens on the same cluster. The side panel walks the 7-step path: Internet, edge-gateway, its token, pods/exec, release-deployer, a role that can bind cluster-admin. | Chapter 1: every path. Each hop is a line in the YAML, found by Relate in this tab. |
| 0:14 | **Next** | The demo switches off the token mount on edge-gateway, the fix most teams try first. Still 17 paths. Amber hops appear through `Secret/gateway-legacy-token`. | Chapter 2: the obvious fix closes nothing. The attacker takes a detour. |
| 0:24 | **Next** | The 4 plan changes land one at a time. Exposure counts down from 71.4% to 28.6% to 14.3% to 0%, and the grade goes from F to D to A. | 4 changes, each tested first, take exposure to 0%. |
| 0:36 | **Next** | The fix plan: every change with its file and line, and the dry-run script below. | Every fix points at a file and a line. |
| 0:44 | **Next** | The Query tab: the Cypher 25 shortest-path query, its 17 rows and the time in milliseconds inside Relate WebAssembly. | All of it is Cypher on one Relate graph, running in your browser. |

## Part B: Relate and the gate, in a terminal (0:55 to 1:35)

Cut to a terminal at the repo root. Type each command, then let the output sit for two seconds.

| Time | Command | What it prints | Caption |
|---|---|---|---|
| 0:55 | `npx -y shear-cli summary stores/acme-prod-eks.rl` | `[F] Critical Exposure`, `71.4% (5/7 footholds -> Tier Zero)`, `17 paths`, the Relate time | The whole attack graph is one 156 KB Relate file. No server. |
| 1:05 | `npx -y shear-cli explain stores/acme-prod-eks.rl automount:edge/deployment/edge-gateway` | `Paths 17 -> 17 (-0 eliminated, 5 fallback detours)` and the before and after chains | Relate tests the fix in a transaction, then rolls it back. |
| 1:15 | `npx -y shear-cli diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new` | `Shear PR Security Diff: FAIL`, `Tier Zero Exposure: 50% -> 100%`, the 2 new chains, exit code 1 | Chapter 3: the gate. This pull request opens 2 new paths, so CI fails. |
| 1:25 | In Claude Code, after `claude mcp add shear -- npx -y shear-cli mcp`, ask: "Is the change in examples/pr-diff/head-risky-pr.yaml safe to commit?" | The agent calls `check_manifest_diff` and answers that it opens 2 new paths to cluster-admin. | Your coding agent runs the same check before it commits. |

## Part C: try it and close (1:35 to 1:55)

| Time | On screen | Caption |
|---|---|---|
| 1:35 | Back on the site, drop a folder of your own YAML onto the tool. The report updates. | Try it on your own files. Nothing is uploaded. |
| 1:43 | End card: the Shear mark, "Every path to takeover. Closed with the fewest changes.", `iancuuandrei.github.io/Shear` and `npx -y shear-cli mcp`. | Built on Relate by Neo4j. |

## Checks before publishing

- The graph shows one red line at a time. If more are red, a node was left hovered: move the cursor off the graph.
- Captions contain no em or en dashes.
- No personal data, tokens or home-folder paths in the terminal or the agent window.
- Every number spoken or captioned matches what the CLI prints on the day of recording.
