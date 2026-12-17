# Shear demo video (Remotion)

> **Historical artifact.** This video was produced for the hackathon submission and quotes the benchmark figures recorded at that time (for example "298/298 conformance" and "12/12 vs 0/12"). Several were later corrected; see [docs/benchmarks.md](../../docs/benchmarks.md) for current, evidence-bound results.

A 113-second, silent, 1920x1080 motion piece for the Relate by Neo4j hackathon submission. It tells the same story as the README and the site, in the same order: the path, the noise, the three things Shear does, the graph, how Relate makes it possible, the gate, try it, the proof. A chapter rail (1 Every path, 2 Fewest changes, 3 The gate) keeps the viewer oriented.

No number on screen is typed by hand: `scripts/extract-data.mjs` reads them from `benchmarks/results/*.json` and from the `shear` CLI (`audit`, `explain`, `cypher`, `diff` and `capabilities` on the committed stores and PR fixtures), and writes `src/data/*.json`. `public/site-hero.png` is a capture of the live site.

```bash
npm install
npm run data      # needs the CLI built at the repo root (npm run build)
npm run studio    # preview and scrub
npm run render    # writes ../out/shear-demo.mp4
node scripts/stills.mjs <dir> scene-graph:240 scene-scale:70   # quick PNG checks
```

| Seconds | Beat | Figures and their source |
|---|---|---|
| 0 to 8 | 7 steps from the internet to cluster-admin | longest internet path in `shear audit` |
| 8 to 18 | 2,681 Trivy and 10,745 Grype warnings, 1 reachable | `v3-head-to-head.json` F6b |
| 18 to 25 | Shear does three things: every path, fewest changes, the gate | |
| 25 to 60 | Chapters 1 and 2 on the real `acme-prod-eks` graph: the obvious fix reroutes 5 paths, then 4 cuts take 71.4% to 0% | `shear audit --cut ...` per state |
| 60 to 73 | One Relate file: the Cypher query that finds 17 paths, a fix tested in a transaction and rolled back, CLI, MCP and WebAssembly | `shear cypher`, `shear explain`, store size |
| 73 to 86 | Chapter 3: PR #412 blocked (2 new paths, 50% to 100%); a coding agent asks over MCP | `shear diff` on `examples/pr-diff` |
| 86 to 96 | Try it: the live site and `npx -y shear-cli summary` | live site capture, CLI output |
| 96 to 106 | Proof: 298/298 conformance, 6 vs 22 vs 35 mistakes, 12/12 zero-days, 1.95 ms at 250k assets | `shear capabilities`, `enterprise-head-to-head.json`, `v2-head-to-head.json`, `v3-latest.json` |
| 106 to 113 | End card: the site, `npx -y shear-cli mcp`, what else the graph covers | |

Look: the web app's design tokens (`packages/web/DESIGN.md`), Hanken Grotesk, Geist and Geist Mono. Brand icons are the official SVGs cached by `scripts/generate-visuals.mjs`, plus Trivy, Red Hat and Datadog from Simple Icons and Kubescape from CNCF artwork. Tools with no published icon (Grype, Polaris, zizmor, Wiz, BloodHound) get a neutral monogram.
