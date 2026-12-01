# KubeCut web workbench

## What it is
A zero-server workbench that turns Kubernetes manifests and AWS IAM exports into an attack graph, finds every shortest path from an entry point to Tier Zero (cluster-admin, node-root, cloud-admin, cluster secrets), and computes the smallest set of changes that closes all of them. The graph engine is Relate by Neo4j compiled to WebAssembly, running in a Web Worker. Nothing leaves the browser tab.

## Who uses it
- Platform and security engineers checking a cluster or a pull request before it ships.
- Hackathon judges and first-time viewers who give it five seconds to understand why a graph beats a flat list of alerts.

## The five-second story
1. Someone on the internet can reach cluster-admin in a handful of steps.
2. The obvious single fix does nothing: the attacker takes a detour, and Relate shows it.
3. A few verified changes take exposure to 0% and the grade from F to A.

## Surfaces and modes
- Attack graph workbench: Operate.
- Minimal-cut plan, PR gate, Cypher console, benchmarks: Operate, with Read-quality page heads.
- Guided demo: a narrated walk through the same live UI, never a separate slideshow.

## Truth rules
- Every number on screen comes from the engine in this tab or from committed benchmark results.
- Labels pair colour with a word. Colour alone never carries meaning.
- No em or en dashes in UI copy.
