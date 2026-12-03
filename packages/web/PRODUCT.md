# Shear web workbench

## What it is
A zero-server workbench that compiles Kubernetes manifests, Okta and Microsoft Entra ID SSO/PIM policies, AWS SCPs, IAM Permission Boundaries and GCP Deny Policies, Istio and Cilium L7 policies, multi-cloud Terraform HCL2 (AWS, GCP, Azure), GitHub Actions and GitOps specs, CycloneDX/SPDX/Trivy/Grype/OpenVEX SBOMs, Hubble/Tetragon/Falco eBPF logs, and JS/TS/Python/Go/Java source files into an attack graph. It finds every shortest path from an entry point to Tier Zero (cluster-admin, node-root, cloud-admin, cluster-secrets, cloud-data) and computes the smallest verified set of changes that closes all of them. The graph engine is Relate by Neo4j compiled to WebAssembly, running in a Web Worker. Nothing leaves the browser tab.

## Who uses it
- Platform and security engineers checking a cluster, identity posture, multi-cloud Terraform plan, SBOM or pull request before it ships.
- Hackathon judges and first-time viewers who give it five seconds to understand why an embedded graph beats a flat list of alerts.

## The five-second story
1. Someone on the internet can reach cluster-admin in a handful of steps.
2. The obvious single fix does nothing: the attacker takes a detour, and Relate shows it.
3. A few verified changes take exposure to 0% and the grade from F to A.

## Surfaces and modes
- Graph workbench: Operate.
- Fix plan, PR check, Query: Operate, with Read-quality page heads.
- Benchmarks: Operate and Read. Runs 30 accuracy scenarios, a 587-node stress cluster, and a 1,000-cluster (10M-asset) 2-level hierarchical federation check live in this tab, alongside the committed v1.0 results across 23 suites, 9 offline enterprise protocols (F1 to F9), and the 9-tier Native vs WebAssembly parity matrix imported directly from `benchmarks/results/*.json`.
- Guided demo: a narrated walk through the same live UI, never a separate slideshow.

## Truth rules
- Every number on screen comes from the engine in this tab or from committed benchmark JSON results.
- Labels pair colour with a word. Colour alone never carries meaning.
- No em or en dashes in UI copy.
