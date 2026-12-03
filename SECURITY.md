# Security & Privacy Policy

## Local-first, zero-egress privacy guarantee

**Shear** is designed for sensitive production estates — Kubernetes manifests, RBAC snapshots, Okta/Entra ID exports, AWS/GCP/Azure IAM &amp; guardrail policies, and source call graphs:

- **Zero SaaS egress or telemetry:** Both the native CLI / live collectors (`@relate/relate`) and the Browser WebAssembly Workbench (`@relate/relate-wasm`) run 100% locally inside your own security boundary. Live collectors talk exclusively to your configured cloud/IdP APIs using strictly read-only control-plane permissions (see [`examples/readonly-collectors/README.md`](examples/readonly-collectors/README.md)), redact Kubernetes Secret values automatically, and never phone home.
- **Read-only store inspection:** `shear audit`, `shear blast-radius`, `shear cypher`, `shear resilience`, `shear history`, `shear bisect`, and `shear mcp` open `.rl` stores with `{ readOnly: true }`.
- **Zero API keys required for static/offline workflows:** Parsing, graph compilation, Cypher shortest-path queries, choke-point analysis, 6-provider `--replay-fixtures`, and all 23 benchmark suites require zero external credentials.

## Reporting a vulnerability

If you discover a security issue in Shear (for example, a false negative on a documented privilege-escalation technique, a guardrail evaluation edge case, a parser crash on untrusted input, or an MCP query boundary issue):

1. Open a private security advisory on GitHub (**Security → Advisories → New draft security advisory**), or
2. Open a minimal reproduction issue if it involves a non-sensitive modeling edge case.

Do not attach real production cluster tokens, kubeconfigs, Okta tokens, or cloud credentials to issues or pull requests.
