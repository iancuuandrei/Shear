# Security & Privacy Policy

## Local-first privacy guarantee

KubeCut is designed for sensitive Kubernetes manifests, RBAC snapshots, and Cloud IAM authorization exports:

- **Zero network telemetry or uploads:** Both the CLI (`@relate/relate`) and the Browser WebAssembly Workbench (`@relate/relate-wasm`) run 100% locally. Dropping YAML or `kubectl -o json` into the browser parses and queries entirely inside a local Web Worker; no data leaves your device.
- **Read-only store inspection:** `kubecut audit`, `kubecut blast-radius`, `kubecut cypher`, and `kubecut mcp` open `.rl` stores with `{ readOnly: true }`.
- **Zero API keys required:** Core parsing, graph compilation, Cypher shortest-path queries, choke-point analysis, and benchmarks require no external LLM or cloud API calls.

## Reporting a vulnerability

If you discover a security issue in KubeCut (for example, a false negative on a documented privilege-escalation technique, a YAML parser crash on untrusted input, or an MCP query boundary issue):

1. Open a private security advisory on GitHub (**Security → Advisories → New draft security advisory**), or
2. Open a minimal reproduction issue if it involves a non-sensitive RBAC modeling edge case.

Do not attach real production cluster tokens, kubeconfigs, or AWS credentials to issues or pull requests.
