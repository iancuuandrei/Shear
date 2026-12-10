---
name: New attack primitive or negative control
about: Propose a Kubernetes RBAC, container escape, or Cloud IAM escalation vector
labels: enhancement
---

## Technique name & MITRE ATT&CK ID
- **Technique:**
- **MITRE ID:**
- **Layer:** (`exposure` | `container-escape` | `rbac` | `workload` | `credential` | `cloud`)

## Attack chain description
Explain the exact preconditions and why a flat single-resource linter misses it.

## Guardrails / negative controls
When should this edge **not** be emitted? (e.g., `PodSecurity: restricted`, `resourceNames`, `automountServiceAccountToken: false`).

## Suggested remediation (`cutId` & patch)
What exact `kubectl` command or YAML change severs this link?
