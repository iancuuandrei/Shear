# Check policy behavior across performance changes

Run the local check from the repository root after building `@shear/core`. It reads fixture files and runs the JavaScript APIs in process. It never needs a cluster or credentials.

```sh
node scripts/check-policy-parity.mjs --quick
```

On a clean checkout the quick check compares fresh calls with one reused review session. A result with `paired: false` gives no evidence about the previous implementation. If the saved build is present, the same command also checks the previous implementation. The quick suite uses the two authored RBAC examples and controlled variants. It skips the distribution corpus and never writes a report.

## Reproduce the paired study

Build the **previous** checkout first, including its CLI and web assets. Before applying the performance changes, preserve that build with `node scripts/snapshot-repair-performance.mjs`. Keep the resulting `dist/latency-before` directory in place while changing revisions and rebuilding. A checkout containing only the new code cannot reconstruct the old implementation from its digest.

```sh
node scripts/check-policy-parity.mjs
node scripts/check-policy-parity.mjs --write
```

The first command performs the full check in memory. The second runs the same check and writes `benchmarks/results/policy-parity.json` only after all assertions pass. Both require the saved build. The check verifies the old RBAC and repair-choice modules against the snapshot manifest and rejects a snapshot with the same RBAC module as the current build. Both modules resolve third-party dependencies from the current workspace. The report records both lockfile hashes so that dependency changes remain visible. This comparison isolates behavior under the installed dependencies and does not recreate a historical dependency installation.

## What is compared

- Every case compares the complete serialized review and proposal response, including candidate bytes, choices, proof payloads, and representative counts. The only omitted property is `elapsedMs`. The first difference stops the run. Thrown errors must match in name and message, including the first error reported for a stream with multiple invalid documents.
- Each successful session review makes a JSON round trip before the stateless proof and review verifiers check it. Any alternative receipt is checked separately. Both builds must accept the same report. A separate control appends a comment to the proposed bytes and requires both verifiers to reject the modified report.
- The quick cases mutate nested objects and arrays in returned reports and comparisons, then repeat those calls on the same session. They also vary source bytes, candidate bytes, edit costs, enabled edits, scope, default namespace and the representative limit. Resetting the session must clear both stored inputs and statistics. A zero-retention session must retain no entries.
- YAML cases cover CRLF, document starts and ends, comments, empty documents, anchors, aliases, quoted and unquoted `yes`, and explicit YAML directives. A regression case preserves an explicit `...` after an edited Role. Leading empty documents are exercised with edits disabled, trailing empty documents with edits enabled.
- The full check adds all 36 files from `benchmarks/corpora/cncf-production`. It checks their LF-normalized SHA-256 digests against [the applicability fixture index](../benchmarks/results/rbac-applicability.json). For 20 files, it uses the first recorded full-bundle request pair, requiring a read and forbidding an update. The other files receive a synthetic ConfigMap update request under a file-specific account. The policy supplies a default namespace when raw acceptance was previously unavailable. Unsupported inputs count as matched rejections only when both implementations reject them identically.

The per-case hashes bind the source, contract, candidate, review, comparison and successful verifier results. A matched rejection is evidence of compatibility, not a successful repair. These checks do not establish Kubernetes conformance, workload availability or latency. See the [isolated Kubernetes check](rbac-kubernetes-oracle.md) for a separate authorization reference.
