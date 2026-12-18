# Offline review history in Chrome

The [benchmark](../scripts/bench-history-browser.mjs) opens the built
`packages/web/dist/Shear-repair.html` directly over `file://` in installed
Google Chrome. It uses no web server. The first recording starts a second
worker for Relate. The remaining actions use that same in-memory history.

## Reproduce

Use the checkout's existing standalone build and web dependencies. Set
`CHROME_PATH` to the Google Chrome executable if it is outside the usual install
locations. Run one command at a time with other browser benchmarks stopped.

```sh
node scripts/bench-history-browser.mjs --quick
node scripts/bench-history-browser.mjs
node scripts/bench-history-browser.mjs --write
node scripts/bench-history-browser.mjs --check
```

Quick mode opens two fresh contexts and reports medians only. The default
and write modes each measure 20 contexts. Only `--write` replaces
[history-browser.json](../benchmarks/results/history-browser.json). The check
mode reads the saved results without Chrome, Playwright or a local build. It
requires 20 rows with five finite, nonnegative timings each, recomputes all
medians and p95 values, and compares the standalone SHA-256 with the candidate
in [repair-browser-latency.json](../benchmarks/results/repair-browser-latency.json).
Regenerate both reports against the same file when changing the build.

## What each sample measures

Each sample uses a new offline context in one headless Chrome process, with
service workers blocked, reduced motion and a 1440 × 960 viewport. Recording
starts only after the default example has an optimal result and one worker.
The benchmark checks the following actions in order.

| Key | Action | Required visible result |
|---|---|---|
| `first` | Record the initial review | Review 1 verified and recorded, one row and a second worker |
| `duplicate` | Record the same review again | Review 1 already recorded and still one row |
| `second` | Record the tie example after its alternative appears | Review 2 verified and recorded above review 1 |
| `compare` | Compare the two reviews | Same manifest, changed contract and a nonempty change list |
| `trace` | Trace review 1 | Connections for review 1 with a nonempty list of impacts on required access |

The timer runs inside the page from immediately before the DOM button click
until a mutation observer sees the expected visible result. Row counts,
worker counts and detailed output checks run outside the timer. A page error,
HTTP(S) request, incorrect result or build change during sampling fails the run.
Opening Chrome, navigation, initial policy analysis and switching examples are
excluded. The first recording includes lazy worker initialization, verification
and storage. It does not isolate database execution or measure display paint.

`samplesMs` preserves chronological samples. `summaryMs` uses the average of
the two middle times for the median and the 19th ordered value for p95 at
20 samples. Browser runtime caches can persist between fresh contexts. These
measurements describe this build and machine with two built-in examples.
They do not estimate large-history performance or cold browser startup.
