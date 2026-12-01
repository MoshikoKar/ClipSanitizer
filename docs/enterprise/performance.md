# Performance and resource use

Measured on the development machine (Windows 11 x64, release builds, `opt-level = "s"`, LTO) on
2026-11-30. Reproduce the engine numbers with `cargo run --release -p clipsan-core --example bench`.
Absolute times depend on the CPU. The **relative** numbers are what matter.

## Design choices that keep Enterprise light

- Same tray process as Personal. No Windows service, database, web server, telemetry or network access.
- The policy is verified, validated and compiled **once per load** (start-up or policy change), never per
  clipboard operation. Sanitizing uses the cached compiled engine.
- A policy load compiles the regex set exactly **once**. The engine built for the agent is reused for the
  conflict checks. This was optimised during implementation: the first version compiled it 3-6 times,
  so a load took 586-1174 ms.
- Policy changes are detected with a file-system change notification. The watcher thread blocks in the
  kernel and wakes only on a change: no polling, no timers.
- Validity (`valid_until`) is checked with one timestamp comparison per sanitize call.

## Sanitize latency (median)

Re-measured on 2026-12-01 after the production-readiness fixes (Unicode space separators, linear
`KEY=value` pattern, crossing-match handling).

| Engine | 0.1 KB | 11 KB (fixture) | 220 KB | 1.1 MB |
|---|---:|---:|---:|---:|
| Personal, defaults | 0.192 ms | 59.0 ms | 1057 ms | 5583 ms |
| Enterprise, default policy | 0.193 ms | 58.9 ms | 1047 ms | 5287 ms |
| Enterprise, strict policy | 0.197 ms | 66.8 ms (+13%) | 1125 ms (+6%) | 5545 ms |
| Enterprise, 6 include + 3 exclude rules | 0.280 ms | 65.2 ms (+10%) | 1172 ms (+11%) | 5647 ms (+1%) |

The default policy runs the same rules as Personal, and its overhead is within measurement noise. Strict
mode and extra organisation rules cost what the extra rules cost: each additional rule is one more scan
of the text. Typical clipboard content (a few KB) is sanitized in well under 100 ms.

**Effect of the 0.3.0 security fixes.** The table above is about 7% slower than the 2026-11-30 run (fixture
55.3 ms). An interleaved A/B test on one machine (4 rounds; A = 0.3.0, B = A with the Unicode space
classes reverted to `[ \t]`, C = B with the old quadratic `KEY=value` pattern) separated the causes:

| | Engine build (once per start / policy load) | Fixture sanitize (median of 41) | 220 KB |
|---|---:|---:|---:|
| A: 0.3.0 | 217-238 ms | 56.1-57.6 ms | 996-1049 ms |
| B: without Unicode spaces | 190-225 ms | 56.4-58.1 ms | 990-1040 ms |
| C: B + old `KEY=value` pattern | 186-200 ms | 56.3-56.7 ms | 1006-1078 ms |

(First-round warm-up outlier for A, 64 ms / 1136 ms, excluded.) Sanitize latency is unchanged within
noise: the 7% was benchmark variance (machine load). The fixes add a one-off ~25-45 ms to building
the engine at start-up and on a policy change. They close a credential leak (no-break spaces) and an
unbounded hang, so they are kept.

## Policy load (median of 20)

| Policy | Signature verification | Full load (verify + parse + validate + conflicts + compile) |
|---|---:|---:|
| minimal.json | 0.084 ms | 230 ms |
| default-enterprise.json | 0.089 ms | 273 ms |
| strict-enterprise.json | 0.087 ms | 227 ms |
| employee-ids.json (3 include rules) | 0.092 ms | 246 ms |
| version-exclusions.json (3 exclusions) | 0.089 ms | 257 ms |
| *built-in engine compile alone (Personal start-up does this too)* | | *239 ms* |

The Enterprise-specific part of a policy load (signature, schema, validation, conflict scan, location
check) is within the run-to-run noise of the engine compile (roughly -10 to +35 ms). The rest is the
built-in regex compilation that Personal also performs at start-up.

## Process start-up, idle and shutdown

Personal 0.3.0 and Enterprise 0.3.0 release builds were measured on the same machine, each launched with
`--background`. Enterprise ran with a valid signed policy, and its audit log confirmed the policy loaded on
every run. 3 runs each.

| | Personal 0.3.0 | Enterprise 0.3.0 | Difference |
|---|---:|---:|---|
| Start-up to first message-loop idle, cold (median) | 67 ms | 66 ms | none measurable |
| Start-up to first message-loop idle, warm (median) | 76 ms | 72 ms | none measurable |
| Main process private memory | 24.8-25.1 MB | 24.8-25.2 MB | none measurable |
| Main process working set | 45.8-46.1 MB | 46.0-46.3 MB | < 0.5 MB |
| Process tree incl. WebView2 (8 processes), private | 196-200 MB | 194-200 MB | none measurable |
| Idle CPU, main process (60 s) | 0 ms/s | 0 ms/s | none |
| Idle CPU, whole tree incl. WebView2 (60 s) | 0.16% | 0.10% | noise |
| Graceful shutdown (`--shutdown`, incl. launching the signalling process) | 1050 ms | 1047 ms | none |
| Release executable size | 4.78 MB (0.2.3: 4.72 MB) | 4.87 MB | +0.09 MB (signature verification, policy model) |

For reference, the previously installed Personal 0.2.3 instance on the same machine used 27.5 MB main
private memory and 205.8 MB for its process tree.

The "first idle" start-up figure does not include the regex compilation (~180-240 ms, identical in both
editions) or the Enterprise policy verification (a few tens of ms, see above). Both run during application
set-up. One cold start of Enterprise took 1.4 s when its WebView2 profile folder was created for the
first time on this machine. That is a one-time per-user cost shared with Personal's first run, and it
did not recur.

## Summary

Enterprise adds no measurable idle CPU or memory, no extra processes, and no background activity. Its
only extra work is a one-off policy verification of a few tens of ms at start-up and on each policy change.
Sanitize latency equals Personal's for the same rules.
