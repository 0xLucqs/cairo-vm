# Cairo VM simplification

The VM has 731 fewer Rust lines across 39 files, including its new tests. The
instruction classifier groups rules by opcode. Nine builtin implementations
share segment setup and accounting. Cairo 0 and Cairo 1 share the trace and
memory writers. Stock processors with a step limit now use the same compiled
blocks as unlimited runs. Processors with custom callbacks retain per-step
accounting and the fast path for consecutive stack writes.
[Implementation](https://github.com/0xLucqs/cairo-vm/commit/84d5806505b766dfe7ff2020c2d9fcfe0a059be9)

## End-to-end execution

| 18-program CLI suite | Upstream main | Previous rewrite | Simplified VM | Speedup over upstream |
| --- | ---: | ---: | ---: | ---: |
| Ordinary execution | 9.713 s | 4.975 s | 5.021 s | 1.93× |
| Proof execution with trace and memory output | 27.683 s | 6.574 s | 6.630 s | 4.18× |

The simplification took 0.9% longer in ordinary mode and 0.8% longer in proof
mode than the previous rewrite. The dictionary benchmark took 286 ms in ordinary
mode and 375 ms in proof mode, compared with 510 ms and 873 ms on upstream.
The 100× end-to-end target remains open.

Each total is the sum of the 18 per-program mean wall times. Each program ran
six times per executable in rotating order after one warmup, with identical
compiled inputs on Apple Silicon. Ordinary execution includes process startup,
parsing, execution and finalization. Proof timing also includes encoding the
trace and relocated memory to `/dev/null`. The two reference releases were
upstream main at `5281b348` and the fork's pushed rewrite at `df5efc92`.
[CLI harness](../../run_full_suite.py) · [Raw timings, input digests and executable hashes](measurements.json)

All 648 timed VM processes recorded zero additional swap-ins, compression,
decompressions and major faults. The stricter host-wide memory screen flagged
4 of 108 ordinary triplets and 79 of 108 proof triplets. The totals retain all
completed triplets.

## Execution with a step budget

| Six library workloads | Previous rewrite | Simplified VM | Speedup |
| --- | ---: | ---: | ---: |
| Stock builtin hint processor | 1.613 s | 1.296 s | 1.24× |
| Custom hint override, per-step callbacks | 1.654 s | 1.654 s | 1.00× |

These are sums of median times spent inside `run_until_pc` over eight alternating
pairs, with tracing disabled. Both versions executed the same number of Cairo
steps and consumed the same budget on every launch. The speedup for the stock
processor ranged from 1.02× on dictionary to 1.76× on factorial. A separate
callback-counting test compares every budget prefix against single stepping.

## Compatibility

All 18 proof programs matched upstream on the length and SHA-256 of
13,451,871,920 trace and memory bytes, AIR inputs and CLI output. Another
17 Cairo 0 cases covered regular-file output, PIE contents, runtime errors,
tracebacks and instruction validation. Ten Cairo 1 executable comparisons
covered dictionary and circuit proofs, PIE, AIR inputs and two expected
failures. The final classifier agreed with the previous one on 6,144,000
combinations of instruction fields and all 65,536 encoded offsets.
[Proof comparison](../../compare_proof_suite.py) · [CLI compatibility comparison](../../compare_execution.py)
