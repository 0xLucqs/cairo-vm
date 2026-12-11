# Cairo VM rewrite and dictionary squash

The rewrite ran the 18-program proof suite in 6.189 s on an Apple M2 Max.
Pushed upstream main at `5281b348` took 25.895 s with the same compiled
inputs. These are sums of per-program mean wall times for the full CLI.

| Workload | Upstream main | Rewrite before dictionary port | Rewrite with port |
| --- | ---: | ---: | ---: |
| Dictionary, normal execution | 483.38 ms | 361.27 ms | 270.56 ms |
| Dictionary, proof mode | 820.64 ms | 455.41 ms | 363.32 ms |
| Full proof suite | 25.895 s | 6.311 s | 6.189 s |

The runner recognizes the thirteen words and two builtin hints in the Cairo 0
dictionary squash loop. Each batched access still produces nine Cairo trace
rows. The interpreter resumes at the first access that requires ordinary
execution. [OxCairo implementation that inspired the port](https://github.com/teddyjfpender/cairo-vm-ocaml/blob/e8b8b62ea42a031d04c5f307ff61ff2ef62915ab/src/native/squash_rows.h)
· [Rust implementation](../../../vm/src/vm/vm_core/squash_rows.rs)
· [Dictionary CPU flamegraph](dictionary-flamegraph.svg)

The proof suite used ten timed launches per executable and program, in rotating
order after one warmup, with tracing and memory serialization to `/dev/null`.
Separate regular-file runs matched upstream's trace and memory SHA-256 digests
across 13,451,871,920 bytes, as well as AIR inputs and CLI output. Normal
dictionary runs used 18 timed launches per executable with tracing disabled.
[Measurements](measurements.json) · [Raw proof timings and output digests](proof-samples.json)
· [Timing harness](../../run_full_suite.py) · [Artifact comparison](../../compare_proof_suite.py)
