# Execution-stack growth and Cairo field conversion

## End-to-end result

| 18-program CLI suite | Upstream main | Simplified VM | This change | Speedup over upstream | Time saved vs. simplified |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ordinary execution | 9.211 s | 4.713 s | 4.376 s | 2.10× | 7.1% |
| Proof with trace and memory output | 27.098 s | 6.387 s | 6.037 s | 4.49× | 5.5% |

Each total sums the per-program mean wall times on an Apple M2 Max. Each binary ran six times per program after one warmup, with the three releases rotating through launch order. Timings include process startup, parsing, execution and finalization. Proof timing includes encoding and writing the complete binary outputs to the null device. The reference releases were upstream main at `5281b348` and the fork’s simplified VM at `452cf76f`.

One upstream proof process recorded compression in the initial six-run study. The entire affected comparison was repeated with the same input and launch order. All 648 processes used in the table recorded zero additional compression, decompressions, swap-ins and major faults. The original fixed-sample proof totals were 27.374 s upstream, 6.394 s simplified and 6.040 s for this change. Host-wide memory flags occurred in 108 of 108 ordinary triplets and 96 of 108 original proof triplets. The study retains both the original samples and the replacement.
[Measurements, binary hashes and artifact digests](measurements.json) · [Benchmark harness](../../run_full_suite.py)

The 100× targets for this suite are 0.092 s ordinary and 0.271 s proof. They require a further 47.5× and 22.3× improvement from this release.

Dictionary proof was the sole slower mean in the full suite, taking 454 ms against 433 ms for the simplified VM. A separate nine-run comparison measured 344 ms against 355 ms. The direction varied between runs. The full-suite totals above retain the original dictionary measurements.

## Implementation

The largest leaf in both profiles of the simplified VM was the system memory-copy routine. Most of its samples came from reallocating contiguous VM memory. The two main callers appended execution-stack cells and inserted individual cells. Compiled blocks also copied their completed outputs to the stack.

The VM now gives a densely growing execution stack more spare capacity at allocation boundaries. Starting at 4,096 cells, it requests up to 32 times the current length, with a ceiling of 256 MiB for this policy. Only initialized cells count toward the segment length. A failed speculative allocation falls back to the ordinary growth request. Sparse writes and other segments keep the existing policy. A second change uses the shape of the Cairo prime to recover canonical digits in four reduction rounds. Proof-memory serialization, wide bitwise inputs and the parity hint share this conversion. The parity hint now reads the low bit directly.
[Implementation](https://github.com/0xLucqs/cairo-vm/commit/142476eaebf4413aadeb7fccef6ac6560d851d8f)

## CPU flamegraphs

| Main-thread CPU samples | Ordinary before | Ordinary after | Proof before | Proof after |
| --- | ---: | ---: | ---: | ---: |
| Memory copy, exclusive | 15.7% | 11.4% | 15.9% | 14.1% |
| Copy directly under aligned reallocation | 10.7% | 6.4% | 8.5% | 5.6% |

The second row is a subset of the first. Each graph pools recorded main-thread CPU deltas across two complete CLI launches per program for all 18 programs. Samply sampled at 1 kHz on Apple Silicon. Both modes used the Starknet layout with Keccak. Ordinary execution produced no files. Proof execution encoded the trace and relocated memory to the null device. Block execution and memory copies remain the largest ordinary-mode leaves.
[Ordinary before](ordinary-before.svg) · [Ordinary after](ordinary-after.svg) · [Proof before](proof-before.svg) · [Proof after](proof-after.svg)

## Compatibility

All 18 proof programs matched upstream on the length and SHA-256 of every trace and relocated-memory file, totaling 13,451,871,920 bytes, as well as both AIR inputs, stdout and stderr. Another 17 Cairo 0 cases exercised regular-file artifacts, PIE contents, errors, tracebacks and instruction validation. Ten Cairo 1 comparisons covered Sierra inputs, proofs, PIE, AIR inputs, output and expected failures. The field conversion was also compared with the field library on arbitrary raw limbs and around multiples of the modulus.
[Proof comparator](../../compare_proof_suite.py) · [Cairo 0 artifact and instruction comparator](../../compare_execution.py)
