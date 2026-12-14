# Secure PIE replay benchmark

Build both release CLIs with the same Rust toolchain. Use a separate target
directory for each build. The driver reads Cargo's JSON logs to link the replay
probe against exactly the VM and allocator used by each CLI. Run from the
candidate checkout with `BASELINE` set to the other checkout's absolute path.

```sh
rtk proxy mkdir -p bench/results/pie
rtk proxy cargo build --manifest-path "$BASELINE/Cargo.toml" --locked --release -p cairo-vm-cli --target-dir target/pie-main --message-format=json > bench/results/pie/main.jsonl
rtk proxy cargo build --locked --release -p cairo-vm-cli --target-dir target/pie-rewrite --message-format=json > bench/results/pie/rewrite.jsonl
rtk proxy python3 bench/pie/compare.py bench/results/pie/main.jsonl bench/results/pie/rewrite.jsonl bench/results/pie/run input.zip
```

Supply one or more PIEs with distinct file stems. Use a fresh output directory.
The benchmark expects `all_cairo` inputs with the memory cells in the order
the runner emits. Both CLIs must agree on stdout, trace, relocated memory
and all regenerated PIE members. The original archive may differ in its
memory-hole count. JSON objects compare by content and binary members compare
byte for byte. Compressed ZIP bytes can differ.

After two warmup pairs, the script alternates launch order for 20 pairs per
case and prints median milliseconds. The three measurements are independent.

* **decoded** times secure replay, including loading cells, execution, final
  checks and runner destruction. Each process decodes the ZIP once before
  timing, warms up one replay and batches about 500,000 steps when possible.
* **cli** includes process startup, decoding, secure replay and formatting
  program output to the null device.
* **export** adds trace and relocated memory encoding to the null device.
  The correctness check writes actual files separately.

These measurements exclude host hint generation and STARK proving. On macOS,
build `bench/macos_task_memory.c` as a dynamic library and pass its path via
`--task-memory` to collect per-process counters in `task.jsonl`. The output
also includes the two correctness runs and warmups for each input.
