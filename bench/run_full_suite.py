"""Run every existing Cairo benchmark with the end-to-end proof-mode CI settings."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time


DEFAULT_RUNS = 10
TIMEOUT_SECONDS = 300
FLAGS = ("--proof_mode", "--layout", "starknet_with_keccak",
         "--memory_file", os.devnull, "--trace_file", os.devnull)

# The historical Blake proof run peaked at about 4.9 GiB.
MIN_START_FREE_BYTES = 6 * 1024**3
MIN_RUNNING_FREE_BYTES = 1024**3
MAX_MEMORY_ATTEMPTS = 12
PAGING_COUNTERS = ("compressions", "pageouts", "swapins", "swapouts")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(binary, program, env=None):
    # Match CI's untimed setup: put executable and program bytes in the file cache.
    for path in (binary, program):
        with path.open("rb") as source:
            while source.read(1024 * 1024):
                pass
    start = time.perf_counter_ns()
    result = subprocess.run([str(binary), *FLAGS, str(program)], capture_output=True, env=env,
                            timeout=TIMEOUT_SECONDS, check=False)
    elapsed = (time.perf_counter_ns() - start) / 1e9
    if result.returncode:
        raise RuntimeError(f"{binary.name} exited {result.returncode}: "
                           f"{result.stderr.decode(errors='replace')}")
    return elapsed, result.stdout, result.stderr


def memory_rejections(samples, starts):
    reasons = []
    if any(s["pressure_level"] != 1 for s in samples):
        reasons.append("memory pressure above normal")
    if any(s["free_pages"] * s["page_size"] < MIN_START_FREE_BYTES for s in starts):
        reasons.append("less than 6 GiB free before launch")
    if any(s["free_pages"] * s["page_size"] < MIN_RUNNING_FREE_BYTES for s in samples):
        reasons.append("less than 1 GiB free during pair")
    for key in PAGING_COUNTERS:
        if any(s[key] != samples[0][key] for s in samples[1:]):
            reasons.append(f"{key} changed")
    return reasons


def observe_task(binary, program, library):
    with tempfile.TemporaryDirectory(prefix="cairo-task-memory-") as directory:
        report = Path(directory) / "task.jsonl"
        result = execute(binary, program, env={
            **os.environ, "DYLD_INSERT_LIBRARIES": str(library),
            "CAIRO_BENCH_TASK_MEMORY": str(report),
        })
        samples = [json.loads(line) for line in report.read_text().splitlines()]
    if ([s["phase"] for s in samples] != ["start", "end"]
            or samples[0]["pid"] != samples[1]["pid"]
            or any(s["return_status"] != 0 for s in samples)):
        raise RuntimeError("incomplete per-task memory telemetry")
    return result, samples


def memory_checked_runs(labels, binaries, program, iteration, output, task_library=None, runs=DEFAULT_RUNS):
    from macos_memory import MemoryMonitor, snapshot

    log = output / "memory-samples.jsonl"
    expected = None
    for attempt in range(1, MAX_MEMORY_ATTEMPTS + 1):
        results, starts, windows, tasks = {}, [], {}, {}
        with MemoryMonitor() as monitor:
            for label in labels:
                before = snapshot().as_dict()
                starts.append(before)
                if before["pressure_level"] != 1 or (
                    task_library is None and memory_rejections([before], [before])
                ):
                    break
                start = time.monotonic_ns()
                if task_library is None:
                    results[label] = execute(binaries[label], program)
                else:
                    results[label], tasks[label] = observe_task(binaries[label], program, task_library)
                windows[label] = [start, time.monotonic_ns()]
                _, stdout, stderr = results[label]
                if expected is None:
                    expected = stdout, stderr
                if (stdout, stderr) != expected:
                    raise RuntimeError(f"{label} output differs on attempt {attempt}")
        samples = sorted([*(s.as_dict() for s in monitor.samples), *starts],
                         key=lambda s: s["monotonic_ns"])
        reasons = memory_rejections(samples, starts)
        record = {"program": program.stem, "iteration": iteration, "attempt": attempt,
                  "order": labels, "windows_ns": windows, "samples": samples,
                  "seconds": {k: v[0] for k, v in results.items()}, "rejected": reasons}
        if task_library is not None:
            record["host_gate_flags"] = reasons
            record["tasks"] = tasks
            # Fixed-sample study: retain every completed pair, regardless of observed
            # time or counter values. Pressure at launch can prevent a pair from starting.
            reasons = [] if len(results) == len(labels) else ["pressure above normal before launch"]
            record["rejected"] = reasons
        with log.open("a") as sink:
            sink.write(json.dumps(record, separators=(",", ":")) + "\n")
        if not reasons:
            if len(results) != len(labels):
                raise RuntimeError("incomplete monitored comparison")
            if task_library is not None and iteration in (-1, runs // 2 - 1):
                # Sample the idle host for the same duration after the warmup and
                # midpoint pair of each program, independently of the observed counters.
                duration = (samples[-1]["monotonic_ns"] - samples[0]["monotonic_ns"]) / 1e9
                with MemoryMonitor() as idle:
                    time.sleep(duration)
                control = {"program": program.stem, "iteration": iteration,
                           "duration_seconds": duration, "samples": [s.as_dict() for s in idle.samples]}
                with (output / "idle-controls.jsonl").open("a") as sink:
                    sink.write(json.dumps(control, separators=(",", ":")) + "\n")
            return results
        print(f"  retry {attempt}: {', '.join(reasons)}", flush=True)
        if attempt < MAX_MEMORY_ATTEMPTS:
            time.sleep(2)
    raise RuntimeError(f"no clean comparison after {MAX_MEMORY_ATTEMPTS} attempts")


def save(output, data):
    (output / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    previous = "previous" in data["binaries"]
    order = "rotating order" if previous else "alternating order"
    rows = ["# Complete proof-mode CLI benchmark", "",
            f"{data['runs_per_binary']} timed runs per executable, one untimed warmup each, {order}.",
            "Same compiled inputs and portable release settings; trace and memory go to",
            "`/dev/null`, matching CI. Times include startup, parsing, proof-mode execution,",
            "normal completion and serialization. See `results.json` for every raw sample,",
            "file hashes, commands, environment and failures.", "",
            "| Program | Original mean ± SD (ms) | Optimized mean ± SD (ms) | Speedup |",
            "| --- | ---: | ---: | ---: |"]
    ratios = []
    incremental = []
    if previous:
        rows[-2:] = ["| Program | Original mean ± SD (ms) | Previous optimized mean ± SD (ms) | New mean ± SD (ms) | Overall speedup | Incremental speedup |",
                     "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for name, case in data["programs"].items():
        if "error" in case:
            rows.append(f"| {name} | FAILED | FAILED | FAILED | — | — |" if previous
                        else f"| {name} | FAILED | FAILED | — |")
            continue
        if any(len(samples) != data["runs_per_binary"] for samples in case["seconds"].values()):
            continue
        original, optimized = (case["seconds"][label] for label in ("original", "optimized"))
        old, new = statistics.mean(original), statistics.mean(optimized)
        ratios.append(old / new)
        row = f"| {name} | {old * 1000:.2f} ± {statistics.stdev(original) * 1000:.2f} "
        if previous:
            prior = case["seconds"]["previous"]
            prior_mean = statistics.mean(prior)
            incremental.append(prior_mean / new)
            row += f"| {prior_mean * 1000:.2f} ± {statistics.stdev(prior) * 1000:.2f} "
        row += f"| {new * 1000:.2f} ± {statistics.stdev(optimized) * 1000:.2f} | {old / new:.3f}x |"
        if previous:
            row += f" {incremental[-1]:.3f}x |"
        rows.append(row)
    if ratios:
        geometric = math.exp(statistics.mean(math.log(ratio) for ratio in ratios))
        rows += ["", f"Completed comparisons: {len(ratios)}/{len(data['programs'])}. "
                 f"Geometric mean speedup across completed cases: **{geometric:.3f}x**."]
        if incremental:
            gain = math.exp(statistics.mean(math.log(ratio) for ratio in incremental))
            rows += [f"Geometric mean incremental speedup over the previous optimized build: **{gain:.3f}x**."]
    if data.get("task_memory_library"):
        rows += ["", "## Memory conditions", "",
                 "This fixed-sample study retains every complete pair. Each VM reports its own "
                 "memory counters at startup and exit. The JSONL records include system-wide "
                 "memory pressure, paging, compression and free memory for every pair. "
                 "The original host-wide eligibility flags are preserved separately."]
    elif "memory_monitor" in data:
        rows += ["", "## Memory conditions", "",
                 "Each accepted comparison started with at least 6 GiB free before each executable. "
                 "All observations showed normal macOS memory pressure and at least 1 GiB free. "
                 "The system-wide compression, swap-in, swap-out and page-out counters stayed constant. "
                 "The JSONL log retains sample windows, timestamps, counters, timings and rejection reasons "
                 "for each attempt, including warmups. Decompression and occupied swap are recorded."]
    (output / "README.md").write_text("\n".join(rows) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="Also compare the previous optimized executable")
    monitoring = parser.add_mutually_exclusive_group()
    monitoring.add_argument("--check-memory", action="store_true",
                        help="On macOS record host VM counters and retry entire contaminated pairs")
    monitoring.add_argument("--observe-task-memory", type=Path, metavar="DYLIB",
                            help="Record every pair with macOS host and per-task memory counters")
    parser.add_argument("--program", action="append", help="Limit to this benchmark stem (repeatable)")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="Timed launches per binary and program (default: 10)")
    arguments = parser.parse_args()
    if arguments.runs < 2:
        parser.error("--runs must be at least two for a sample standard deviation")
    repository = Path(__file__).resolve().parent.parent
    binaries = {"original": arguments.reference.resolve(),
                "optimized": arguments.candidate.resolve()}
    if arguments.previous:
        binaries = {"original": binaries["original"], "previous": arguments.previous.resolve(),
                    "optimized": binaries["optimized"]}
    for binary in binaries.values():
        if not binary.is_file():
            raise SystemExit(f"Missing executable: {binary}")
    programs = sorted((repository / "cairo_programs/benchmarks").glob("*.cairo"))
    if arguments.program:
        unknown = set(arguments.program) - {p.stem for p in programs}
        if unknown:
            raise SystemExit(f"Unknown benchmarks: {', '.join(sorted(unknown))}")
        programs = [p for p in programs if p.stem in arguments.program]
    if not programs:
        raise SystemExit("No benchmark sources found")
    for source in programs:
        if not source.with_suffix(".json").is_file():
            raise SystemExit(f"Missing compiled input: {source.with_suffix('.json')}")
    output = arguments.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    data = {
        "platform": platform.platform(), "machine": platform.machine(),
        "python": platform.python_version(),
        "rustc": subprocess.check_output(["rustc", "-vV"], cwd=repository, text=True),
        "base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip(),
        "build_environment": {key: os.environ.get(key) for key in
                              ("RUSTFLAGS", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")},
        "timer": "time.perf_counter_ns around subprocess.run, no shell",
        "runs_per_binary": arguments.runs, "warmups_per_binary": 1,
        "flags": list(FLAGS),
        "binaries": {label: {"path": str(binary), "sha256": digest(binary)}
                     for label, binary in binaries.items()},
        "programs": {source.stem: {"source_sha256": digest(source),
                                   "input_sha256": digest(source.with_suffix(".json")),
                                   "seconds": {label: [] for label in binaries}}
                     for source in programs},
    }
    task_library = arguments.observe_task_memory.resolve() if arguments.observe_task_memory else None
    if task_library:
        data["task_memory_library"] = {"path": str(task_library), "sha256": digest(task_library)}
    if arguments.check_memory or task_library:
        from macos_memory import snapshot
        data["memory_monitor"] = {
            "initial": snapshot().as_dict(), "interval_seconds": 0.25,
            "host_gate": {"min_free_before_launch_bytes": MIN_START_FREE_BYTES,
                          "min_free_during_run_bytes": MIN_RUNNING_FREE_BYTES,
                          "required_pressure_level": 1, "unchanged_counters": list(PAGING_COUNTERS)},
            "host_gate_enforced": task_library is None,
            "max_attempts_per_pair": MAX_MEMORY_ATTEMPTS, "log": "memory-samples.jsonl",
        }
    save(output, data)
    for source in programs:
        name, program = source.stem, source.with_suffix(".json")
        case = data["programs"][name]
        print(f"START {name}", flush=True)
        try:
            expected = None
            for iteration in range(-1, arguments.runs):
                labels = list(binaries)
                shift = iteration % len(labels)
                labels = labels[shift:] + labels[:shift]
                monitored = (memory_checked_runs(labels, binaries, program, iteration, output, task_library, arguments.runs)
                             if arguments.check_memory or task_library else None)
                for label in labels:
                    elapsed, stdout, stderr = (monitored[label] if monitored is not None
                                               else execute(binaries[label], program))
                    if expected is None:
                        expected = stdout, stderr
                        case["stdout_sha256"], case["stderr_sha256"] = (
                            hashlib.sha256(value).hexdigest() for value in expected)
                    if (stdout, stderr) != expected:
                        raise RuntimeError(f"{label} stdout/stderr differs on iteration {iteration}")
                    if iteration >= 0:
                        case["seconds"][label].append(elapsed)
                    print(f"  {label} {'warmup' if iteration < 0 else iteration + 1}: {elapsed:.6f}s", flush=True)
                    save(output, data)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            case["error"] = str(error)
            save(output, data)
            print(f"FAIL {name}: {error}", flush=True)
    failures = [name for name, case in data["programs"].items() if "error" in case]
    if failures:
        raise SystemExit(f"Failed programs: {', '.join(failures)}; full results: {output}")
    assert all(len(samples) == arguments.runs for case in data["programs"].values()
               for samples in case["seconds"].values())
    print(f"PASS all {len(programs)} programs, {len(programs) * arguments.runs * len(binaries)} timed executions: {output}")


if __name__ == "__main__":
    main()
