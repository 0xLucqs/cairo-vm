"""Compare secure Cairo PIE replay using two release CLI Cargo build logs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import time
from zipfile import ZipFile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(log, binary):
    artifacts = {}
    for line in log.read_text().splitlines():
        item = json.loads(line)
        if item["reason"] == "compiler-artifact":
            artifacts[item["target"]["name"]] = Path(item["filenames"][0])
    cli = artifacts["cairo-vm-cli"]
    subprocess.run([
        "rustc", "--edition=2021", "-O", "-Clto=fat", "-L", f"dependency={cli.parent}/deps",
        "--extern", f"cairo_vm={artifacts['cairo_vm']}",
        "--extern", f"mimalloc={artifacts['mimalloc']}",
        Path(__file__).with_name("replay.rs"), "-o", binary,
    ], check=True)
    return cli, binary


def contents(path):
    with ZipFile(path) as archive:
        return {key: json.loads(archive.read(key)) if key.endswith(".json") else archive.read(key)
                for key in archive.namelist()}


def command(cli, pie):
    return [cli, pie, "--run_from_cairo_pie", "--layout", "all_cairo", "--print_output"]


def check(pie, programs, dest):
    original = contents(pie)
    resources = original["execution_resources.json"]
    results = {"input_sha256": sha(pie), "steps": resources["n_steps"],
               "input_holes": resources["n_memory_holes"]}
    for name, (cli, _) in programs.items():
        path = dest / name
        path.mkdir(exist_ok=True)
        with (path / "stdout").open("wb") as stream:
            subprocess.run(command(cli, pie) + [
                "--trace_file", path / "trace", "--memory_file", path / "memory",
                "--cairo_pie_output", path / "pie.zip",
            ], check=True, stdout=stream)
        if (path / "trace").stat().st_size != results["steps"] * 24:
            raise ValueError(f"{name}: incorrect trace length for {pie}")
        for key in ("trace", "memory", "stdout"):
            digest = sha(path / key)
            if results.setdefault(key, digest) != digest:
                raise ValueError(f"{name}: mismatching {key} for {pie}")
        regenerated = contents(path / "pie.zip")
        if name == "main":
            reference = regenerated
        elif regenerated != reference:
            raise ValueError(f"VMs emitted different PIE contents for {pie}")
    results["replay_holes"] = reference["execution_resources.json"]["n_memory_holes"]
    resources["n_memory_holes"] = results["replay_holes"]
    if original != reference:
        raise ValueError(f"PIE changed beyond memory hole accounting for {pie}")
    return results


def measure(pair, pie, mode, iterations):
    cli, replay = pair
    if mode == "decoded":
        return int(subprocess.check_output([replay, pie, str(iterations)])) / 1e6
    args = command(cli, pie)
    if mode == "export":
        args += ["--trace_file", os.devnull, "--memory_file", os.devnull]
    start = time.perf_counter_ns()
    subprocess.run(args, stdout=subprocess.DEVNULL, check=True)
    return (time.perf_counter_ns() - start) / 1e6


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("main", type=Path)
    parser.add_argument("rewrite", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("pies", type=Path, nargs="+")
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--task-memory", type=Path, help="macos_task_memory.c compiled as a dylib")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if len({pie.stem for pie in args.pies}) != len(args.pies):
        parser.error("input names must be distinct")
    args.output.mkdir(parents=True, exist_ok=True)
    programs = {}
    for name in ("main", "rewrite"):
        binary = args.output / name
        log = getattr(args, name)
        programs[name] = build(log, binary)
    if args.task_memory:
        os.environ["DYLD_INSERT_LIBRARIES"] = str(args.task_memory.resolve())
        os.environ["CAIRO_BENCH_TASK_MEMORY"] = str(args.output.resolve() / "task.jsonl")
    results = {"cli_sha256": {k: sha(v[0]) for k, v in programs.items()}, "cases": {}}
    for pie in args.pies:
        dest = args.output / pie.stem
        dest.mkdir(exist_ok=True)
        case = check(pie, programs, dest)
        results["cases"][pie.stem] = case
        iterations = max(1, 500_000 // case["steps"])
        case["iterations_per_decoded_sample"] = iterations
        for mode in ("decoded", "cli", "export"):
            samples = {name: [] for name in programs}
            for run in range(-2, args.rounds):
                for name in reversed(programs) if run % 2 else programs:
                    ms = measure(programs[name], pie, mode, iterations)
                    if run >= 0:
                        samples[name].append(ms)
            case[mode] = samples
            a, b = map(median, samples.values())
            print(f"{pie.stem} {mode}: {a:.3f} ms -> {b:.3f} ms, {a/b:.3f}x", flush=True)
        (args.output / "samples.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
