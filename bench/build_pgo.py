"""Build a native Cairo VM CLI using profiles from the repository's benchmark programs."""

import os
from pathlib import Path
import subprocess
import time


TRAINING_PROGRAMS = (
    "big_fibonacci", "memory_integration_benchmark", "dict_integration_benchmark",
    "poseidon_integration_benchmark", "keccak_integration_benchmark",
)


def build(repository, directory, flags):
    environment = os.environ.copy()
    environment.update(RUSTFLAGS=flags, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1",
                       CARGO_TARGET_DIR=str(repository / "target" / directory))
    subprocess.run(["cargo", "build", "--release", "-p", "cairo-vm-cli"],
                   cwd=repository, env=environment, check=True)
    return repository / "target" / directory / "release" / "cairo-vm-cli"


def main():
    repository = Path(__file__).resolve().parent.parent
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=repository, text=True).strip())
    version = subprocess.check_output(["rustc", "-vV"], cwd=repository, text=True)
    host = next(line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: "))
    merger = sysroot / "lib" / "rustlib" / host / "bin" / "llvm-profdata"
    if not merger.is_file():
        raise SystemExit("Install matching tools first: rtk proxy rustup component add llvm-tools")
    sources = [repository / "cairo_programs" / "benchmarks" / f"{name}.json" for name in TRAINING_PROGRAMS]
    if not all(source.is_file() for source in sources):
        raise SystemExit("Generate fixtures first: rtk proxy make cairo_bench_programs")
    profiles = repository / "target" / "pgo-balanced-data"
    profiles.mkdir(parents=True, exist_ok=True)
    binary = build(repository, "pgo-generate", f"-Ctarget-cpu=native -Cprofile-generate={profiles}")
    # Keep workload profiles only; instrumented build scripts may also emit profiles.
    for old in profiles.glob("*.profraw"):
        old.unlink()
    environment = os.environ.copy()
    environment["LLVM_PROFILE_FILE"] = str(profiles / "%p-%m.profraw")
    for source in sources:
        for proof_mode in (False, True):
            for trace_enabled in (False, True):
                layout = "starknet_with_keccak" if proof_mode else "all_cairo"
                command = [str(binary), str(source), "--layout", layout]
                if proof_mode:
                    command += ["--proof_mode", "--memory_file", os.devnull]
                else:
                    command += ["--fill-holes", "false"]
                if trace_enabled:
                    command += ["--trace_file", os.devnull]
                subprocess.run(command, env=environment, check=True)
                print(f"Profiled {source.stem}, proof={proof_mode}, trace={trace_enabled}", flush=True)
    raw = sorted(profiles.glob("*.profraw"))
    if not raw:
        raise SystemExit("Training produced no profiles")
    # A unique profile pathname forces Cargo to rebuild when the training data changes.
    merged = profiles / f"merged-{time.time_ns()}.profdata"
    subprocess.run([str(merger), "merge", "-o", str(merged), *(str(path) for path in raw)], check=True)
    output = build(repository, "pgo", f"-Ctarget-cpu=native -Cprofile-use={merged}")
    print(f"Built {output}")


if __name__ == "__main__":
    main()
