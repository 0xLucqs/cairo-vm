"""Compare full proof artifacts for every benchmark using bounded-memory FIFO hashing."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from compare_execution import normalize_private_input


TIMEOUT_SECONDS = 300
PIPE_READER = """
import hashlib, json, sys
digest = hashlib.sha256()
length = 0
with open(sys.argv[1], 'rb', buffering=0) as source:
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
        length += len(chunk)
print(json.dumps({'bytes': length, 'sha256': digest.hexdigest()}))
"""


def digest_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def run(binary, source, directory):
    directory.mkdir()
    pipes = [directory / name for name in ("trace.bin", "memory.bin")]
    readers = []
    try:
        for pipe in pipes:
            os.mkfifo(pipe)
            readers.append(subprocess.Popen(
                [sys.executable, "-c", PIPE_READER, str(pipe)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ))
        command = [str(binary), str(source), "--proof_mode", "--layout", "starknet_with_keccak",
                   "--print_output", "--trace_file", str(pipes[0]), "--memory_file", str(pipes[1]),
                   "--air_public_input", str(directory / "public.json"),
                   "--air_private_input", str(directory / "private.json")]
        result = subprocess.run(command, capture_output=True, timeout=TIMEOUT_SECONDS)
        if result.returncode:
            raise RuntimeError(f"{source.stem}: CLI exited {result.returncode}: "
                               f"{result.stderr.decode(errors='replace')}")
        artifacts = {}
        for name, reader in zip(("trace", "memory"), readers):
            output, error = reader.communicate(timeout=TIMEOUT_SECONDS)
            if reader.returncode:
                raise RuntimeError(f"{source.stem}: {name} reader failed: {error.decode(errors='replace')}")
            artifacts[name] = json.loads(output)
        artifacts["stdout"] = hashlib.sha256(result.stdout).hexdigest()
        artifacts["stderr"] = hashlib.sha256(result.stderr).hexdigest()
        artifacts["public"] = json.loads((directory / "public.json").read_text())
        artifacts["private"] = normalize_private_input(
            json.loads((directory / "private.json").read_text()), directory)
        return artifacts
    finally:
        for reader in readers:
            if reader.poll() is None:
                reader.terminate()
            reader.communicate(timeout=TIMEOUT_SECONDS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not hasattr(os, "mkfifo"):
        raise SystemExit("This comparator requires POSIX named pipes")
    if args.output.exists():
        raise SystemExit(f"Output already exists: {args.output}")
    repository = Path(__file__).resolve().parent.parent
    programs = sorted((repository / "cairo_programs/benchmarks").glob("*.cairo"))
    binaries = [args.reference.resolve(), args.candidate.resolve()]
    report = {"binaries": {str(binary): hashlib.sha256(binary.read_bytes()).hexdigest()
                           for binary in binaries}, "cases": {}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for source in programs:
        with tempfile.TemporaryDirectory(prefix="cairo-vm-proof-compat-") as temporary:
            root = Path(temporary).resolve()
            old, new = [run(binary, source.with_suffix(".json"), root / name)
                        for binary, name in zip(binaries, ("reference", "candidate"))]
            for key in old:
                if old[key] != new[key]:
                    raise AssertionError(f"{source.stem}: {key} mismatch")
            report["cases"][source.stem] = {
                **{key: old[key] for key in ("trace", "memory", "stdout", "stderr")},
                "public_sha256": digest_json(old["public"]),
                "private_sha256": digest_json(old["private"]),
                "input_sha256": hashlib.sha256(source.with_suffix(".json").read_bytes()).hexdigest(),
            }
            args.output.write_text(json.dumps(report, indent=2) + "\n")
            print(f"PASS {source.stem}: trace/memory SHA256 and sizes, AIR inputs, stdout/stderr", flush=True)
    assert len(report["cases"]) == len(programs) and programs
    print(f"PASS all {len(programs)} proof programs; report: {args.output}")


if __name__ == "__main__":
    main()
