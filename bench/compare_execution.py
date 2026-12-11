"""Compare public CLI artifacts from two VM engines, including proof-mode output."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile


CASES = (
    ("fibonacci", False),
    ("dict_squash", False),
    ("memcpy_test", False),
    ("poseidon_builtin", False),
    ("relocate_segments", False),
    ("stwo_exclusive_programs/blake2s_opcode_test", False),
    ("proof_programs/fibonacci", True),
    ("proof_programs/bitwise_output", True),
    ("proof_programs/poseidon_hash", True),
    ("proof_programs/relocate_segments", True),
)
ERROR_CASES = ("bad_programs/bad_usort", "bad_programs/bad_dict_update")
GENERIC_NOP = 0x800080008000
OP0_FP_FLAG = 1 << 49


def run_case(binary, source, proof, destination):
    destination.mkdir(parents=True, exist_ok=True)
    command = [
        str(binary), str(source), "--layout", "all_cairo", "--fill-holes", "false",
        "--print_output", "--trace_file", str(destination / "trace.bin"),
        "--memory_file", str(destination / "memory.bin"),
    ]
    if proof:
        command += ["--proof_mode", "--air_public_input", str(destination / "public.json"),
                    "--air_private_input", str(destination / "private.json")]
    else:
        command += ["--cairo_pie_output", str(destination / "program.pie")]
    result = subprocess.run(command, check=False, capture_output=True)
    assert result.returncode == 0, (source, binary, result.returncode, result.stderr.decode())
    return result.stdout


def normalize_private_input(value, root):
    """Only artifact filenames differ; all proof values must compare exactly."""
    result = dict(value)
    for key in ("trace_path", "memory_path"):
        if key in result:
            path = Path(result[key])
            result[key] = str(path.relative_to(root))
    return result


def compare_case(reference, candidate, proof):
    for name in ("trace.bin", "memory.bin"):
        assert (reference / name).read_bytes() == (candidate / name).read_bytes(), name
    if proof:
        assert json.loads((reference / "public.json").read_text()) == json.loads((candidate / "public.json").read_text()), "AIR public input"
        assert normalize_private_input(json.loads((reference / "private.json").read_text()), reference) == normalize_private_input(json.loads((candidate / "private.json").read_text()), candidate), "AIR private input"
    else:
        # ZIP container timestamps are not VM output; compare every member's actual contents.
        with zipfile.ZipFile(reference / "program.pie") as old, zipfile.ZipFile(candidate / "program.pie") as new:
            assert sorted(old.namelist()) == sorted(new.namelist()), "PIE members"
            for name in old.namelist():
                old_data, new_data = old.read(name), new.read(name)
                if name.endswith(".json"):
                    assert json.loads(old_data) == json.loads(new_data), ("PIE", name)
                else:
                    assert old_data == new_data, ("PIE", name)


def compare_instruction_validation(reference, candidate, fixture, root):
    """Compare errors at execution boundaries and permit arbitrary unused data words."""
    program = json.loads(fixture.read_text())
    main = program["identifiers"]["__main__.main"]["pc"]
    fib = program["identifiers"]["__main__.fib"]["pc"]
    cases = (
        ("entry_nop", main, GENERIC_NOP),
        ("called_nop", fib, GENERIC_NOP),
        # Clear the dummy op0's FP flag in an otherwise valid immediate push or jnz.
        ("invalid_push", main, int(program["data"][main], 16) ^ OP0_FP_FLAG),
        ("invalid_jnz", fib, int(program["data"][fib], 16) ^ OP0_FP_FLAG),
        ("unused_nop", None, GENERIC_NOP),
    )
    for name, pc, word in cases:
        data = program["data"].copy()
        if pc is None:
            data.append(hex(word))
        else:
            data[pc] = hex(word)
        case_dir = root / name
        case_dir.mkdir(parents=True)
        source = case_dir / "program.json"
        source.write_text(json.dumps({**program, "data": data}))
        observations = []
        for label, binary in (("reference", reference), ("candidate", candidate)):
            destination = case_dir / label
            destination.mkdir()
            result = subprocess.run(
                [str(binary), str(source), "--layout", "all_cairo", "--print_output",
                 "--trace_file", str(destination / "trace"), "--memory_file", str(destination / "memory")],
                capture_output=True, timeout=30,
            )
            files = {path.name: path.read_bytes() for path in destination.iterdir()}
            observations.append((result.returncode, result.stdout, result.stderr, files))
        assert observations[0] == observations[1], f"{name}: exit, diagnostics or artifacts differ"
        status, _, error, files = observations[0]
        if pc is None:
            assert status == 0 and files.keys() == {"memory", "trace"}, name
        else:
            message = f"Unsupported generic instruction at pc 0:{pc}: {word:#x}".encode()
            assert status != 0 and message in error and not files, (name, error)
        print(f"PASS {name}: exit, diagnostics and artifact bytes", flush=True)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--check-upstream-instructions", action="store_true",
                        help="Also check upstream main's rejection of executed generic instructions")
    arguments = parser.parse_args()
    repository = Path(__file__).resolve().parent.parent
    reference, candidate = arguments.reference.resolve(), arguments.candidate.resolve()
    with tempfile.TemporaryDirectory(prefix="cairo-vm-compat-") as temporary:
        output = (arguments.output_dir or Path(temporary)).resolve()
        for name, proof in CASES:
            source = repository / "cairo_programs" / f"{name}.json"
            case = name.replace("/", "_")
            old, new = output / "reference" / case, output / "candidate" / case
            old_stdout = run_case(reference, source, proof, old)
            new_stdout = run_case(candidate, source, proof, new)
            assert old_stdout == new_stdout, (name, "program output")
            compare_case(old, new, proof)
            print(f"PASS {name}: trace, memory, {'AIR inputs' if proof else 'PIE'}, output", flush=True)
        for name in ERROR_CASES:
            source = repository / "cairo_programs" / f"{name}.json"
            results = [subprocess.run([str(binary), str(source), "--layout", "all_cairo"], capture_output=True) for binary in (reference, candidate)]
            assert results[0].returncode != 0, (name, "reference unexpectedly succeeded")
            assert (results[0].returncode, results[0].stdout, results[0].stderr) == (results[1].returncode, results[1].stdout, results[1].stderr), (name, "error/traceback mismatch")
            print(f"PASS {name}: failure status, output, error and traceback", flush=True)
        if arguments.check_upstream_instructions:
            count = compare_instruction_validation(
                reference, candidate, repository / "cairo_programs/fibonacci.json", output / "instruction_validation"
            )
            print(f"All {count} instruction validation comparisons passed.")
    print(f"All {len(CASES)} artifact and {len(ERROR_CASES)} error comparisons passed.")


if __name__ == "__main__":
    main()
