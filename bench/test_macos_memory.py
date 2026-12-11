from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from macos_memory import (
    MemoryMonitor, MemorySampleError, MemorySnapshot, parse_pressure, parse_swapusage,
    parse_vm_stat,
)
from run_full_suite import memory_checked_runs, memory_rejections, observe_task


VM_STAT = """Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 100.\nPages speculative: 20.\nPages occupied by compressor: 30.\nCompressions: 40.\nDecompressions: 5.\nSwapins: 6.\nSwapouts: 7.\nPageouts: 8.\n"""


class ParsingTests(unittest.TestCase):
    def test_vm_stat_fixture(self):
        self.assertEqual(parse_vm_stat(VM_STAT), {
            "page_size": 4096, "free_pages": 100, "speculative_pages": 20,
            "compressed_pages": 30, "compressions": 40, "decompressions": 5,
            "swapins": 6, "swapouts": 7, "pageouts": 8,
        })

    def test_swap_units(self):
        self.assertEqual(parse_pressure("2\n"), 2)
        self.assertAlmostEqual(parse_swapusage("total = 4.00G  used = 1.50G  free = 2.50G"), 1536.0)

    def test_missing_metric_fails_closed(self):
        with self.assertRaises(MemorySampleError):
            parse_vm_stat(VM_STAT.replace("Pageouts: 8.\n", ""))
        with self.assertRaises(MemorySampleError):
            parse_swapusage("total = 1G")


class MonitorTests(unittest.TestCase):
    def test_endpoints_and_samples(self):
        counter = iter(range(10))
        sampled = threading.Event()

        def sample():
            value = next(counter)
            if value == 1:
                sampled.set()
            return value

        with MemoryMonitor(0.001, sampler=sample) as monitor:
            self.assertTrue(sampled.wait(1))
        self.assertGreaterEqual(len(monitor.samples), 3)
        self.assertEqual(monitor.samples[0], 0)
        self.assertEqual(monitor.samples[-1], max(monitor.samples))

    def test_worker_failure_is_raised_on_exit(self):
        failed = threading.Event()

        def sample():
            if not hasattr(sample, "called"):
                sample.called = True
                return 1
            failed.set()
            raise ValueError("fixture failure")

        with self.assertRaises(MemorySampleError):
            with MemoryMonitor(0.001, sampler=sample):
                self.assertTrue(failed.wait(1))


class BenchmarkMemoryTests(unittest.TestCase):
    def setUp(self):
        self.sample = MemorySnapshot(0, 1, 16384, 500000, 0, 1000, 10, 20, 1, 2, 3, 3000)

    def test_existing_swap_is_allowed_but_new_paging_and_pressure_are_rejected(self):
        before = self.sample.as_dict()
        self.assertEqual(memory_rejections([before, before], [before]), [])
        for key in ["swapins", "swapouts", "compressions", "pageouts", "pressure_level"]:
            changed = dict(before, **{key: before[key] + 1})
            self.assertTrue(memory_rejections([before, changed, before], [before]), key)
        self.assertTrue(memory_rejections([before], [dict(before, free_pages=1)]))
        self.assertTrue(memory_rejections([before, dict(before, free_pages=1)], [before]))

    def test_retries_both_binaries_in_the_original_order(self):
        samples = iter([[self.sample, replace(self.sample, monotonic_ns=1, swapins=2)],
                        [self.sample, self.sample]])
        class FakeMonitor:
            def __enter__(self):
                self.samples = next(samples)
                return self
            def __exit__(self, *_):
                pass
        values = [(v, b"out", b"") for v in [10, 20, 1, 2]]
        with TemporaryDirectory() as folder, patch("macos_memory.MemoryMonitor", FakeMonitor), \
                patch("macos_memory.snapshot", return_value=self.sample), \
                patch("run_full_suite.execute", side_effect=values) as run, \
                patch("run_full_suite.time.sleep"):
            binaries = {"original": "a", "optimized": "b"}
            results = memory_checked_runs(list(binaries), binaries, Path("program.json"), 0, Path(folder))
            self.assertEqual([c.args[0] for c in run.call_args_list], ["a", "b", "a", "b"])
            self.assertEqual([r[0] for r in results.values()], [1, 2])
            records = [json.loads(line) for line in (Path(folder) / "memory-samples.jsonl").read_text().splitlines()]
            self.assertEqual([r["rejected"] for r in records], [["swapins changed"], []])

    def test_fixed_sample_keeps_flagged_pairs_and_matching_idle_control(self):
        baseline = replace(self.sample, free_pages=2048)
        end = replace(baseline, monotonic_ns=2_000_000_000, swapins=10)
        measured = [(baseline, end), (end, replace(end, monotonic_ns=4_000_000_000))]

        def fake_monitor():
            return MemoryMonitor(interval_seconds=30, sampler=iter(measured.pop(0)).__next__)

        results = [((seconds, b"out", b""), [{"pid": pid}]) for seconds, pid in [(1, 21), (2, 22)]]
        with TemporaryDirectory() as folder, patch("macos_memory.MemoryMonitor", fake_monitor), \
                patch("macos_memory.snapshot", return_value=baseline), \
                patch("run_full_suite.observe_task", side_effect=results) as observe, \
                patch("run_full_suite.time.sleep") as sleep:
            path = Path(folder)
            binaries = {"original": "a", "optimized": "b"}
            actual = memory_checked_runs(list(binaries), binaries, Path("program.json"), -1,
                                         path, Path("observer.dylib"))
            self.assertEqual(observe.call_count, 2)
            self.assertEqual([seconds for seconds, _, _ in actual.values()], [1, 2])
            record = json.loads((path / "memory-samples.jsonl").read_text())
            self.assertEqual(record["rejected"], [])
            self.assertIn("swapins changed", record["host_gate_flags"])
            self.assertIn("less than 6 GiB free before launch", record["host_gate_flags"])
            self.assertEqual(record["tasks"]["optimized"], [{"pid": 22}])
            control = json.loads((path / "idle-controls.jsonl").read_text())
            self.assertEqual(control["duration_seconds"], 2)
            self.assertEqual(control["samples"][-1]["monotonic_ns"], 4_000_000_000)
            sleep.assert_called_once_with(2)

    def test_task_observation_fails_if_either_counter_read_failed(self):
        samples = [{"phase": "start", "pid": 42, "return_status": 0},
                   {"phase": "end", "pid": 42, "return_status": -1}]
        def fake_execute(binary, program, env):
            Path(env["CAIRO_BENCH_TASK_MEMORY"]).write_text("\n".join(map(json.dumps, samples)))
            return 0.1, b"", b""
        with patch("run_full_suite.execute", side_effect=fake_execute):
            with self.assertRaises(RuntimeError):
                observe_task("program", "input", Path("observer.dylib"))
            samples[1]["return_status"] = 0
            result, saved = observe_task("program", "input", Path("observer.dylib"))
            self.assertEqual(saved, samples)
            self.assertEqual(result, (0.1, b"", b""))


if __name__ == "__main__":
    unittest.main()
