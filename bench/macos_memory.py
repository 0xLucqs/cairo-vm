"""Small, fail-closed macOS memory-pressure sampler for benchmark runs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
import subprocess
import threading
import time
from typing import Callable, Mapping


SAMPLE_INTERVAL_SECONDS = 0.250
VM_STAT = "/usr/bin/vm_stat"
SYSCTL = "/usr/sbin/sysctl"


class MemorySampleError(RuntimeError):
    """Raised when macOS does not provide a complete, parseable sample."""


@dataclass(frozen=True)
class MemorySnapshot:
    monotonic_ns: int
    pressure_level: int
    page_size: int
    free_pages: int
    speculative_pages: int
    compressed_pages: int
    compressions: int
    decompressions: int
    swapins: int
    swapouts: int
    pageouts: int
    swap_used_mib: float

    def as_dict(self) -> dict[str, int | float]:
        return asdict(self)


def _integer(value: str, name: str) -> int:
    value = value.strip().rstrip(".")
    if not re.fullmatch(r"\d+", value):
        raise MemorySampleError(f"invalid {name}: {value!r}")
    return int(value)


def _vm_stat_value(lines: Mapping[str, str], name: str) -> int:
    try:
        return _integer(lines[name], name)
    except KeyError as error:
        raise MemorySampleError(f"missing vm_stat metric: {name}") from error


def parse_vm_stat(text: str) -> dict[str, int]:
    """Parse the page size and required counters from ``vm_stat`` output."""
    page_match = re.search(r"page size of (\d+) bytes", text)
    if not page_match:
        raise MemorySampleError("missing vm_stat page size")
    values: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^([^:]+):\s*(\d+\.?)\s*$", line)
        if match:
            values[match.group(1).strip()] = match.group(2)
    required = {
        "free_pages": "Pages free",
        "speculative_pages": "Pages speculative",
        "compressed_pages": "Pages occupied by compressor",
        "compressions": "Compressions",
        "decompressions": "Decompressions",
        "swapins": "Swapins",
        "swapouts": "Swapouts",
        "pageouts": "Pageouts",
    }
    result = {"page_size": int(page_match.group(1))}
    for output_name, input_name in required.items():
        result[output_name] = _vm_stat_value(values, input_name)
    return result


def parse_pressure(text: str) -> int:
    """Parse ``sysctl -n kern.memorystatus_vm_pressure_level`` output."""
    return _integer(text, "pressure_level")


def parse_swapusage(text: str) -> float:
    """Return used swap in MiB from ``sysctl -n vm.swapusage`` output."""
    match = re.search(r"\bused\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT])", text, re.IGNORECASE)
    if not match:
        raise MemorySampleError("missing or invalid swap usage")
    value = float(match.group(1))
    multiplier = {"K": 1 / 1024, "M": 1, "G": 1024, "T": 1024 * 1024}[match.group(2).upper()]
    return value * multiplier


def _command(path: str, *arguments: str) -> str:
    try:
        return subprocess.check_output([path, *arguments], text=True, stderr=subprocess.STDOUT)
    except (OSError, subprocess.SubprocessError) as error:
        raise MemorySampleError(f"failed to run {path}: {error}") from error


def snapshot() -> MemorySnapshot:
    """Capture one complete macOS memory snapshot, or fail closed."""
    vm = parse_vm_stat(_command(VM_STAT))
    pressure = parse_pressure(_command(SYSCTL, "-n", "kern.memorystatus_vm_pressure_level"))
    swap = parse_swapusage(_command(SYSCTL, "-n", "vm.swapusage"))
    return MemorySnapshot(monotonic_ns=time.monotonic_ns(), pressure_level=pressure, swap_used_mib=swap, **vm)


class MemoryMonitor:
    """Capture synchronous endpoints and periodic samples in a background thread."""

    def __init__(self, interval_seconds: float = SAMPLE_INTERVAL_SECONDS,
                 sampler: Callable[[], MemorySnapshot] = snapshot):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self.interval_seconds = interval_seconds
        self.sampler = sampler
        self.samples: list[MemorySnapshot] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None

    def __enter__(self) -> "MemoryMonitor":
        self.samples.append(self.sampler())
        self._thread = threading.Thread(target=self._run, name="macos-memory-monitor")
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            while not self._stop.wait(self.interval_seconds):
                self.samples.append(self.sampler())
        except BaseException as error:  # retain worker failures for the owner thread
            self._error = error
            self._stop.set()

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        last_error = None
        try:
            self.samples.append(self.sampler())
        except BaseException as error:
            last_error = error
        if self._error is not None and exc_type is None:
            raise MemorySampleError("background memory sampling failed") from self._error
        if last_error is not None and exc_type is None:
            raise MemorySampleError("final memory sampling failed") from last_error
        return False


__all__ = [
    "MemoryMonitor",
    "MemorySampleError",
    "MemorySnapshot",
    "parse_pressure",
    "parse_swapusage",
    "parse_vm_stat",
    "snapshot",
]
