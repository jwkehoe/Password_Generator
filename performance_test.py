import math
import subprocess
import time


COMMANDS = [
    (
        "python3",
        ["python3", "pasgen.py", "--option", "4", "--count", "50", "--seed", "deadbeef"],
    ),
    ("pyinstaller", ["./pasgen-pyinstaller", "--option", "4", "--count", "25", "--seed", "deadbeef"]),
    ("nuitka", ["./pasgen-nuitka", "--option", "4", "--count", "25", "--seed", "deadbeef"]),
]

ITERATIONS = 10


def percentile(values: list[float], percentile_rank: float) -> float:
    """Simple quantile calculation for a sorted list of floats."""
    if not values:
        raise ValueError("percentile requires at least one value")
    k = (len(values) - 1) * (percentile_rank / 100)
    lower = math.floor(k)
    upper = math.ceil(k)
    sorted_vals = sorted(values)
    if lower == upper:
        return sorted_vals[int(k)]
    lower_val = sorted_vals[lower]
    upper_val = sorted_vals[upper]
    return lower_val + (upper_val - lower_val) * (k - lower)


def measure_first_response(cmd: list[str]) -> float:
    """Return elapsed time from invocation to the first line emitted on stdout."""
    with subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    ) as proc:
        start = time.perf_counter()
        assert proc.stdout is not None
        first_line = proc.stdout.readline()
        first_line_time = time.perf_counter() - start
        proc.communicate()
        return first_line_time


def run():
    for label, cmd in COMMANDS:
        times = []
        print(f"\n=== {label} ===")
        for iteration in range(1, ITERATIONS + 1):
            elapsed = measure_first_response(cmd)
            times.append(elapsed)
            print(f"Iteration {iteration}: {elapsed * 1000:.1f} ms")
        for percentile_rank in (50, 75, 90, 95, 99):
            value_ms = percentile(times, percentile_rank) * 1000
            print(f"P{percentile_rank}: {value_ms:.1f} ms")


if __name__ == "__main__":
    run()
