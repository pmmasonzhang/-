from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path
import statistics
import time

from .core import generate_recipient_key, generate_sender_key, signcrypt, unsigncrypt


def _summary(values_ns: list[int]) -> tuple[float, float, float]:
    values_ms = [value / 1_000_000 for value in values_ns]
    ordered = sorted(values_ms)
    p95 = ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]
    return statistics.mean(values_ms), statistics.median(values_ms), p95


def run_benchmark(output: str | Path, *, iterations: int = 50, warmup: int = 5, message_sizes=(32, 128, 1024)) -> Path:
    if iterations < 1 or warmup < 0:
        raise ValueError("iterations must be >= 1 and warmup must be >= 0")
    output_path = Path(output)
    sender_private = generate_sender_key()
    recipient_private = generate_recipient_key()
    aad = b"benchmark-v1"
    rows = []
    for size in message_sizes:
        message = b"A" * size
        for _ in range(warmup):
            env = signcrypt(sender_private, recipient_private.public_key(), message, aad=aad)
            unsigncrypt(sender_private.public_key(), recipient_private, env, aad=aad)
        signcrypt_times = []
        envelopes = []
        for _ in range(iterations):
            start = time.perf_counter_ns()
            env = signcrypt(sender_private, recipient_private.public_key(), message, aad=aad)
            signcrypt_times.append(time.perf_counter_ns() - start)
            envelopes.append(env)
        unsigncrypt_times = []
        for env in envelopes:
            start = time.perf_counter_ns()
            recovered = unsigncrypt(sender_private.public_key(), recipient_private, env, aad=aad)
            unsigncrypt_times.append(time.perf_counter_ns() - start)
            if recovered != message:
                raise AssertionError("benchmark round trip failed")
        for operation, values in (("signcrypt", signcrypt_times), ("unsigncrypt", unsigncrypt_times)):
            mean_ms, median_ms, p95_ms = _summary(values)
            rows.append({"operation": operation, "message_size_bytes": size, "iterations": iterations, "mean_ms": f"{mean_ms:.6f}", "median_ms": f"{median_ms:.6f}", "p95_ms": f"{p95_ms:.6f}"})
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["operation", "message_size_bytes", "iterations", "mean_ms", "median_ms", "p95_ms"])
        writer.writeheader()
        writer.writerows(rows)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the educational signcryption benchmark")
    parser.add_argument("--output", default="benchmark_results.csv")
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--warmup", type=int, default=5)
    args = parser.parse_args()
    print(run_benchmark(args.output, iterations=args.iterations, warmup=args.warmup))


if __name__ == "__main__":
    main()
