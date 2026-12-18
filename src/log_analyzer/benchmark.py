import json
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from src.log_analyzer.pipeline import analyze_log_file


def generate_log_file(file_path, line_count=10000):
    """Write a deterministic synthetic HTTP log file."""

    file_path = Path(file_path)
    paths = [
        "/",
        "/products",
        "/about",
        "/contact",
        "/static/site.css",
        "/account",
        "/search?q=book",
        "/cart"
    ]
    ips = [
        "192.168.1.{}".format(index)
        for index in range(10, 30)
    ]

    with open(file_path, "w", encoding="utf-8") as log_file:
        for index in range(line_count):
            hour = 10 + (index // 3600) % 10
            minute = (index // 60) % 60
            second = index % 60
            ip = ips[index % len(ips)]
            path = paths[index % len(paths)]
            status = 200

            if index % 997 == 0:
                path = "/login"
                status = 401

            log_file.write(
                '{} - - [11/Dec/2026:{:02d}:{:02d}:{:02d}] '
                '"GET {} HTTP/1.1" {} 512 "-" "Mozilla/5.0"\n'.format(
                    ip,
                    hour,
                    minute,
                    second,
                    path,
                    status
                )
            )

    return file_path


def benchmark_analysis(line_count=10000, log_file=None):
    """Measure analysis time and peak Python memory for a synthetic log."""

    if log_file is not None:
        generate_log_file(log_file, line_count)
        return _measure(log_file, line_count)

    with tempfile.TemporaryDirectory() as temp_dir:
        generated = Path(temp_dir) / "benchmark.log"
        generate_log_file(generated, line_count)
        return _measure(generated, line_count)


def _measure(log_file, line_count):
    tracemalloc.start()
    started_at = time.perf_counter()

    try:
        result = analyze_log_file(str(log_file))
        elapsed_seconds = time.perf_counter() - started_at
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    return {
        "line_count": line_count,
        "total_events": result["total_events"],
        "total_alerts": result["total_alerts"],
        "elapsed_seconds": round(elapsed_seconds, 4),
        "peak_memory_bytes": peak_bytes,
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
        "lines_per_second": round(
            line_count / elapsed_seconds, 1
        ) if elapsed_seconds > 0 else 0.0
    }


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    line_count = 10000

    if argv:
        line_count = int(argv[0])

    print(json.dumps(benchmark_analysis(line_count), indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
