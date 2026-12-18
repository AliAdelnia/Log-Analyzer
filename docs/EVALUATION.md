# Evaluation and Benchmark

## Datasets

All datasets are in `datasets/`.

### `normal.log`

Fifteen benign HTTP requests from three private IPs (`192.168.1.50`, `192.168.1.60`, `192.168.1.70`). The traffic contains normal pages, one failed login followed by a success, one 404, one 403, and one 301 redirect. It must produce zero alerts.

### `attack.log`

A combined log with several attack sources:

| Source | Activity | Expected alert types |
| --- | --- | --- |
| `203.0.113.10` | 5 failed HTTP logins, success, 20 unique 404 paths | `brute_force`, `successful_login_after_failures`, `possible_path_scanning` |
| `203.0.113.20` | SQL injection, XSS, path traversal, sqlmap user agent | `sql_injection`, `xss`, `path_traversal`, `suspicious_user_agent` |
| `203.0.113.30` | 5 failed SSH logins then accepted password | `ssh_brute_force`, `ssh_login_after_failures` |
| `198.51.100.1` to `.5` | 20 failed HTTP logins across 5 IPs | `distributed_brute_force` |

`labels.json` stores the expected alerts for both datasets. A distributed alert is compared by its sorted `source_ips` list and alert type.

## Metrics

`src/log_analyzer/evaluation.py` compares expected alert keys `(source, alert_type)` with actual pipeline alerts:

- **True positive:** expected alert also detected.
- **False positive:** detected alert not expected.
- **False negative:** expected alert not detected.

```text
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
F1        = 2 * precision * recall / (precision + recall)
```

When a denominator is zero, the value is reported as `0.0`.

Run:

```bash
venv/Scripts/python.exe -m src.log_analyzer.evaluation datasets/labels.json
```

Current result on the included datasets:

| Dataset | Expected | Actual | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| normal | 0 | 0 | 0 | 0 | 0 | 0.0 | 0.0 | 0.0 |
| attack | 10 | 10 | 10 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| **overall** | 10 | 10 | 10 | 0 | 0 | **1.0** | **1.0** | **1.0** |

The normal dataset shows zero false positives. Precision and recall are not defined for a dataset with no positive labels, so its per-dataset metrics are `0.0`; the overall score uses the combined counts.

The command exits with code `1` if any dataset has a missed or unexpected alert. CI runs this command on every push and pull request.

## Benchmark

`src/log_analyzer/benchmark.py` writes a deterministic HTTP log file, runs `analyze_log_file`, and measures:

- elapsed wall time with `time.perf_counter()`
- peak Python allocation with `tracemalloc`
- throughput in lines per second

Run:

```bash
venv/Scripts/python.exe -m src.log_analyzer.benchmark 5000
```

Example result on the development machine (Windows, Python 3.8, with `tracemalloc` enabled):

| Lines | Events | Elapsed | Peak memory | Throughput |
| --- | --- | --- | --- | --- |
| 5000 | 5000 | 1.15 s | 3.4 MB | ~4360 lines/s |

The performance test in `tests/performance/test_performance.py` checks that 3000 lines finish in under 20 seconds and use under 128 MB of Python memory.

## Test Suite

```bash
venv/Scripts/python.exe -m pytest -q
```

Groups:

- **Unit:** parsers, normalizer, detectors, risk scoring, threat analysis, correlation, models, config, logging, reporters, filters, release metadata.
- **Integration:** CLI and pipeline end-to-end on labeled datasets, allowlist behavior, HTML escaping, invalid bytes, API validation.
- **Performance:** large synthetic log time and memory limits.
- **Evaluation:** metric formulas, dataset labels, CLI exit codes.
