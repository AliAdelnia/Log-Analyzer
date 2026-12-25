# Log Analyzer

Log Analyzer is a security log analysis tool written in Python. It parses web access logs and SSH authentication logs, detects attacks, calculates risk, correlates alerts into attack chains, and produces text, JSON, CSV, and HTML reports. It also exposes a small REST API.

**Version:** 1.0.0  
**Python:** 3.8 or newer  
**Runtime dependencies:** none (standard library only)

## Features

- **Log parsing and normalization:** Apache/combined HTTP access logs and OpenSSH authentication logs. Invalid lines and invalid UTF-8 bytes are counted as malformed.
- **Detectors:**
  - HTTP brute force
  - Successful login after failed attempts
  - Distributed brute force across multiple IPs
  - Suspicious IP behavior: high request rate, excessive 403 responses, path scanning
  - SQL injection, XSS, path traversal in request resources
  - Suspicious user agents (sqlmap, nikto, nmap, and others)
  - SSH brute force and SSH login after failures
  - Allowlist and blocklist policy checks
- **Risk scoring:** score from 0 to 100 with `low`, `medium`, `high`, and `critical` levels and a response recommendation.
- **Threat analysis:** alerts grouped per source IP into threats with shared evidence.
- **Correlation engine:** alerts and events are linked per IP inside a configurable time window. The engine finds multi-stage chains with stages such as `credential_access`, `account_compromise`, `reconnaissance`, and `exploitation`, and builds an attack timeline.
- **Reports:** text, JSON, CSV, and HTML output.
- **CLI:** report format selection, allowlist and blocklist, custom configuration, report filters (`--ip`, `--alert-type`, `--min-severity`), verbose logging, and log file output. An interactive mode guides you step by step when you do not pass a log file.
- **REST API:** analyze a log file over HTTP and return JSON, CSV, or HTML.
- **Evaluation:** labeled normal and attack datasets with precision, recall, and F1 score.
- **Performance benchmark:** measures elapsed time and peak Python memory.

## Quick Start

```bash
python -m venv venv

# Windows
venv\Scripts\python.exe -m pip install .
venv\Scripts\python.exe -m log_analyzer.main data/sample.log

# Linux / macOS
venv/bin/python -m pip install .
venv/bin/python -m log_analyzer.main data/sample.log
```

For development, install the package in editable mode with the test dependency: `pip install -e ".[test]"`. Editable mode needs pip 21.3 or newer. A venv from Python 3.8 can come with an older pip; in that case run `venv/Scripts/python.exe -m pip install --upgrade "pip<25"` first.

Other examples use the Windows path `venv/Scripts/python.exe`. On Linux or macOS, replace it with `venv/bin/python`.

Show a JSON report:

```bash
venv/Scripts/python.exe -m log_analyzer.main data/sample.log --format json
```

Save an HTML report:

```bash
venv/Scripts/python.exe -m log_analyzer.main data/sample.log --format html --output report.html
```

## CLI Usage

```text
python -m log_analyzer.main <log_file> [options]
```

Run the command without a log file to start interactive mode. The tool shows the help text, then asks for the log file, the report format, and an optional output path:

```bash
python -m log_analyzer.main
```

```text
usage: Log Analyzer [-h] [--format {text,json,csv,html}] [--output OUTPUT]
...

Interactive mode. Press Enter without a path to exit.

Log file path: data/sample.log
Report format [1=text, 2=json, 3=csv, 4=html] (default: 1): 2
Save report to a file (press Enter to print to the console): report.json
Report saved successfully: report.json
```

Press Enter without a path to exit interactive mode. To see the full option list at any time, run `python -m log_analyzer.main --help`.

| Option | Description |
| --- | --- |
| `--format {text,json,csv,html}` | Output format. Default: `text`. |
| `--output PATH` | Save the report to a file. |
| `--allowlist IP[,IP...]` | Ignore events from these IPs or CIDR ranges. |
| `--blocklist IP[,IP...]` | Flag activity from these IPs or CIDR ranges. |
| `--config PATH` | Load detector and correlation settings from a JSON file. |
| `--ip IP[,IP...]` | Only include these source IPs in the report. |
| `--alert-type TYPE[,TYPE...]` | Only include these alert types in the report. |
| `--min-severity {low,medium,high,critical}` | Only include alerts at or above this severity. |
| `--verbose` | Log progress messages to stderr. |
| `--log-file PATH` | Write log messages to a file. |

Examples:

```bash
# Filter report output
python -m log_analyzer.main data/sample.log --format json \
  --ip 192.168.1.10 --min-severity high

# Use custom thresholds
python -m log_analyzer.main data/sample.log --config config/default.json --verbose
```

Exit codes: `0` on success, `1` on input, config, or output errors.

## Configuration

Default settings are in `config/default.json`. A custom config file only needs the values you want to change; missing values come from the defaults.

```json
{
    "detectors": {
        "brute_force": {
            "threshold": 5,
            "window_seconds": 60
        },
        "suspicious_ip": {
            "request_threshold": 100,
            "not_found_threshold": 20,
            "forbidden_threshold": 10,
            "window_seconds": 60,
            "unique_path_threshold": 8
        }
    },
    "correlation": {
        "window_seconds": 1800
    }
}
```

All settings must be positive numbers. Unknown sections, detectors, or settings raise a configuration error. Supported detectors: `brute_force`, `successful_login`, `distributed_attack`, `suspicious_ip`, `ssh_brute_force`, `ssh_successful_login`.

## REST API

Start the server:

```bash
venv/Scripts/python.exe -m log_analyzer.api --host 127.0.0.1 --port 8080
```

Options:

| Option | Description |
| --- | --- |
| `--host` | Host to bind. Default: `127.0.0.1`. |
| `--port` | Port to bind. Default: `8080`. |
| `--allowed-dir PATH` | Directory the API may read log and config files from. Default: current directory. |
| `--token TOKEN` | Require this bearer token on `/analyze`. Default: `LOG_ANALYZER_API_TOKEN` environment variable. |

File access: the API only reads files inside the allowed directory. Paths outside it are rejected with status `403`, including symlinks that point outside it.

Authentication: the API binds to `127.0.0.1` by default and a token is optional on local hosts. If `--host` is not `127.0.0.1`, `localhost`, or `::1`, the server refuses to start without a token. To require a token, set `--token` or the `LOG_ANALYZER_API_TOKEN` environment variable. Then every `POST /analyze` request needs the header `Authorization: Bearer <token>`. `GET /health` stays open.

Limits: request body is limited to 1 MB (`413`), log files to 50 MB (`413`), and each client connection has a 30 second timeout. For a public deployment, put the API behind a reverse proxy such as Nginx with HTTPS.

```bash
export LOG_ANALYZER_API_TOKEN=your-secret-token
curl -X POST http://127.0.0.1:8080/analyze \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $LOG_ANALYZER_API_TOKEN" \
  -d '{"log_file": "data/sample.log", "format": "json"}'
```

On Windows use `set LOG_ANALYZER_API_TOKEN=your-secret-token`.

Endpoints:

- `GET /health` returns `{"status": "ok"}`.
- `POST /analyze` analyzes one log file or one block of log text.

Send exactly one of `log_file` or `log_content`.

Request body fields for `POST /analyze`:

| Field | Required | Description |
| --- | --- | --- |
| `log_file` | yes* | Path to the log file. Must be inside `--allowed-dir`. |
| `log_content` | yes* | Raw log text. Use this instead of `log_file`, for example when the browser uploads a file. |
| `allowlist`, `blocklist` | no | Lists of IPs or CIDR ranges. |
| `config_file` | no | Path to a JSON config file. Must be inside `--allowed-dir`. |
| `source_ips`, `alert_types` | no | Report filters. |
| `min_severity` | no | Minimum alert severity. |
| `format` | no | `json` (default), `csv`, or `html`. |

Example:

```bash
curl -X POST http://127.0.0.1:8080/analyze \
  -H "Content-Type: application/json" \
  -d '{"log_file": "data/sample.log", "format": "json"}'
```

Error responses use JSON `{"error": "..."}` with status `400` for invalid requests or config, `401` for a missing or invalid token, `403` for permission errors or files outside the allowed directory, `404` for missing files or routes, `411` for a missing `Content-Length`, `413` for a body or log file that is too large, and `500` for unexpected errors.

## Web Interface

Start the API server and open `http://127.0.0.1:8080/` in a browser:

```bash
venv/Scripts/python.exe -m log_analyzer.api --allowed-dir .
```

The page lets you:

1. Choose a log file from your computer.
2. Choose the report format: JSON, text, CSV, or HTML.
3. Click **Analyze** and read the report on the same page.

The browser reads the file and sends its text in the `log_content` field, so the file does not need to be inside `--allowed-dir`. The request body limit is still 1 MB.

### Web interface with a token

If the server requires a token, start it with `--token` or with the `LOG_ANALYZER_API_TOKEN` environment variable:

```bash
venv/Scripts/python.exe -m log_analyzer.api --allowed-dir . --token your-secret-token
```

Type the same token in the **API token** field on the page, then click **Analyze**. Without the token or with a wrong token, the page shows `Error 401: Unauthorized.` and no report. `GET /health` and the page itself stay open.

## Evaluation

The `datasets/` folder contains:

- `normal.log` — benign traffic that must produce zero alerts.
- `attack.log` — attacks from HTTP, SSH, and multiple IPs.
- `labels.json` — expected alerts for each dataset.

Run the evaluation:

```bash
venv/Scripts/python.exe -m log_analyzer.evaluation datasets/labels.json
```

The command prints precision, recall, F1 score, and missed or unexpected alerts per dataset. It exits with code `1` when any alert is missed or unexpected. See [docs/EVALUATION.md](docs/EVALUATION.md) for details and current results.

## Performance Benchmark

```bash
venv/Scripts/python.exe -m log_analyzer.benchmark 5000
```

The benchmark generates a synthetic valid log file, runs the full pipeline, and reports elapsed time, throughput, and peak Python memory (`tracemalloc`).

## Tests

```bash
venv/Scripts/python.exe -m pip install -r requirements.txt
venv/Scripts/python.exe -m pytest -q
```

Test groups:

- `tests/unit/` — detectors, parsing, risk, correlation, config, logging, models, reporters, filters
- `tests/integration/` — end-to-end CLI and pipeline behavior, security checks
- `tests/performance/` — large file time and memory limits
- `tests/evaluation/` — metrics and dataset labels

## Project Structure

```text
config/                 Default JSON configuration
data/                   Sample log file
datasets/               Labeled normal and attack logs
docs/                   Architecture and evaluation documentation
src/log_analyzer/
    api.py              REST API server
    benchmark.py        Performance benchmark
    config.py           Config loading and validation
    correlation/        Alert/event correlation engine
    detectors/          Detection rules
    evaluation.py       Precision, recall and F1 evaluation
    filters.py          Report filters
    logging_config.py   Logging setup
    main.py             Command line interface
    models.py           Event, Alert and Report models
    pipeline.py         End-to-end analysis pipeline
    reporters/          Text, JSON, CSV and HTML reporters
tests/                  Unit, integration, performance, evaluation tests
.github/workflows/      GitHub Actions CI
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Status

Phases 1 through 7 of the roadmap are implemented: parsing, detection, risk and threat analysis, data models and configuration, correlation, reporting/CLI/API, and evaluation/documentation/release preparation for v1.0.0.
