# Architecture

Log Analyzer is split into small modules. Each module has one job and can be tested alone.

## Pipeline Flow

```text
log file
  -> parser (HTTP access / SSH auth)
  -> normalizer (event dict)
  -> allowlist filter
  -> detectors
  -> risk scoring
  -> threat analysis
  -> correlation engine (alerts + events)
  -> Report model
  -> reporters (text / JSON / CSV / HTML) or REST API
```

`src/log_analyzer/pipeline.py` connects these steps. It accepts a file path, optional allowlist and blocklist, and a config dict. It returns a plain dict built from the `Report` model so existing callers and reporters keep working with dictionaries.

## Main Modules

| Module | Responsibility |
| --- | --- |
| `parser.py` | Parse HTTP access lines and SSH authentication lines. Reject invalid lines. |
| `normalizer.py` | Convert parsed lines into a common event shape. |
| `ip_policy.py` | Apply allowlist filtering and blocklist alerts, including CIDR ranges. |
| `detectors/` | Detection rules. Each rule takes events and returns alert dicts. |
| `risk_scoring.py` | Score each source IP from unique alert types (0-100). |
| `threat_analysis.py` | Group alerts per IP into threats and classify threat type. |
| `correlation/engine.py` | Group alerts per IP by time window, detect multi-stage chains, and build a timeline with matching events. |
| `models.py` | Dataclasses for `Event`, `Alert`, and `Report` with `from_dict` / `to_dict`. Detector-specific alert fields are stored in `Alert.extra`. |
| `config.py` | Default settings, JSON merge, validation, and `ConfigError`. |
| `logging_config.py` | Logger setup (`log_analyzer` logger) with stderr or file output. |
| `filters.py` | Filter a report by source IP, alert type, and minimum severity. Recomputes risk, threats, and correlation sections. |
| `reporters/` | `text`, `json`, `csv`, and `html` formatters plus `get_reporter(format_name)`. |
| `evaluation.py` | Compare pipeline alerts with labels and compute precision, recall, and F1. |
| `benchmark.py` | Generate a synthetic log and measure analysis time and peak memory. |
| `main.py` | CLI argument parsing, config errors, report output, logging options. |
| `api.py` | REST API with `GET /health` and `POST /analyze` using the standard library HTTP server. |

## Data Model

- **Event:** `source_ip`, `event_time`, `event_type` (`http_request` or `ssh_auth`), `http_method`, `resource`, `status_code`, `user_agent`, `user`, `severity`.
- **Alert:** `alert_type`, `severity`, `source_ip` or `source_ips`, `evidence`, `first_seen`, `last_seen`, and detector-specific fields in `extra`.
- **Report:** summary counts, alerts, risk results, threats, and correlations. Correlation output is kept in extra fields of `Report` for dictionary compatibility.

## Detectors

| Detector | Alert types | Default thresholds |
| --- | --- | --- |
| Brute force | `brute_force` | 5 failed `/login` attempts, 60s window |
| Successful login | `successful_login_after_failures` | 3 failures before a success, 300s window |
| Distributed attack | `distributed_brute_force` | 20 failed `/login` events from at least 3 IPs, 300s window |
| Suspicious IP | `high_request_rate`, `excessive_forbidden_requests`, `possible_path_scanning` | 100 requests, 10 forbidden, or 20 not-found with 8 unique paths, 60s window |
| HTTP attacks | `sql_injection`, `xss`, `path_traversal` | Pattern match in URL-decoded resource |
| User agent | `suspicious_user_agent` | Known tool names in User-Agent |
| SSH | `ssh_brute_force`, `ssh_login_after_failures` | 5 failed attempts (60s), 3 failures before success (300s) |
| Policy | `blocklisted_ip_activity` | IP matches blocklist |

## Correlation Engine

`correlate_alerts(alerts, events=None, risk_results=None, window_seconds=1800)`:

1. Alerts are grouped by source IP. A distributed alert is linked to each of its `source_ips`.
2. Alerts of one IP are sorted by first seen time and split into chains when the gap is larger than `window_seconds`.
3. Each alert maps to a stage:

| Stage | Alert types |
| --- | --- |
| `credential_access` | `brute_force`, `ssh_brute_force`, `distributed_brute_force` |
| `account_compromise` | `successful_login_after_failures`, `ssh_login_after_failures` |
| `reconnaissance` | `high_request_rate`, `possible_path_scanning`, `excessive_forbidden_requests`, `suspicious_user_agent` |
| `exploitation` | `sql_injection`, `xss`, `path_traversal` |
| `policy_violation` | `blocklisted_ip_activity` |
| `other` | Unknown alert types |

4. A chain with two or more stages has `is_multi_stage = true`.
5. Events of the same IP between the chain start and end are added to the timeline (up to 50 events). Alerts and events are sorted by time.
6. Severity and risk score come from `risk_results`; if missing, the highest alert severity is used.

## Security Notes

- HTML output escapes every dynamic value, including alert evidence and correlation timeline text.
- Invalid UTF-8 bytes and malformed log lines do not stop analysis; they are counted as malformed.
- Config files are validated before analysis; unknown sections, detectors, settings, and non-positive values are rejected.
- The API accepts JSON objects only and returns clear error codes for invalid input. The default bind address is `127.0.0.1`. Run the API only on a trusted network; it reads files from paths given by the caller.
- Report filters do not modify the original analysis result.
