import json
import os
import subprocess
import sys
from pathlib import Path

from log_analyzer.evaluation import (
    alert_key,
    compute_metrics,
    evaluate_dataset,
    evaluate_suite,
    expected_alert_key
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASETS_DIR = PROJECT_ROOT / "datasets"


def test_compute_metrics():
    metrics = compute_metrics(8, 2, 1)

    assert metrics["true_positives"] == 8
    assert metrics["false_positives"] == 2
    assert metrics["false_negatives"] == 1
    assert metrics["precision"] == 0.8
    assert metrics["recall"] == 0.8889
    assert metrics["f1_score"] == 0.8421


def test_compute_metrics_with_zero_denominators():
    metrics = compute_metrics(0, 0, 0)

    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0
    assert metrics["f1_score"] == 0.0


def test_alert_key_handles_single_and_distributed_alerts():
    assert alert_key({
        "source_ip": "192.168.1.10",
        "alert_type": "brute_force"
    }) == ("192.168.1.10", "brute_force")

    assert alert_key({
        "source_ips": ["192.168.1.11", "192.168.1.10"],
        "alert_type": "distributed_brute_force"
    }) == (
        "192.168.1.10|192.168.1.11",
        "distributed_brute_force"
    )

    assert expected_alert_key({
        "source_ips": ["192.168.1.10", "192.168.1.11"],
        "alert_type": "distributed_brute_force"
    }) == (
        "192.168.1.10|192.168.1.11",
        "distributed_brute_force"
    )


def test_normal_dataset_has_no_false_positives():
    evaluation = evaluate_dataset(DATASETS_DIR / "normal.log", [])

    assert evaluation["actual_alert_count"] == 0
    assert evaluation["metrics"]["true_positives"] == 0
    assert evaluation["metrics"]["false_positives"] == 0
    assert evaluation["metrics"]["false_negatives"] == 0
    assert evaluation["unexpected_alerts"] == []


def test_attack_dataset_reaches_perfect_metrics():
    with open(DATASETS_DIR / "labels.json", "r", encoding="utf-8") as file:
        labels = json.load(file)

    attack_entry = [
        entry for entry in labels["datasets"]
        if entry["name"] == "attack"
    ][0]

    evaluation = evaluate_dataset(
        DATASETS_DIR / attack_entry["log_file"],
        attack_entry["expected_alerts"]
    )

    assert evaluation["metrics"]["true_positives"] == 10
    assert evaluation["metrics"]["false_positives"] == 0
    assert evaluation["metrics"]["false_negatives"] == 0
    assert evaluation["metrics"]["precision"] == 1.0
    assert evaluation["metrics"]["recall"] == 1.0
    assert evaluation["metrics"]["f1_score"] == 1.0
    assert evaluation["missing_alerts"] == []
    assert evaluation["unexpected_alerts"] == []


def test_evaluate_suite_reports_overall_metrics():
    summary = evaluate_suite(DATASETS_DIR / "labels.json")

    assert [item["name"] for item in summary["datasets"]] == [
        "normal",
        "attack"
    ]
    assert summary["overall"]["true_positives"] == 10
    assert summary["overall"]["false_positives"] == 0
    assert summary["overall"]["false_negatives"] == 0
    assert summary["overall"]["precision"] == 1.0
    assert summary["overall"]["recall"] == 1.0
    assert summary["overall"]["f1_score"] == 1.0


def test_evaluation_cli_exits_zero_for_matching_labels():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "log_analyzer.evaluation",
            str(DATASETS_DIR / "labels.json")
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True
    )

    assert completed.returncode == 0
    output = json.loads(completed.stdout)
    assert output["overall"]["f1_score"] == 1.0


def test_evaluation_detects_false_negatives_and_positives(tmp_path):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    evaluation = evaluate_dataset(
        log_file,
        [{
            "source_ip": "192.168.1.10",
            "alert_type": "sql_injection"
        }]
    )

    assert evaluation["metrics"]["true_positives"] == 0
    assert evaluation["metrics"]["false_negatives"] == 1
    assert evaluation["missing_alerts"] == [{
        "source": "192.168.1.10",
        "alert_type": "sql_injection"
    }]
