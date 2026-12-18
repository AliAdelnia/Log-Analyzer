import json
import sys
from pathlib import Path

from src.log_analyzer.pipeline import analyze_log_file


def compute_metrics(true_positives, false_positives, false_negatives):
    """Compute precision, recall and F1 score from detection counts."""

    precision_denominator = true_positives + false_positives
    recall_denominator = true_positives + false_negatives

    precision = (
        true_positives / precision_denominator
        if precision_denominator > 0
        else 0.0
    )
    recall = (
        true_positives / recall_denominator
        if recall_denominator > 0
        else 0.0
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0
        else 0.0
    )

    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4)
    }


def alert_key(alert):
    """Build a comparable key for one alert."""

    if alert.get("source_ip"):
        source = alert["source_ip"]
    else:
        source = "|".join(sorted(alert.get("source_ips", [])))

    return (source, alert.get("alert_type"))


def expected_alert_key(expected_alert):
    if expected_alert.get("source_ip"):
        source = expected_alert["source_ip"]
    else:
        source = "|".join(sorted(expected_alert.get("source_ips", [])))

    return (source, expected_alert.get("alert_type"))


def evaluate_dataset(log_file, expected_alerts, **pipeline_options):
    """Run the pipeline on one log file and compare alerts to labels."""

    result = analyze_log_file(str(log_file), **pipeline_options)

    expected_keys = {
        expected_alert_key(alert) for alert in expected_alerts
    }
    actual_keys = {
        alert_key(alert) for alert in result.get("alerts", [])
    }

    true_positives = expected_keys & actual_keys
    false_positives = actual_keys - expected_keys
    false_negatives = expected_keys - actual_keys

    metrics = compute_metrics(
        len(true_positives),
        len(false_positives),
        len(false_negatives)
    )

    return {
        "metrics": metrics,
        "expected_alert_count": len(expected_keys),
        "actual_alert_count": len(result.get("alerts", [])),
        "missing_alerts": [
            {"source": key[0], "alert_type": key[1]}
            for key in sorted(false_negatives)
        ],
        "unexpected_alerts": [
            {"source": key[0], "alert_type": key[1]}
            for key in sorted(false_positives)
        ]
    }


def load_labels(labels_path):
    with open(labels_path, "r", encoding="utf-8") as labels_file:
        return json.load(labels_file)


def evaluate_suite(labels_path):
    """Evaluate all datasets listed in a labels JSON file."""

    labels_path = Path(labels_path)
    labels = load_labels(str(labels_path))
    base_dir = labels_path.parent

    dataset_results = []
    total_tp = 0
    total_fp = 0
    total_fn = 0

    for entry in labels.get("datasets", []):
        log_file = base_dir / entry["log_file"]
        evaluation = evaluate_dataset(
            log_file,
            entry.get("expected_alerts", [])
        )
        metrics = evaluation["metrics"]

        total_tp += metrics["true_positives"]
        total_fp += metrics["false_positives"]
        total_fn += metrics["false_negatives"]

        dataset_results.append({
            "name": entry.get("name", entry["log_file"]),
            "log_file": entry["log_file"],
            "metrics": metrics,
            "expected_alert_count": evaluation["expected_alert_count"],
            "actual_alert_count": evaluation["actual_alert_count"],
            "missing_alerts": evaluation["missing_alerts"],
            "unexpected_alerts": evaluation["unexpected_alerts"]
        })

    return {
        "datasets": dataset_results,
        "overall": compute_metrics(total_tp, total_fp, total_fn)
    }


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    if not argv:
        print(
            "Usage: python -m src.log_analyzer.evaluation "
            "<labels.json>"
        )
        return 2

    summary = evaluate_suite(argv[0])
    print(json.dumps(summary, indent=4))

    overall = summary["overall"]

    if overall["false_positives"] or overall["false_negatives"]:
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
