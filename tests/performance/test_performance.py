from src.log_analyzer.benchmark import benchmark_analysis


def test_analysis_of_large_log_file_is_within_limits(tmp_path):
    line_count = 3000

    result = benchmark_analysis(
        line_count=line_count,
        log_file=tmp_path / "large.log"
    )

    assert result["line_count"] == line_count
    assert result["total_events"] == line_count
    assert result["elapsed_seconds"] < 20
    assert result["peak_memory_bytes"] < 128 * 1024 * 1024
    assert result["lines_per_second"] > 0
