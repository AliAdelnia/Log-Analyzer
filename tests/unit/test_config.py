import json

import pytest

from src.log_analyzer.config import (
    ConfigError,
    DEFAULT_CONFIG,
    get_detector_settings,
    load_config
)


def test_load_default_config_returns_copy():
    config = load_config()

    assert config == DEFAULT_CONFIG
    assert config is not DEFAULT_CONFIG


def test_project_default_config_file_is_valid():
    config = load_config("config/default.json")

    assert config == DEFAULT_CONFIG


def test_partial_config_is_merged_with_defaults(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({
            "detectors": {
                "brute_force": {
                    "threshold": 2
                }
            }
        }),
        encoding="utf-8"
    )

    config = load_config(str(config_file))

    assert config["detectors"]["brute_force"]["threshold"] == 2
    assert config["detectors"]["brute_force"]["window_seconds"] == 60
    assert config["detectors"]["suspicious_ip"] == (
        DEFAULT_CONFIG["detectors"]["suspicious_ip"]
    )


def test_invalid_json_raises_config_error(tmp_path):
    config_file = tmp_path / "broken.json"
    config_file.write_text("{not valid", encoding="utf-8")

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_missing_config_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(str(tmp_path / "missing.json"))


def test_unknown_detector_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"detectors": {"unknown": {"threshold": 1}}}),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_unknown_setting_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({
            "detectors": {
                "brute_force": {"unknown_setting": 1}
            }
        }),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_non_positive_threshold_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({
            "detectors": {
                "brute_force": {"threshold": 0}
            }
        }),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_get_detector_settings_returns_copy():
    config = load_config()

    settings = get_detector_settings(config, "brute_force")
    settings["threshold"] = 99

    assert config["detectors"]["brute_force"]["threshold"] == 5


def test_correlation_default_setting():
    config = load_config()

    assert config["correlation"]["window_seconds"] == 1800


def test_correlation_window_can_be_overridden(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"correlation": {"window_seconds": 60}}),
        encoding="utf-8"
    )

    config = load_config(str(config_file))

    assert config["correlation"]["window_seconds"] == 60
    assert config["detectors"] == DEFAULT_CONFIG["detectors"]


def test_unknown_correlation_setting_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"correlation": {"unknown": 1}}),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_non_positive_correlation_window_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"correlation": {"window_seconds": 0}}),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))


def test_unknown_config_section_raises_config_error(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"unknown": {}}),
        encoding="utf-8"
    )

    with pytest.raises(ConfigError):
        load_config(str(config_file))
