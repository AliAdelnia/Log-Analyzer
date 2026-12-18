import copy
import json


DEFAULT_CONFIG = {
    "detectors": {
        "brute_force": {
            "threshold": 5,
            "window_seconds": 60
        },
        "successful_login": {
            "threshold": 3,
            "window_seconds": 300
        },
        "distributed_attack": {
            "threshold": 20,
            "unique_ip_threshold": 3,
            "window_seconds": 300
        },
        "suspicious_ip": {
            "request_threshold": 100,
            "not_found_threshold": 20,
            "forbidden_threshold": 10,
            "window_seconds": 60,
            "unique_path_threshold": 8
        },
        "ssh_brute_force": {
            "threshold": 5,
            "window_seconds": 60
        },
        "ssh_successful_login": {
            "threshold": 3,
            "window_seconds": 300
        }
    },
    "correlation": {
        "window_seconds": 1800
    }
}


class ConfigError(ValueError):
    """Raised when a config file is missing or invalid."""


def _merge(base, override):
    merged = copy.deepcopy(base)

    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)

    return merged


def _validate(config):
    allowed_sections = {"detectors", "correlation"}

    for key in config:
        if key not in allowed_sections:
            raise ConfigError("Unknown config section: {}".format(key))

    detectors = config.get("detectors")

    if not isinstance(detectors, dict):
        raise ConfigError("'detectors' must be an object.")

    allowed_detectors = DEFAULT_CONFIG["detectors"]

    for name, settings in detectors.items():
        if name not in allowed_detectors:
            raise ConfigError("Unknown detector: {}".format(name))

        if not isinstance(settings, dict):
            raise ConfigError(
                "Settings for detector '{}' must be an object.".format(name)
            )

        allowed_settings = allowed_detectors[name]

        for setting_name, value in settings.items():
            if setting_name not in allowed_settings:
                raise ConfigError(
                    "Unknown setting '{}' for detector '{}'.".format(
                        setting_name,
                        name
                    )
                )

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value <= 0
            ):
                raise ConfigError(
                    "Setting '{}' of detector '{}' must be a positive number.".format(
                        setting_name,
                        name
                    )
                )

    correlation = config.get("correlation")

    if not isinstance(correlation, dict):
        raise ConfigError("'correlation' must be an object.")

    allowed_correlation_settings = DEFAULT_CONFIG["correlation"]

    for setting_name, value in correlation.items():
        if setting_name not in allowed_correlation_settings:
            raise ConfigError(
                "Unknown setting '{}' for correlation.".format(setting_name)
            )

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or value <= 0
        ):
            raise ConfigError(
                "Setting '{}' of correlation must be a positive number.".format(
                    setting_name
                )
            )

    return config


def load_config(path=None):
    """Load config from a JSON file and merge it with the defaults."""

    config = copy.deepcopy(DEFAULT_CONFIG)

    if path is not None:
        try:
            with open(path, "r", encoding="utf-8") as config_file:
                data = json.load(config_file)
        except OSError as error:
            raise ConfigError(
                "Cannot read config file: {}".format(error)
            )
        except json.JSONDecodeError as error:
            raise ConfigError(
                "Invalid JSON in config file: {}".format(error)
            )

        if not isinstance(data, dict):
            raise ConfigError("Config file must contain a JSON object.")

        config = _merge(config, data)

    return _validate(config)


def get_detector_settings(config, name):
    """Return a copy of the settings of one detector."""

    return dict(config.get("detectors", {}).get(name, {}))


def get_correlation_settings(config):
    """Return a copy of the correlation settings."""

    return dict(config.get("correlation", {}))
