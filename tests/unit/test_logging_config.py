import logging

import pytest

from src.log_analyzer.logging_config import configure_logging


def test_configure_logging_writes_messages_to_file(tmp_path):
    log_file = tmp_path / "analyzer.log"

    logger = configure_logging(level="INFO", log_file=str(log_file))
    logger.info("analysis started")

    for handler in list(logger.handlers):
        handler.flush()

    content = log_file.read_text(encoding="utf-8")

    assert "analysis started" in content
    assert logger.level == logging.INFO

    configure_logging()


def test_configure_logging_filters_lower_levels(tmp_path):
    log_file = tmp_path / "analyzer.log"

    logger = configure_logging(level="WARNING", log_file=str(log_file))
    logger.info("hidden message")
    logger.warning("visible message")

    for handler in list(logger.handlers):
        handler.flush()

    content = log_file.read_text(encoding="utf-8")

    assert "hidden message" not in content
    assert "visible message" in content

    configure_logging()


def test_configure_logging_rejects_unknown_level():
    with pytest.raises(ValueError):
        configure_logging(level="not-a-level")
