import logging

LOGGER_NAME = "log_analyzer"
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def configure_logging(level="INFO", log_file=None):
    """Configure the project logger.

    Without `log_file`, messages go to stderr. Without `level`, the
    default level is INFO.
    """

    numeric_level = logging.getLevelName(str(level).upper())

    if not isinstance(numeric_level, int):
        raise ValueError("Unknown log level: {}".format(level))

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(numeric_level)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    if log_file:
        handler = logging.FileHandler(log_file, encoding="utf-8")
    else:
        handler = logging.StreamHandler()

    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    logger.addHandler(handler)

    return logger
