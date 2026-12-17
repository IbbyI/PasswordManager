import logging
from pathlib import Path


class LogManager:
    """
    Logs messages to a file and the console. Handlers are added only once.
    """

    def __init__(self, log_file: str = "./logs/app.log") -> None:
        """
        Initializes the LogManager.
        Args:
            log_file (str): The path to the log file. Defaults to "./logs/app.log
        """
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("PasswordManager")
        self.logger.setLevel(logging.DEBUG)
        if not self.logger.handlers:
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(
                logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
            )
            self.logger.addHandler(file_handler)
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(
                logging.Formatter("%(levelname)s: %(message)s")
            )
            self.logger.addHandler(console_handler)

    def log(self, level: str, message: str) -> None:
        """
        Log a message. Level is case-insensitive; unknown levels log as errors.
        Args:
            level (str): The log level (e.g., "info", "warning", "error").
            message (str): The message to log.
        """
        self.logger.log(getattr(logging, str(level).upper(), logging.ERROR), message)
