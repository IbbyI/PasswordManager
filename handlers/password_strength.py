from math import log2
from pathlib import Path
import string

from handlers.log_manager import LogManager

WORDLIST = (
    Path(__file__).resolve().parent.parent
    / "assets"
    / "wordlists"
    / "password_list.txt"
)


class PasswordStrength:
    """
    Password strength estimates and a check against a leaked-password list.
    """

    def __init__(self, log_manager: LogManager | None = None) -> None:
        """
        Initializes the PasswordStrength class.
        Args:
            log_manager (LogManager | None): An optional LogManager instance for logging.
                If not provided, a new LogManager instance will be created.
        """
        self.log_manager = log_manager or LogManager()
        try:
            with open(WORDLIST, "r", encoding="utf-8", errors="ignore") as f:
                self.pwned_passwords = {line.strip() for line in f if line.strip()}
            self.log_manager.log("info", "Pwned Passwords list loaded to cache.")
        except FileNotFoundError:
            self.pwned_passwords = set()
            self.log_manager.log("error", "Pwned Passwords list file not found.")

    def check_pwned(self, password: str) -> bool:
        """
        Checks if the password is in the pwned passwords list.
        Args:
            password (str): The password to check.
        Returns:
            bool: True if the password is pwned, False otherwise.
        """
        return password in self.pwned_passwords

    def calculate_entropy(self, password: str) -> int:
        """
        Estimated entropy in bits from the character classes used.
        Args:
            password (str): The password to calculate entropy for.
        Returns:
            int: The estimated entropy in bits.
        """
        pool = 0
        if any(c.islower() for c in password):
            pool += 26
        if any(c.isupper() for c in password):
            pool += 26
        if any(c.isdigit() for c in password):
            pool += 10
        if any(c in string.punctuation for c in password):
            pool += len(string.punctuation)
        if any(not c.isascii() for c in password):
            pool += 32
        return int(log2(pool) * len(password)) if pool else 0
