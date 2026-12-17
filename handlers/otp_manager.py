import secrets
import time
from typing import Optional

from handlers.email_manager import EmailManager
from handlers.log_manager import LogManager


class OTPManager:
    """
    Manages OTP generation and verification (5 minute expiry, 5 attempts, single use).
    """

    TTL_SECONDS = 300
    MAX_ATTEMPTS = 5

    def __init__(self, email_manager: EmailManager, log_manager: LogManager) -> None:
        """
        Initialize the OTPManager with email and log manager objects.
        Args:
            email_manager: The email manager object.
            log_manager: The log manager object.
        """
        self.email_manager = email_manager
        self.log_manager = log_manager
        self.OTP: Optional[int] = None
        self._expires = 0.0
        self._attempts = 0

    def generate_otp(self) -> int:
        """
        Generates a random 6-digit OTP and resets expiry and attempts.
        Returns:
            int: The generated OTP.
        """
        self.OTP = secrets.randbelow(900000) + 100000
        self._expires = time.monotonic() + self.TTL_SECONDS
        self._attempts = 0
        return self.OTP

    def verify_otp(self, otp: str) -> bool:
        """
        Verifies the OTP. Returns False if expired, locked out, or wrong.
        Args:
            otp (str): The OTP to verify.
        Returns:
            bool: True if the OTP is correct and valid, False otherwise.
        """
        if self.OTP is None:
            return False
        if time.monotonic() > self._expires or self._attempts >= self.MAX_ATTEMPTS:
            self.OTP = None
            return False
        self._attempts += 1
        if secrets.compare_digest(str(self.OTP), str(otp).strip()):
            self.OTP = None
            return True
        return False
