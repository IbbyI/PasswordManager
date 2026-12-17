import sys
import customtkinter as ctk
from tkinter import messagebox

from handlers.account_manager import AccountManager
from handlers.database_manager import DatabaseManager
from handlers.email_manager import EmailManager
from handlers.encryption_manager import EncryptionManager
from handlers.gui_manager import GUIManager
from handlers.log_manager import LogManager
from handlers.login_manager import LoginManager
from handlers.otp_manager import OTPManager
from handlers.password_generator import PasswordGenerator
from handlers.password_strength import PasswordStrength


class PasswordManagerApp:
    """
    The main application class that initializes the Password Manager application.
    """

    def __init__(self) -> None:
        self.log_manager = LogManager()

        try:
            self.db_manager = DatabaseManager(self.log_manager)
        except Exception as e:
            self.log_manager.log("error", f"Database init failed: {e}")
            messagebox.showerror(
                "Database connection",
                f"Unable to connect to the database:\n{e}\n\nThe application will exit.",
            )
            sys.exit(1)

        self.encryption_manager = EncryptionManager(self.log_manager)
        self.email_manager = EmailManager(self.log_manager)
        self.password_generator = PasswordGenerator()
        self.password_strength = PasswordStrength(self.log_manager)
        self.otp_manager = OTPManager(self.email_manager, self.log_manager)

        self.login_manager = LoginManager(
            self.db_manager,
            self.encryption_manager,
            self.email_manager,
            self.log_manager,
            self.otp_manager,
            self.password_generator,
            self.password_strength,
            self.on_login_success,
        )

    def on_login_success(self) -> None:
        """
        Initialize Main Tkinter Window With Necessary Classes After Successful Login
        """
        self.main_window = self.login_manager.login_window
        for widget in self.main_window.winfo_children():
            widget.destroy()
        self.main_window.deiconify()
        self.main_window.title("Password Manager")
        self.main_window.resizable(False, False)
        self.main_window.geometry("1900x1000")

        self.ui_manager = GUIManager(
            self.main_window, self.db_manager, self.encryption_manager
        )
        self.account_manager = AccountManager(
            self.db_manager,
            self.encryption_manager,
            self.email_manager,
            self.log_manager,
            self.password_strength,
        )

        self.ui_manager.set_managers(self.account_manager, self.password_generator)

        self.main_window.protocol("WM_DELETE_WINDOW", self.ui_manager.on_closure)


if __name__ == "__main__":
    app = PasswordManagerApp()
    app.login_manager.login_window.mainloop()
