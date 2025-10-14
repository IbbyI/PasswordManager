from tkinter import messagebox
from typing import List, Callable, Optional


class AccountManager:
    """
    Manages account operations without tight GUI coupling
    """

    def __init__(
        self,
        database_manager,
        encryption_manager,
        email_manager,
        log_manager,
        password_strength,
    ) -> None:
        """
        Initialize AccountManager without GUI dependency
        Args:
            database_manager: Database manager
            encryption_manager: Encryption manager
            email_manager: Email manager
            log_manager: Log manager
            password_strength: Password strength checker
        """
        self.database_manager = database_manager
        self.encryption_manager = encryption_manager
        self.email_manager = email_manager
        self.log_manager = log_manager
        self.password_strength = password_strength

        self.user_id: Optional[int] = None
        self.email: Optional[str] = None

        self._on_data_changed: Optional[Callable] = None

    def set_refresh_callback(self, callback: Callable) -> None:
        """
        Set callback to refresh UI after data changes
        Args:
            callback: Function to call when data changes
        """
        self._on_data_changed = callback

    def _refresh_ui(self) -> None:
        """
        Trigger UI refresh if callback is set
        """
        if self._on_data_changed:
            self._on_data_changed()

    def initialize_user_data(self) -> None:
        """
        Initialize user data from database
        """
        try:
            self.user_id = self.database_manager.get_user_id()
            email_tuple = self.database_manager.get_email(self.user_id)
            if email_tuple:
                self.email = email_tuple[0]
        except Exception as e:
            self.log_manager.log("warning", f"Could not initialize user data: {e}")

    def create_account(
        self, account_data: List[str], opt_in: bool, callback: Optional[Callable] = None
    ) -> bool:
        """
        Create new account
        Args:
            account_data: [email, username, password, application]
            opt_in: Newsletter opt-in
            callback: Optional callback after success
        Returns:
            bool: True if successful
        """
        try:
            email, username, password, application = account_data

            if not self.email_manager.is_valid_email(email):
                messagebox.showwarning(
                    "Invalid Email", "Please enter a valid email address."
                )
                return False

            if self.password_strength.check_pwned(password):
                messagebox.showwarning(
                    "Weak Password",
                    "Your password has been leaked.\nConsider changing your password.",
                )

            data_to_encrypt = [email, username, password, application, str(int(opt_in))]
            encrypted_data = self.encryption_manager.encrypt(data_to_encrypt)
            self.database_manager.insert_account(encrypted_data)

            self._refresh_ui()

            if callback:
                callback()

            return True

        except Exception as error:
            self.log_manager.log("error", f"Could not create account: {error}")
            messagebox.showerror("Error", f"Failed to create account: {error}")
            return False

    def update_account(
        self,
        account_id: int,
        account_data: List[str],
        opt_in: bool,
        callback: Optional[Callable] = None,
    ) -> bool:
        """
        Update existing account
        Args:
            account_id: Account ID to update
            account_data: [email, username, password, application]
            opt_in: Newsletter opt-in
            callback: Optional callback after success
        Returns:
            bool: True if successful
        """
        try:
            email, username, password, application = account_data

            if not self.email_manager.is_valid_email(email):
                messagebox.showwarning(
                    "Invalid Email", "Please enter a valid email address."
                )
                return False

            if self.password_strength.check_pwned(password):
                messagebox.showwarning(
                    "Weak Password",
                    "Your password has been leaked.\nConsider changing your password.",
                )

            data_to_encrypt = [email, username, password, application, str(int(opt_in))]
            encrypted_data = self.encryption_manager.encrypt(data_to_encrypt)
            self.database_manager.update_account(account_id, encrypted_data)

            self._refresh_ui()

            if callback:
                callback()

            return True

        except Exception as error:
            self.log_manager.log("error", f"Failed to update account: {error}")
            messagebox.showerror("Error", f"Failed to update account: {error}")
            return False

    def delete_account(self, account_id: int) -> bool:
        """
        Delete specific account
        Args:
            account_id: Account ID to delete
        Returns:
            bool: True if successful
        """
        if not account_id:
            return False

        confirm = messagebox.askquestion(
            title="Delete Account",
            message="You're about to delete this account.\nDo you wish to proceed?",
            icon="warning",
        )

        if confirm == "yes":
            try:
                rows_affected = self.database_manager.delete_account(account_id)
                self._refresh_ui()

                if rows_affected > 0:
                    self._send_deletion_email(rows_affected)

                return True

            except Exception as error:
                messagebox.showerror("Error", f"Failed to delete account: {error}")
                self.log_manager.log("error", f"Failed to delete account: {error}")
                return False

        return False

    def delete_all_accounts(self) -> bool:
        """
        Delete all accounts for current user
        Returns:
            bool: True if successful
        """
        if not self.database_manager.check_db_for_data():
            messagebox.showerror("Error", "No data to delete.")
            self._refresh_ui()
            return False

        confirm = messagebox.askquestion(
            title="Delete All Data",
            message="You're about to delete all accounts.\nDo you wish to proceed?",
            icon="warning",
        )

        if confirm == "yes":
            try:
                rows_affected = self.database_manager.delete_all_accounts()
                self._refresh_ui()

                if rows_affected > 0:
                    self._send_deletion_email(rows_affected)

                return True

            except Exception as error:
                messagebox.showerror("Error", f"Failed to delete all data: {error}")
                self.log_manager.log("error", f"Failed to delete all data: {error}")
                return False

        return False

    def _send_deletion_email(self, rows: int) -> None:
        """
        Send email notification after deletion
        Args:
            rows: Number of rows deleted
        """
        if not self.email:
            self.log_manager.log("warning", "No email address to send notification")
            return

        try:
            self.email_manager.send_email_async(
                self.email,
                "./templates/delete_account.html",
                number_of_accounts=rows,
            )
        except Exception as e:
            self.log_manager.log("error", f"Could not send deletion email: {e}")
