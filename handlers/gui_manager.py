import customtkinter as ctk
from tkinter import Menu, filedialog, messagebox
from ttkbootstrap import Treeview, Style
from typing import List, Optional, Dict
import threading


class GUIManager:
    """
    GUI Manager without circular dependencies - uses callback.
    """

    def __init__(self, main_window, db_manager, encryption_manager):
        """
        Initialize the GUI manager and UI
        Args:
            main_window: parent window for UI elements
            db_manager: DatabaseManager instance
            encryption_manager: EncryptionManager instance
        """
        self.main_window = main_window
        self.db_manager = db_manager
        self.encryption_manager = encryption_manager

        self.account_manager = None
        self.password_generator = None

        self._records: Dict[str, List[str]] = {}
        self._revealed: set = set()

        self.treeview = None
        self.columns = ["ID", "Email", "Username", "Password", "Application"]

        self._initialize_ui()

    def set_managers(self, account_manager, password_generator) -> None:
        """
        Inject dependencies after initialization to break circular dependency
        Args:
            account_manager: Account manager instance
            password_generator: Password generator instance
        """
        self.account_manager = account_manager
        self.password_generator = password_generator

        if self.account_manager:
            self.account_manager.set_refresh_callback(self.refresh_accounts)

    def _initialize_ui(self) -> None:
        """
        Initialize UI components
        """
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        main_frame = ctk.CTkFrame(self.main_window)
        main_frame.pack(fill=ctk.BOTH, expand=True)

        self._setup_treeview(main_frame)
        self._setup_buttons()

    def _setup_treeview(self, parent):
        """
        Setup Treeview
        Args:
            parent: Parent widget/container
        """
        style = Style()
        style.theme_use("darkly")

        tree_frame = ctk.CTkFrame(parent)
        tree_frame.pack(fill=ctk.BOTH, expand=True, padx=10, pady=10)

        self.treeview = Treeview(
            tree_frame,
            columns=self.columns,
            show="headings",
            selectmode="browse",
            height=25,
        )

        self.treeview.column("ID", width=0, stretch=ctk.NO)
        self.treeview.heading("ID", text="")

        for col in self.columns[1:]:
            self.treeview.heading(col, text=col)
            self.treeview.column(col, anchor=ctk.CENTER, width=150)

        scrollbar = ctk.CTkScrollbar(tree_frame, command=self.treeview.yview)
        self.treeview.configure(yscrollcommand=scrollbar.set)

        self.treeview.pack(side=ctk.LEFT, fill=ctk.BOTH, expand=True)
        scrollbar.pack(side=ctk.RIGHT, fill=ctk.Y)

        self._setup_context_menu()

    def _setup_context_menu(self) -> None:
        """
        Setup right-click context menu
        """
        self.context_menu = Menu(self.main_window, tearoff=False)
        self.context_menu.add_command(label="Edit", command=self._edit_selected)
        self.context_menu.add_command(label="Delete", command=self._delete_selected)
        self.context_menu.add_separator()
        self.context_menu.add_command(
            label="Show / Hide Password", command=self._toggle_reveal
        )
        self.context_menu.add_command(
            label="Copy Username", command=self._copy_username
        )
        self.context_menu.add_command(
            label="Copy Password", command=self._copy_password
        )

        self.treeview.bind("<Button-3>", self._show_context_menu)
        self.treeview.bind("<Double-1>", lambda e: self._edit_selected())

    def _setup_buttons(self) -> None:
        """
        Setup button panel
        """
        button_frame = ctk.CTkFrame(self.main_window)
        button_frame.pack(side=ctk.BOTTOM, pady=10)

        buttons = [
            ("Add Account", self._add_account),
            ("Show/Hide Data", self._toggle_data),
            ("Show/Hide Passwords", self._toggle_all_passwords),
            ("Password Generator", self._open_generator),
            ("Delete All", self._delete_all),
            ("Export", self._export_data),
        ]

        for text, command in buttons:
            btn = ctk.CTkButton(
                button_frame,
                text=text,
                command=command,
                width=170,
                height=40,
                font=("Arial", 16),
            )
            btn.pack(side=ctk.LEFT, padx=5)

    def _show_context_menu(self, event) -> None:
        """
        Show context menu at cursor
        Args:
            event: Tk event for mouse click
        """
        try:
            item_id = self.treeview.identify_row(event.y)
            if item_id:
                self.treeview.selection_set(item_id)
                self.context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.context_menu.grab_release()

    def _get_selected_data(self) -> Optional[List]:
        """
        Get [account_id, email, username, password, application, opt_in] for the
        selected row from the stored records (the Treeview mangles numeric strings).
        """
        selected = self.treeview.selection()
        if selected and selected[0] in self._records:
            return [int(selected[0]), *self._records[selected[0]]]
        return None

    MASK = "\u2022" * 8

    def _toggle_reveal(self) -> None:
        """
        Show or hide the password of the selected row.
        """
        selected = self.treeview.selection()
        if not selected or selected[0] not in self._records:
            return
        iid = selected[0]
        if iid in self._revealed:
            self._revealed.discard(iid)
            shown = self.MASK
        else:
            self._revealed.add(iid)
            shown = self._records[iid][2]
        self.treeview.set(iid, "Password", shown)

    def _reveal_all(self, show: bool) -> None:
        for iid, rec in self._records.items():
            if self.treeview.exists(iid):
                self.treeview.set(iid, "Password", rec[2] if show else self.MASK)
        self._revealed = set(self._records) if show else set()

    def on_closure(self) -> None:
        """
        Clear sensitive data and close the application.
        """
        self.clear_cache()
        self.clear_accounts()
        self.main_window.destroy()

    def _copy_secret(self, value: str, label: str) -> None:
        import pyperclip

        pyperclip.copy(value)
        self.main_window.after(30000, lambda: self._clear_clipboard(value))
        messagebox.showinfo("Copied", f"{label} copied (clipboard clears in 30s)")

    @staticmethod
    def _clear_clipboard(value: str) -> None:
        import pyperclip

        try:
            if pyperclip.paste() == value:
                pyperclip.copy("")
        except Exception:
            pass

    def _edit_selected(self) -> None:
        """
        Edit selected account
        """
        data = self._get_selected_data()
        if data and self.account_manager:
            AccountDialog(
                self.main_window, self.account_manager, mode="edit", data=data
            )

    def _delete_selected(self) -> None:
        """
        Delete selected account
        """
        data = self._get_selected_data()
        if data and self.account_manager:
            self.account_manager.delete_account(data[0])

    def _copy_username(self) -> None:
        data = self._get_selected_data()
        if data:
            self._copy_secret(data[2], "Username")

    def _copy_password(self) -> None:
        data = self._get_selected_data()
        if data:
            self._copy_secret(data[3], "Password")

    def _toggle_data(self) -> None:
        """
        Toggle show/hide data
        """
        if self.treeview.get_children():
            self.clear_accounts()
        else:
            self.refresh_accounts()

    def _toggle_all_passwords(self) -> None:
        self._reveal_all(len(self._revealed) < len(self._records))

    def _add_account(self) -> None:
        """
        Open add account dialog
        """
        if self.account_manager:
            AccountDialog(self.main_window, self.account_manager, mode="add")

    def _delete_all(self) -> None:
        """
        Delete all accounts
        """
        if self.account_manager:
            self.account_manager.delete_all_accounts()

    def _open_generator(self) -> None:
        """
        Open password generator
        """
        if self.password_generator:
            self.password_generator.generate_window()

    def _export_data(self) -> None:
        """
        Export data to CSV
        """
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if file_path:
            self._perform_export(file_path)

    def _perform_export(self, file_path: str) -> None:
        """
        Export accounts to CSV (plaintext) after confirmation.
        """
        if not messagebox.askyesno(
            "Export",
            "The CSV will contain your passwords in plain text.\nContinue?",
            icon="warning",
        ):
            return
        try:
            import csv

            data = self.db_manager.fetch_accounts()
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(self.columns[1:])
                for row in data:
                    writer.writerow(self.encryption_manager.decrypt(list(row[2:6])))
            messagebox.showinfo("Success", "Data exported successfully")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {str(e)}")

    def refresh_accounts(self) -> None:
        """
        Reload accounts from the database. Passwords are masked in the table.
        """
        self.clear_accounts()
        self._revealed = set()
        try:
            data = self.db_manager.fetch_accounts()
            for row in data or []:
                account_id = str(row[0])
                email, username, password, application = self.encryption_manager.decrypt(
                    list(row[2:6])
                )
                opt_in = self.encryption_manager.decrypt([row[6]])[0] if row[6] else "0"
                self._records[account_id] = [email, username, password, application, opt_in]
                self.treeview.insert(
                    "",
                    ctk.END,
                    iid=account_id,
                    values=[account_id, email, username, self.MASK, application],
                )
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load accounts: {str(e)}")

    def clear_accounts(self) -> None:
        """
        Clear all accounts from display and memory
        """
        for item in self.treeview.get_children():
            self.treeview.delete(item)
        self._records.clear()
        self._revealed = set()

    def clear_cache(self) -> None:
        self._records.clear()


class AccountDialog:
    """
    Reusable dialog for add/edit accounts
    """

    def __init__(self, parent, account_manager, mode="add", data=None):
        """
        Initialize account dialog
        Args:
            parent: Parent widget
            account_manager: Account manager instance
            mode: Dialog mode ('add' or 'edit')
            data: Existing account data when editing
        """
        self.account_manager = account_manager
        self.mode = mode
        self.data = data

        self.dialog = ctk.CTkToplevel(parent)
        self.dialog.title("Add Account" if mode == "add" else "Edit Account")
        self.dialog.geometry("500x450")
        self.dialog.resizable(False, False)
        self.dialog.attributes("-topmost", True)

        self._create_widgets()

        if mode == "edit" and data:
            self._populate_data()

        self.dialog.focus()

    def _create_widgets(self) -> None:
        """
        Create dialog widgets
        """
        frame = ctk.CTkFrame(self.dialog)
        frame.pack(fill=ctk.BOTH, expand=True, padx=20, pady=20)

        self.entries = {}
        fields = [
            ("Email", "email"),
            ("Username", "username"),
            ("Password", "password"),
            ("Application", "application"),
        ]

        for i, (label, key) in enumerate(fields):
            ctk.CTkLabel(frame, text=label, font=("Arial", 14)).grid(
                row=i, column=0, padx=10, pady=10, sticky="w"
            )

            entry = ctk.CTkEntry(
                frame,
                width=300,
                font=("Arial", 14),
                show="*" if key == "password" else "",
            )
            entry.grid(row=i, column=1, padx=10, pady=10)
            self.entries[key] = entry

        self.show_password = ctk.BooleanVar()
        ctk.CTkCheckBox(
            frame,
            text="Show Password",
            variable=self.show_password,
            command=self._toggle_password,
        ).grid(row=4, column=1, sticky="w", padx=10)

        self.opt_in = ctk.BooleanVar()
        ctk.CTkCheckBox(
            frame, text="Opt-in for notifications", variable=self.opt_in
        ).grid(row=5, column=1, sticky="w", padx=10)

        button_frame = ctk.CTkFrame(frame)
        button_frame.grid(row=6, column=0, columnspan=2, pady=20)

        ctk.CTkButton(button_frame, text="Save", command=self._save, width=100).pack(
            side=ctk.LEFT, padx=5
        )

        ctk.CTkButton(
            button_frame, text="Cancel", command=self.dialog.destroy, width=100
        ).pack(side=ctk.LEFT, padx=5)

        self.dialog.bind("<Return>", lambda e: self._save())

    def _toggle_password(self) -> None:
        """
        Toggle password visibility
        """
        self.entries["password"].configure(show="" if self.show_password.get() else "*")

    def _populate_data(self):
        """
        Populate fields with existing data
        """
        if self.data and len(self.data) >= 5:
            self.entries["email"].insert(0, str(self.data[1]))
            self.entries["username"].insert(0, str(self.data[2]))
            self.entries["password"].insert(0, str(self.data[3]))
            self.entries["application"].insert(0, str(self.data[4]))

            if len(self.data) > 5:
                try:
                    self.opt_in.set(bool(int(self.data[5])))
                except (ValueError, TypeError):
                    pass

    def _save(self) -> None:
        """
        Save account data
        """
        data = [
            self.entries["email"].get(),
            self.entries["username"].get(),
            self.entries["password"].get(),
            self.entries["application"].get(),
        ]

        if not all(data):
            messagebox.showwarning("Validation", "All fields are required")
            return

        if self.mode == "add":
            self.account_manager.create_account(
                data, self.opt_in.get(), callback=self.dialog.destroy
            )
        else:
            if self.data and len(self.data) > 0:
                self.account_manager.update_account(
                    int(self.data[0]),
                    data,
                    self.opt_in.get(),
                    callback=self.dialog.destroy,
                )
