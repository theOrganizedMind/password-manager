import csv
import json
import logging
import os
import re
import webbrowser
from datetime import datetime, timedelta
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import urlparse

import password_generator
from postgresql import get_db_connection
from vault_crypto import VaultCryptoError, load_encrypted_file, save_encrypted_file, vault_transaction_lock

try:
    from openpyxl import Workbook, load_workbook
except ImportError:
    Workbook = None
    load_workbook = None


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "log_files")
LOG_PATH = os.path.join(LOG_DIR, "password_manager.log")


def _configure_logging():
    """Configure application logging to a local rotating file."""
    logger = logging.getLogger("password_manager")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False

    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        file_handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s event=%(message)s"
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        fallback_handler = logging.StreamHandler()
        fallback_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(fallback_handler)

    return logger


LOGGER = _configure_logging()


CATEGORY_LABELS = {
    "password_book": "Password Book",
    "mobile_devices": "Mobile Devices",
    "computers": "Computers",
    "admin": "Admin",
}


class RecordConflictError(ValueError):
    """The selected record changed after it was loaded into the form."""


class BackupUnlockError(VaultCryptoError):
    """The selected encrypted backup could not be unlocked."""


GENERATOR_GUIDANCE = (
    "These generator settings or the word list are not safe to use. "
    "Use at least 12 scrambled letters, or choose a valid alphabetic word list "
    "and enough words, digits, and symbols. Review Settings before retrying."
)
MIN_EMPLOYEE_AUTOCOMPLETE_CHARS = 5

BASE_FIELDS = ["employee_name", "account_name", "username", "account_password", "notes"]
EXPORT_HEADERS = {
    "employee_name": "Employee Name",
    "account_name": "Account Name",
    "username": "Username",
    "phone_number": "Phone Number",
    "website_url": "Website URL",
    "account_password": "Password",
    "notes": "Notes",
    "category": "Category",
}


class PasswordManagerApp:
    """Main application controller for GUI interactions and user workflows."""

    public = False
    status = None

    def __init__(self, root, master_password):
        """Initialize the root window, storage backend, and user interface."""
        self.root = root
        storage = StorageManager(master_password)
        self.root.geometry("1280x800")
        self.root.minsize(940, 650)
        self.style = ttk.Style(root)
        self.root.report_callback_exception = self._callback_error
        outer = ttk.Frame(root, padding=8)
        outer.pack(fill="both", expand=True)
        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 6))
        self.switch = ttk.Button(header, command=self.switch_mode)
        self.switch.pack(side="right", padx=6)
        self.banner = tk.Label(header, anchor="w", font="TkHeadingFont", fg="white", padx=12, pady=8)
        self.banner.pack(side="left", fill="x", expand=True)
        self.status = tk.StringVar(master=root)
        ttk.Label(outer, textvariable=self.status, padding=5).pack(side="bottom", fill="x")
        self.notebook = ttk.Notebook(outer)
        self.notebook.pack(fill="both", expand=True)
        self.notebook.enable_traversal()
        self._open_workspace(storage, False, self._theme(False))
        self.check_password_reminders()

    def _callback_error(self, _kind, exc, _traceback):
        self.handle_ui_exception("Action Failed", "Check the active data and settings, then retry.", "callback", exc)

    def _theme(self, public):
        settings = password_generator.get_password_settings(public=True) if public else password_generator.get_password_settings()
        theme = settings.get("theme", "clam")
        if not isinstance(theme, str) or theme not in self.style.theme_names():
            raise ValueError("Unavailable theme.")
        return theme

    def switch_mode(self):
        public = not self.public
        warning = (
            "PUBLIC edits are plaintext and shareable. Enter fictional information only."
            if public else "Stop screen sharing before unlocking PRIVATE."
        )
        if not messagebox.askyesno(
            "Open PUBLIC examples" if public else "Return to PRIVATE",
            warning + "\nUnsaved form and settings changes will be discarded. Continue?",
            default=messagebox.NO, parent=self.root,
        ):
            return
        try:
            if public:
                storage = PublicStorage()
            else:
                password = simpledialog.askstring(
                    "Unlock Vault", "Enter your master password:", show="*", parent=self.root
                )
                if password is None:
                    return
                if len(password) < 12 or not os.path.isfile(os.path.join(BASE_DIR, "json_files", "password_data.vault")):
                    raise VaultCryptoError("Private vault unavailable.")
                storage = StorageManager(password)
            theme = self._theme(public)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError, tk.TclError) as exc:
            self.handle_ui_exception(
                "Switch Failed", "Check the destination data, settings, installed theme and unlock password. "
                "The current workspace is unchanged.", "switch", exc,
            )
            return
        self.root.withdraw()
        try:
            self._open_workspace(storage, public, theme)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError, tk.TclError) as exc:
            self.handle_ui_exception("Workspace Locked", "Unable to display the workspace. Reopen the app.", "open", exc)
            self.root.destroy()
            return
        self.root.deiconify()

    def _open_workspace(self, storage, public, theme):
        if hasattr(self, "tabs"):
            for key in self.tabs:
                self.clear_fields(key)
            self.clear_settings_employee_field()
            self.settings_preview_var.set("")
            self.refresh_employee_autocomplete_values()
        for page in self.notebook.winfo_children():
            page.destroy()
        self.storage = storage
        self.public = public
        self.mode = "PUBLIC" if public else "PRIVATE"
        self.style.theme_use(theme)
        self.root.title(f"Password Manager - {self.mode}")
        self.switch.configure(text="Return to PRIVATE" if public else "Open PUBLIC examples")
        self._update_banner()
        self.status.set(f"{self.mode} | Ready")
        self.tabs = {}
        self.reminder_tree = None
        self.settings_vars = {}
        self.settings_status_var = tk.StringVar(value="")
        self.reminder_description_var = tk.StringVar(value="")
        self.settings_employee_var = tk.StringVar(value="")
        self.employee_status_var = tk.StringVar(value="")

        self.build_ui()
        self.load_all_tabs()
        self.refresh_reminder_tab()
        self.notebook.select(self.dashboard)

    def _update_banner(self):
        purpose = "Fictional examples only" if self.public else "Encrypted local vault"
        config = password_generator.PUBLIC_CONFIG_PATH if self.public else password_generator.PRIVATE_CONFIG_PATH
        self.banner.configure(
            bg="#934000" if self.public else "#165549",
            text=f"{self.mode} | {purpose}   Data: {os.path.basename(self.storage.json_store_path)}"
                 f"   Settings: {os.path.basename(config)}",
        )

    def _saved(self):
        if self.status is not None:
            self._update_banner()
            self.status.set(f"{self.mode} | Last saved: {datetime.now():%Y-%m-%d %H:%M:%S}")

    def handle_ui_exception(self, title, user_message, action, exc):
        """Log the failed action without exception content; show a generic error."""
        LOGGER.error("ui_error action=%s", action)
        if self.status is not None:
            self.status.set(f"{self.mode} | {user_message}")
        messagebox.showerror(title, user_message)

    def build_ui(self):
        """Build notebook tabs for accounts and reminders."""
        if hasattr(self, "menu"):
            self.menu.destroy()
        self.menu = tk.Menu(self.root)
        files = tk.Menu(self.menu, tearoff=False)
        self.menu.add_cascade(label="File", menu=files)
        for label, action in (
            ("Import All...", self.import_all_records),
            ("Export All (encrypted backup)...", self.export_all_records),
            ("Template All...", self.export_all_template_records),
        ):
            files.add_command(label=label, command=action, state="disabled" if self.public else "normal")
        files.add_separator()
        files.add_command(label="Exit", command=self.root.destroy)
        help_menu = tk.Menu(self.menu, tearoff=False)
        self.menu.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="Getting started", command=lambda: messagebox.showinfo(
            "Getting started", "Choose an account tab to search or add records. Ctrl+Tab changes tabs.\n"
            "PRIVATE backups are encrypted. PUBLIC saves plaintext examples locally. Use fictional data only."
        ))
        self.root.configure(menu=self.menu)

        def page(name):
            frame = ttk.Frame(self.notebook, padding=8)
            self.notebook.add(frame, text=name)
            return frame

        self.dashboard = page("Dashboard")
        self.tab_password_book = page("Password Book")
        self.tab_mobile_book = page("Mobile Devices")
        self.tab_computer_book = page("Computers")
        self.tab_admin = page("Admin")
        self.tab_reminders = page("Reminders")
        self.tab_settings = page("Settings")
        toolbar = ttk.Frame(self.dashboard)
        toolbar.pack(fill="x", pady=6)
        ttk.Label(toolbar, text="Active employee accounts", font="TkHeadingFont").pack(side="left")
        ttk.Button(toolbar, text="Refresh", command=self.refresh_reminder_tab).pack(side="right")
        grid = ttk.Frame(self.dashboard)
        grid.pack(fill="both", expand=True)
        self.counts = {}
        for index, (key, label) in enumerate({**CATEGORY_LABELS, "due": "Updates due"}.items()):
            row, col = divmod(index, 2)
            grid.columnconfigure(col, weight=1, uniform="cards")
            grid.rowconfigure(row, weight=1)
            card = ttk.LabelFrame(grid, text=label, padding=8)
            card.grid(row=row, column=col, columnspan=2 if key == "due" else 1, sticky="nsew", padx=4, pady=4)
            self.counts[key] = tk.StringVar()
            ttk.Label(card, textvariable=self.counts[key], anchor="center", font="TkHeadingFont").pack(fill="both", expand=True)

        self.build_tab(self.tab_password_book, "password_book", "Password Book")
        self.build_tab(self.tab_mobile_book, "mobile_devices", "Mobile Devices")
        self.build_tab(self.tab_computer_book, "computers", "Computers")
        self.build_tab(self.tab_admin, "admin", "Admin")
        self.build_reminder_tab(self.tab_reminders)
        self.build_settings_tab(self.tab_settings)

    @staticmethod
    def _normalize_employee_name(employee_name):
        """Normalize employee name for status and lookup comparisons."""
        return str(employee_name).strip().casefold()

    def _is_employee_active(self, employee_name, activity_map=None):
        """Return whether an employee is active, defaulting to active when unknown."""
        employee_key = self._normalize_employee_name(employee_name)
        if not employee_key:
            return True
        if activity_map is None:
            activity_map = self.storage.fetch_employee_activity_map()
        return activity_map.get(employee_key, True)

    def _bind_employee_autocomplete(self, combo, var, include_inactive):
        """Attach dynamic employee-name suggestions for combobox typing."""
        def apply_suggestions(show_dropdown):
            query = var.get().strip()
            if len(query) < MIN_EMPLOYEE_AUTOCOMPLETE_CHARS:
                combo.configure(values=())
                return
            suggestions = self.storage.fetch_employee_names(
                query=query,
                include_inactive=include_inactive,
            )
            combo.configure(values=suggestions)
            if show_dropdown and query and suggestions:
                combo.event_generate("<Down>")

        combo.bind("<KeyRelease>", lambda _event: apply_suggestions(show_dropdown=True))
        combo.bind("<Button-1>", lambda _event: apply_suggestions(show_dropdown=False))
        combo.bind("<<ComboboxSelected>>", lambda _event: apply_suggestions(show_dropdown=False))
        apply_suggestions(show_dropdown=False)

    def refresh_employee_autocomplete_values(self):
        """Refresh employee-name option lists for all tabs."""
        tabs = getattr(self, "tabs", {})
        for tab in tabs.values():
            employee_combo = tab.get("employee_combo")
            if employee_combo:
                employee_combo.configure(values=())

        if hasattr(self, "settings_employee_combo"):
            self.settings_employee_combo.configure(values=())

    def build_tab(self, parent, category_key, category_label):
        """Create one account-management tab with form, action buttons, and results table."""
        container = ttk.Frame(parent, padding=10)
        container.pack(fill="both", expand=True)

        form_frame = ttk.Frame(container)
        form_frame.pack(fill="x")

        employee_var = tk.StringVar()
        account_var = tk.StringVar()
        username_var = tk.StringVar()
        phone_var = tk.StringVar()
        website_var = tk.StringVar()
        password_var = tk.StringVar()
        notes_var = tk.StringVar()

        ttk.Label(form_frame, text="Employee Name").grid(row=0, column=0, sticky="e", padx=(2, 3), pady=3)
        employee_combo = ttk.Combobox(form_frame, textvariable=employee_var, width=30)
        employee_combo.grid(row=0, column=1, sticky="we", padx=(0, 10), pady=3)
        self._bind_employee_autocomplete(employee_combo, employee_var, include_inactive=False)

        ttk.Label(form_frame, text="Account Name").grid(row=0, column=2, sticky="e", padx=(2, 3), pady=3)
        ttk.Entry(form_frame, textvariable=account_var, width=30).grid(row=0, column=3, sticky="we", padx=(0, 10), pady=3)

        ttk.Label(form_frame, text="Username").grid(row=1, column=0, sticky="e", padx=(2, 3), pady=3)
        ttk.Entry(form_frame, textvariable=username_var, width=30).grid(row=1, column=1, sticky="we", padx=(0, 10), pady=3)

        if category_key == "mobile_devices":
            ttk.Label(form_frame, text="Phone Number").grid(row=1, column=2, sticky="e", padx=(2, 3), pady=3)
            ttk.Entry(form_frame, textvariable=phone_var, width=30).grid(row=1, column=3, sticky="we", padx=(0, 10), pady=3)

        ttk.Label(form_frame, text="Website URL").grid(row=2, column=0, sticky="e", padx=(2, 3), pady=3)
        ttk.Entry(form_frame, textvariable=website_var, width=30).grid(row=2, column=1, sticky="we", padx=(0, 10), pady=3)

        ttk.Label(form_frame, text="Password").grid(row=2, column=2, sticky="e", padx=(2, 3), pady=3)
        password_entry = ttk.Entry(form_frame, textvariable=password_var, width=30, show="•")
        password_entry.grid(row=2, column=3, sticky="we", padx=(0, 6), pady=3)
        show_password_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form_frame,
            text="Show",
            variable=show_password_var,
            command=lambda entry=password_entry, flag=show_password_var: entry.configure(
                show="" if flag.get() else "•"
            ),
        ).grid(row=2, column=4, sticky="w", padx=(0, 0), pady=3)

        ttk.Label(form_frame, text="Notes").grid(row=3, column=0, sticky="e", padx=(2, 3), pady=3)
        ttk.Entry(form_frame, textvariable=notes_var, width=90).grid(row=3, column=1, columnspan=3, sticky="we", padx=(0, 10), pady=3)

        form_frame.columnconfigure(0, weight=0)
        form_frame.columnconfigure(1, weight=1)
        form_frame.columnconfigure(2, weight=0)
        form_frame.columnconfigure(3, weight=1)
        form_frame.columnconfigure(4, weight=0)

        button_frame = ttk.Frame(container)
        button_frame.pack(fill="x", pady=(6, 8))

        ttk.Button(button_frame, text="Add", command=lambda key=category_key: self.add_record(key)).pack(side="left", padx=4)
        ttk.Button(button_frame, text="Update", command=lambda key=category_key: self.update_record(key)).pack(side="left", padx=4)
        ttk.Button(button_frame, text="Delete", command=lambda key=category_key: self.delete_record(key)).pack(side="left", padx=4)
        ttk.Button(button_frame, text="Search", command=lambda key=category_key: self.search_records(key)).pack(side="left", padx=4)
        ttk.Button(button_frame, text="Clear", command=lambda key=category_key: self.clear_fields(key)).pack(side="left", padx=4)
        ttk.Button(button_frame, text="Open Website", state="disabled" if self.public else "normal",
                   command=lambda key=category_key: self.open_website(key)).pack(side="left", padx=4)
        ttk.Button(
            button_frame,
            text="Generate Password",
            command=lambda key=category_key: self.generate_and_fill_password(key),
        ).pack(side="left", padx=4)
        if not self.public:
            transfers = ttk.Frame(container)
            transfers.pack(fill="x", pady=(0, 6))
            for label, action in (("Import", self.import_records), ("Export", self.export_records),
                                  ("Template Export", self.export_template_records)):
                ttk.Button(transfers, text=label, command=lambda fn=action: fn(category_key)).pack(side="left", padx=4)
            ttk.Label(transfers, text=f"{category_label} | Encrypted backups only").pack(side="right")

        columns = ["employee_name", "account_name", "username"]
        if category_key == "mobile_devices":
            columns.append("phone_number")
        columns.extend(["website_url", "account_password", "notes"])
        columns = tuple(columns)
        tree = ttk.Treeview(container, columns=columns, show="headings", selectmode="browse", height=16)
        tree.heading("employee_name", text="Employee Name")
        tree.heading("account_name", text="Account Name")
        tree.heading("username", text="Username")
        if category_key == "mobile_devices":
            tree.heading("phone_number", text="Phone Number")
        tree.heading("website_url", text="Website URL")
        tree.heading("account_password", text="Password")
        tree.heading("notes", text="Notes")

        tree.column("employee_name", width=220, anchor="w")
        tree.column("account_name", width=220, anchor="w")
        tree.column("username", width=180, anchor="w")
        if category_key == "mobile_devices":
            tree.column("phone_number", width=160, anchor="w")
        tree.column("website_url", width=240, anchor="w")
        tree.column("account_password", width=170, anchor="w")
        tree.column("notes", width=300, anchor="w")

        self._pack_table(container, tree)

        tree.bind("<<TreeviewSelect>>", lambda _event, key=category_key: self.on_tree_select(key))

        self.tabs[category_key] = {
            "employee_var": employee_var,
            "account_var": account_var,
            "username_var": username_var,
            "phone_var": phone_var,
            "website_var": website_var,
            "password_var": password_var,
            "notes_var": notes_var,
            "password_entry": password_entry,
            "show_password_var": show_password_var,
            "employee_combo": employee_combo,
            "tree": tree,
            "selected_id": None,
            "selected_snapshot": None,
        }

    @staticmethod
    def _pack_table(container, tree):
        x_scroll = ttk.Scrollbar(container, orient="horizontal", command=tree.xview)
        y_scroll = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
        tree.configure(xscrollcommand=x_scroll.set, yscrollcommand=y_scroll.set)
        x_scroll.pack(side="bottom", fill="x")
        y_scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)

    def build_reminder_tab(self, parent):
        """Create the dedicated reminder tab listing exact overdue records."""
        container = ttk.Frame(parent, padding=10)
        container.pack(fill="both", expand=True)

        top_bar = ttk.Frame(container)
        top_bar.pack(fill="x", pady=(0, 8))

        ttk.Label(
            top_bar,
            textvariable=self.reminder_description_var,
        ).pack(fill="x", padx=4, pady=4)

        ttk.Button(top_bar, text="Refresh", command=self.refresh_reminder_tab).pack(side="right", padx=4)
        if not self.public:
            ttk.Button(top_bar, text="Export All", command=self.export_all_records).pack(side="right", padx=4)
            ttk.Button(top_bar, text="Import All", command=self.import_all_records).pack(side="right", padx=4)
            ttk.Button(top_bar, text="Template All", command=self.export_all_template_records).pack(side="right", padx=4)

        columns = ("category", "employee_name", "account_name", "username", "updated_at", "days_since_update")
        self.reminder_tree = ttk.Treeview(container, columns=columns, show="headings", height=20)
        self.reminder_tree.heading("category", text="Category")
        self.reminder_tree.heading("employee_name", text="Employee Name")
        self.reminder_tree.heading("account_name", text="Account Name")
        self.reminder_tree.heading("username", text="Username")
        self.reminder_tree.heading("updated_at", text="Last Updated")
        self.reminder_tree.heading("days_since_update", text="Days Since Update")

        self.reminder_tree.column("category", width=170, anchor="w")
        self.reminder_tree.column("employee_name", width=210, anchor="w")
        self.reminder_tree.column("account_name", width=210, anchor="w")
        self.reminder_tree.column("username", width=210, anchor="w")
        self.reminder_tree.column("updated_at", width=230, anchor="w")
        self.reminder_tree.column("days_since_update", width=180, anchor="center")

        self._pack_table(container, self.reminder_tree)

    def load_all_tabs(self):
        """Load records into all account tabs."""
        for category_key in self.tabs:
            self.load_tab_data(category_key)
        self.refresh_employee_autocomplete_values()

    def load_tab_data(self, category_key, search_filters=None):
        """Populate one account tab Treeview, optionally filtered by supported fields."""
        self.clear_fields(category_key)
        tree = self.tabs[category_key]["tree"]
        for item_id in tree.get_children():
            tree.delete(item_id)

        records = self.storage.fetch_records(category_key, search_filters=search_filters)
        employee_activity = self.storage.fetch_employee_activity_map()
        for row in records:
            if not self._is_employee_active(row.get("employee_name", ""), employee_activity):
                continue
            row_values = [
                row["employee_name"],
                row["account_name"],
                row["username"],
            ]
            if category_key == "mobile_devices":
                row_values.append(row.get("phone_number") or "")
            row_values.extend([
                row.get("website_url") or "",
                "••••••••",
                row.get("notes") or "",
            ])
            tree.insert(
                "",
                "end",
                iid=str(row["password_id"]),
                values=tuple(row_values),
            )

    def refresh_reminder_tab(self):
        """Reload reminder tab with all overdue records across categories."""
        if self.reminder_tree is None:
            return

        for item_id in self.reminder_tree.get_children():
            self.reminder_tree.delete(item_id)

        reminder_days = self.get_password_reminder_days()
        self._update_reminder_description(reminder_days)
        for key, count in self.storage.active_counts().items():
            self.counts[key].set(str(count))
        self.counts["due"].set("Off")
        if reminder_days is None:
            return

        employee_activity = self.storage.fetch_employee_activity_map()
        due_records = self.storage.fetch_all_due_password_reminders(days=reminder_days)
        for record in due_records:
            if not self._is_employee_active(record.get("employee_name", ""), employee_activity):
                continue
            self.reminder_tree.insert(
                "",
                "end",
                values=(
                    record["category_label"],
                    record["employee_name"],
                    record["account_name"],
                    record["username"],
                    record["updated_at"],
                    record["days_since_update"],
                ),
            )
        self.counts["due"].set(str(len(self.reminder_tree.get_children())))

    def on_tree_select(self, category_key):
        """Mirror selected row values into the tab form fields."""
        tree = self.tabs[category_key]["tree"]
        selected = tree.selection()
        if not selected:
            self.clear_fields(category_key)
            return

        selected_id = selected[0]
        self.tabs[category_key]["selected_id"] = selected_id
        self.tabs[category_key]["show_password_var"].set(False)
        self.tabs[category_key]["password_entry"].configure(show="•")
        try:
            record = self.storage.fetch_record(category_key, int(selected_id))
        except Exception as exc:
            self.handle_ui_exception("Load Error", "Unable to load the selected record.", "select_record", exc)
            self.clear_fields(category_key)
            return
        if not record:
            self.clear_fields(category_key)
            return
        if not self._is_employee_active(record.get("employee_name", "")):
            self.clear_fields(category_key)
            return

        self.tabs[category_key]["selected_snapshot"] = dict(record)

        self.tabs[category_key]["employee_var"].set(record.get("employee_name", ""))
        self.tabs[category_key]["account_var"].set(record.get("account_name", ""))
        self.tabs[category_key]["username_var"].set(record.get("username", ""))
        if "phone_var" in self.tabs[category_key]:
            self.tabs[category_key]["phone_var"].set(record.get("phone_number", "") or "")
        if "website_var" in self.tabs[category_key]:
            self.tabs[category_key]["website_var"].set(record.get("website_url", "") or "")
        self.tabs[category_key]["password_var"].set(record["account_password"])
        self.tabs[category_key]["notes_var"].set(record.get("notes", "") or "")

    def clear_fields(self, category_key):
        """Clear form fields and row selection for one tab."""
        self.tabs[category_key]["employee_var"].set("")
        self.tabs[category_key]["account_var"].set("")
        self.tabs[category_key]["username_var"].set("")
        if "phone_var" in self.tabs[category_key]:
            self.tabs[category_key]["phone_var"].set("")
        if "website_var" in self.tabs[category_key]:
            self.tabs[category_key]["website_var"].set("")
        self.tabs[category_key]["password_var"].set("")
        self.tabs[category_key]["notes_var"].set("")
        self.tabs[category_key]["show_password_var"].set(False)
        self.tabs[category_key]["password_entry"].configure(show="•")
        self.tabs[category_key]["selected_id"] = None
        self.tabs[category_key]["selected_snapshot"] = None

        tree = self.tabs[category_key]["tree"]
        current_selection = tree.selection()
        if current_selection:
            tree.selection_remove(current_selection)

    def read_form(self, category_key):
        """Read the current tab form into a normalized record payload."""
        employee_name = self.tabs[category_key]["employee_var"].get().strip()
        account_name = self.tabs[category_key]["account_var"].get().strip()
        username = self.tabs[category_key]["username_var"].get().strip()
        phone_number = ""
        if "phone_var" in self.tabs[category_key]:
            phone_number = self.tabs[category_key]["phone_var"].get().strip()
        website_url = ""
        if "website_var" in self.tabs[category_key]:
            website_url = self.tabs[category_key]["website_var"].get().strip()
        account_password = self.tabs[category_key]["password_var"].get()
        notes = self.tabs[category_key]["notes_var"].get().strip()

        return {
            "employee_name": employee_name,
            "account_name": account_name,
            "username": username,
            "phone_number": phone_number,
            "website_url": website_url,
            "account_password": account_password,
            "notes": notes,
        }

    def open_website(self, category_key):
        """Open the current Website URL value in the default browser."""
        if self.public:
            messagebox.showwarning("PUBLIC", "Opening websites is disabled for examples.")
            return
        website_url = ""
        if "website_var" in self.tabs[category_key]:
            website_url = self.tabs[category_key]["website_var"].get().strip()
        if not website_url:
            messagebox.showwarning("Website URL Required", "Enter or select a Website URL to open.")
            return

        candidate_url = website_url
        if "//" not in candidate_url:
            candidate_url = f"https://{candidate_url}"

        try:
            parsed = urlparse(candidate_url)
            valid = (parsed.scheme in ("http", "https") and parsed.hostname and parsed.username is None
                     and not re.search(r'[\s\x00-\x1f"\\]', website_url))
        except ValueError:
            valid = False
        if not valid:
            messagebox.showwarning("Invalid URL", "Enter a valid website URL, such as example.com.")
            return

        try:
            webbrowser.open(candidate_url)
        except Exception as exc:
            self.handle_ui_exception(
                "Open Website Error",
                "Unable to open the selected website.",
                "open_website",
                exc,
            )

    def add_record(self, category_key):
        """Add a new record from the current form values."""
        payload = self.read_form(category_key)
        if not self.validate_required_fields(payload):
            return
        if not self._is_employee_active(payload.get("employee_name", "")):
            messagebox.showwarning(
                "Employee Deactivated",
                "Activate this employee in Settings before adding records.",
            )
            return

        try:
            self.storage.add_record(category_key, payload)
            self._saved()
            self.load_tab_data(category_key)
            self.refresh_reminder_tab()
            self.refresh_employee_autocomplete_values()
            self.clear_fields(category_key)
            messagebox.showinfo("Added", "Record added successfully.")
        except ValueError:
            messagebox.showwarning("Add Failed", "Check for duplicate accounts and verify the active store.")
        except Exception as exc:
            self.handle_ui_exception(
                "Error",
                "Failed to add record. Reopen the vault and check the record before retrying.",
                "add_record",
                exc,
            )

    def update_record(self, category_key):
        """Update the selected record using current form values."""
        selected_id = self.tabs[category_key]["selected_id"]
        if not selected_id:
            messagebox.showwarning("Selection Required", "Select a record to update.")
            return

        payload = self.read_form(category_key)
        if not self.validate_required_fields(payload):
            return
        if not self._is_employee_active(payload.get("employee_name", "")):
            messagebox.showwarning(
                "Employee Deactivated",
                "Activate this employee in Settings before updating records.",
            )
            return

        try:
            self.storage.update_record(
                category_key, int(selected_id), payload,
                expected_record=self.tabs[category_key].get("selected_snapshot"),
            )
            self.load_tab_data(category_key)
            self.refresh_reminder_tab()
            self.refresh_employee_autocomplete_values()
            self.clear_fields(category_key)
            self._saved()
            messagebox.showinfo("Updated", "Record updated successfully.")
        except RecordConflictError:
            messagebox.showwarning("Record Changed", "This record changed in another window. Reload it before editing.")
        except ValueError:
            messagebox.showwarning("Update Failed", "Check for duplicate accounts and verify the active store.")
        except Exception as exc:
            self.handle_ui_exception(
                "Error",
                "Failed to update record. Reopen the vault and check the record before retrying.",
                "update_record",
                exc,
            )

    def delete_record(self, category_key):
        """Delete the selected row for the active category tab."""
        selected_id = self.tabs[category_key]["selected_id"]
        if not selected_id:
            messagebox.showwarning("Selection Required", "Select a record to delete.")
            return

        confirmed = messagebox.askokcancel("Confirm Delete", "Delete selected record?")
        if not confirmed:
            return

        try:
            self.storage.delete_record(
                category_key, int(selected_id),
                expected_record=self.tabs[category_key].get("selected_snapshot"),
            )
            self.load_tab_data(category_key)
            self.refresh_reminder_tab()
            self.refresh_employee_autocomplete_values()
            self.clear_fields(category_key)
            self._saved()
            messagebox.showinfo("Deleted", "Record deleted successfully.")
        except RecordConflictError:
            messagebox.showwarning("Record Changed", "This record changed in another window. Reload it before deleting.")
        except Exception as exc:
            self.handle_ui_exception(
                "Error",
                "Failed to delete record. Reopen the vault and check the record before retrying.",
                "delete_record",
                exc,
            )

    def search_records(self, category_key):
        """Filter one tab by employee name, account name, and username."""
        search_filters = {
            "employee_name": self.tabs[category_key]["employee_var"].get().strip(),
            "account_name": self.tabs[category_key]["account_var"].get().strip(),
            "username": self.tabs[category_key]["username_var"].get().strip(),
        }
        if "phone_var" in self.tabs[category_key]:
            search_filters["phone_number"] = self.tabs[category_key]["phone_var"].get().strip()
        if "website_var" in self.tabs[category_key]:
            search_filters["website_url"] = self.tabs[category_key]["website_var"].get().strip()
        self.clear_fields(category_key)
        self.load_tab_data(category_key, search_filters=search_filters)

    def generate_and_fill_password(self, category_key):
        """Generate a password and pre-fill the password entry field."""
        try:
            generated_password = self._generate_password()
        except (ValueError, FileNotFoundError):
            messagebox.showwarning("Generator Settings", GENERATOR_GUIDANCE)
            return
        except Exception as exc:
            self.handle_ui_exception(
                "Generator Error",
                "Unable to generate a password with current settings.",
                "generate_password",
                exc,
            )
            return

        self.tabs[category_key]["password_var"].set(generated_password)

    def _generate_password(self):
        if self.public:
            return password_generator.generate_password(public=True)
        return password_generator.generate_password()

    def _private_only(self):
        if self.public:
            messagebox.showwarning("PRIVATE only", "Imports, backups and templates are disabled in PUBLIC.")
        return not self.public

    def import_records(self, category_key):
        """Import records into one category from an encrypted vault backup or tabular file."""
        if not self._private_only():
            return
        file_path = filedialog.askopenfilename(
            title="Import Password Data",
            filetypes=[
                ("Supported files", "*.vault *.csv *.xlsx"),
                ("Encrypted vault files", "*.vault"),
                ("CSV files", "*.csv"),
                ("Excel files", "*.xlsx"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            if file_path.lower().endswith(".vault"):
                while True:
                    backup_password = self._prompt_backup_password()
                    if backup_password is None:
                        return
                    try:
                        imported, skipped = self.storage.import_records_from_file(
                            category_key, file_path, backup_password=backup_password
                        )
                        break
                    except BackupUnlockError:
                        if not messagebox.askretrycancel(
                            "Backup Unlock Failed",
                            "The backup password did not unlock this file, or the file is damaged. "
                            "Try again or cancel; no records were imported.",
                        ):
                            return
            else:
                imported, skipped = self.storage.import_records_from_file(category_key, file_path)
            if imported:
                self._saved()
            self.load_tab_data(category_key)
            self.refresh_reminder_tab()
            self.refresh_employee_autocomplete_values()
            messagebox.showinfo(
                "Import Complete",
                f"Imported: {imported}\nSkipped invalid rows: {skipped}",
            )
        except RecordConflictError:
            messagebox.showerror(
                "Import Conflict",
                "An account in this import matches an existing vault account or another "
                "incoming row. Nothing was imported. Review the copies before retrying.",
            )
        except Exception as exc:
            self.handle_ui_exception(
                "Import Error",
                "Failed to import records. Confirm the file format and check the vault before retrying.",
                "import_records",
                exc,
            )

    def _prompt_backup_password(self):
        """Ask for the password protecting the selected backup, if any."""
        return simpledialog.askstring(
            "Unlock Backup",
            "Enter the master password used for this backup file.\n"
            "It may differ from the current vault password.",
            show="*",
        )

    def export_records(self, category_key):
        """Export one category to an encrypted vault backup."""
        if not self._private_only():
            return
        default_name = f"{category_key}_backup_{datetime.now():%Y%m%d_%H%M%S}"
        file_path = filedialog.asksaveasfilename(
            title="Export Password Data",
            defaultextension=".vault",
            initialfile=default_name,
            confirmoverwrite=False,
            filetypes=[
                ("Encrypted vault files", "*.vault"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            self.storage.export_records_to_file(category_key, file_path)
            messagebox.showinfo("Export Complete", f"Backup saved to:\n{file_path}")
        except FileExistsError:
            messagebox.showwarning("Backup Exists", "Choose a new backup filename; existing files are not replaced.")
        except Exception as exc:
            self.handle_ui_exception(
                "Export Error",
                "Failed to export records. Check the destination and try again.",
                "export_records",
                exc,
            )

    def export_template_records(self, category_key):
        """Export header-only CSV/XLSX template for one category."""
        if not self._private_only():
            return
        default_name = f"{category_key}_template"
        file_path = filedialog.asksaveasfilename(
            title="Export Category Template",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[
                ("CSV files", "*.csv"),
                ("Excel files", "*.xlsx"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            self.storage.export_template_to_file(category_key, file_path)
            messagebox.showinfo("Template Export Complete", f"Template saved to:\n{file_path}")
        except Exception as exc:
            self.handle_ui_exception(
                "Template Export Error",
                "Failed to export template. Check the destination and try again.",
                "export_template_records",
                exc,
            )

    def import_all_records(self):
        """Import all categories from an encrypted vault backup or tabular file."""
        if not self._private_only():
            return
        file_path = filedialog.askopenfilename(
            title="Import Full Backup",
            filetypes=[
                ("Supported files", "*.vault *.csv *.xlsx"),
                ("Encrypted vault files", "*.vault"),
                ("CSV files", "*.csv"),
                ("Excel files", "*.xlsx"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            if file_path.lower().endswith(".vault"):
                while True:
                    backup_password = self._prompt_backup_password()
                    if backup_password is None:
                        return
                    try:
                        summary = self.storage.import_all_records_from_file(
                            file_path, backup_password=backup_password
                        )
                        break
                    except BackupUnlockError:
                        if not messagebox.askretrycancel(
                            "Backup Unlock Failed",
                            "The backup password did not unlock this file, or the file is damaged. "
                            "Try again or cancel; no records were imported.",
                        ):
                            return
            else:
                summary = self.storage.import_all_records_from_file(file_path)
            if any(summary.values()):
                self._saved()
            self.load_all_tabs()
            self.refresh_reminder_tab()
            self.refresh_employee_autocomplete_values()
            messagebox.showinfo(
                "Import Complete",
                (
                    "Imported by category:\n"
                    f"Password Book: {summary['password_book']}\n"
                    f"Mobile Devices: {summary['mobile_devices']}\n"
                    f"Computers: {summary['computers']}\n"
                    f"Admin: {summary['admin']}"
                ),
            )
        except RecordConflictError:
            messagebox.showerror(
                "Import Conflict",
                "An account in this import matches an existing vault account or another "
                "incoming row. Nothing was imported. Review the copies before retrying.",
            )
        except Exception as exc:
            self.handle_ui_exception(
                "Import Error",
                "Failed to import backup. Confirm the file format and check the vault before retrying.",
                "import_all_records",
                exc,
            )

    def export_all_records(self):
        """Export all categories to one encrypted vault backup."""
        if not self._private_only():
            return
        file_path = filedialog.asksaveasfilename(
            title="Export Full Backup",
            defaultextension=".vault",
            initialfile=f"password_manager_full_backup_{datetime.now():%Y%m%d_%H%M%S}",
            confirmoverwrite=False,
            filetypes=[
                ("Encrypted vault files", "*.vault"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            self.storage.export_all_records_to_file(file_path)
            messagebox.showinfo("Export Complete", f"Full backup saved to:\n{file_path}")
        except FileExistsError:
            messagebox.showwarning("Backup Exists", "Choose a new backup filename; existing files are not replaced.")
        except Exception as exc:
            self.handle_ui_exception(
                "Export Error",
                "Failed to export backup. Check the destination and try again.",
                "export_all_records",
                exc,
            )

    def export_all_template_records(self):
        """Export header-only CSV/XLSX template for full multi-category imports."""
        if not self._private_only():
            return
        file_path = filedialog.asksaveasfilename(
            title="Export Full Template",
            defaultextension=".csv",
            initialfile="password_manager_full_template",
            filetypes=[
                ("CSV files", "*.csv"),
                ("Excel files", "*.xlsx"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            self.storage.export_all_template_to_file(file_path)
            messagebox.showinfo("Template Export Complete", f"Template saved to:\n{file_path}")
        except Exception as exc:
            self.handle_ui_exception(
                "Template Export Error",
                "Failed to export template. Check the destination and try again.",
                "export_all_template_records",
                exc,
            )

    def validate_required_fields(self, payload):
        """Validate required fields before add/update operations."""
        required = ["employee_name", "account_name", "username", "account_password"]
        missing = [field for field in required if not payload[field].strip()]
        if missing:
            messagebox.showwarning(
                "Required Fields",
                "Please complete: " + ", ".join(missing),
            )
            return False
        return True

    def check_password_reminders(self):
        """Show a startup popup summary for overdue password updates."""
        reminder_days = self.get_password_reminder_days()
        if reminder_days is None:
            return

        due_records = self.storage.fetch_all_due_password_reminders(days=reminder_days)
        if not due_records:
            return

        employee_activity = self.storage.fetch_employee_activity_map()
        counts = {label: 0 for label in CATEGORY_LABELS.values()}
        for row in due_records:
            if not self._is_employee_active(row.get("employee_name", ""), employee_activity):
                continue
            counts[row["category_label"]] += 1
        if sum(counts.values()) == 0:
            return

        summary_lines = [f"{label}: {counts[label]} due" for label in CATEGORY_LABELS.values()]

        messagebox.showwarning(
            "Password Update Reminder",
            f"Passwords due for update ({reminder_days}+ days):\n" + "\n".join(summary_lines),
        )

    def _settings(self):
        if self.public:
            return password_generator.get_password_settings(public=True)
        return password_generator.get_password_settings()

    def get_password_reminder_days(self):
        """Return reminder threshold as days, or None when reminders are disabled."""
        settings = self._settings()
        reminder_setting = settings.get("reminder_days", 90)
        if isinstance(reminder_setting, str) and reminder_setting.lower() == "off":
            return None
        try:
            return int(reminder_setting)
        except (TypeError, ValueError):
            return 90

    def _update_reminder_description(self, reminder_days):
        """Update reminder-tab helper text based on configured threshold."""
        if reminder_days is None:
            self.reminder_description_var.set(
                "Password reminders are disabled in Settings (Reminder Days: Off)."
            )
            return
        self.reminder_description_var.set(
            f"Passwords listed below are overdue for update ({reminder_days}+ days since last update)."
        )

    def build_settings_tab(self, parent):
        """Create settings controls for password generation behavior."""
        container = ttk.Frame(parent, padding=4)
        container.pack(fill="both", expand=True)
        container.columnconfigure((0, 1), weight=1)
        form = ttk.LabelFrame(container, text="Password generator and reminders", padding=8)
        form.grid(row=0, column=0, rowspan=3, sticky="nsew", padx=(0, 8))
        form.columnconfigure(1, weight=1)

        self.settings_vars = {
            "theme": tk.StringVar(),
            "format": tk.StringVar(value="scrambled"),
            "word_count": tk.StringVar(value="2"),
            "numbers_count": tk.StringVar(value="2"),
            "symbols_count": tk.StringVar(value="1"),
            "letters_count": tk.StringVar(value="12"),
            "reminder_days": tk.StringVar(value="90"),
            "capitalize_words": tk.BooleanVar(value=True),
            "high_security_mode": tk.BooleanVar(value=True),
        }

        ttk.Label(form, text="Format").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        format_combo = ttk.Combobox(
            form,
            textvariable=self.settings_vars["format"],
            state="readonly",
            values=("word_symbol_word_numbers", "word_number_chunks", "scrambled"),
            width=28,
        )
        format_combo.grid(row=0, column=1, sticky="w", padx=5, pady=5)
        format_combo.bind("<<ComboboxSelected>>", lambda _event: self._toggle_settings_fields())

        ttk.Label(form, text="Words").grid(row=1, column=0, sticky="w", padx=5, pady=5)
        self.words_entry = ttk.Entry(form, textvariable=self.settings_vars["word_count"], width=12)
        self.words_entry.grid(row=1, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(form, text="Numbers").grid(row=2, column=0, sticky="w", padx=5, pady=5)
        self.numbers_entry = ttk.Entry(form, textvariable=self.settings_vars["numbers_count"], width=12)
        self.numbers_entry.grid(row=2, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(form, text="Symbols").grid(row=3, column=0, sticky="w", padx=5, pady=5)
        self.symbols_entry = ttk.Entry(form, textvariable=self.settings_vars["symbols_count"], width=12)
        self.symbols_entry.grid(row=3, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(form, text="Scrambled Letters").grid(row=4, column=0, sticky="w", padx=5, pady=5)
        self.letters_entry = ttk.Entry(form, textvariable=self.settings_vars["letters_count"], width=12)
        self.letters_entry.grid(row=4, column=1, sticky="w", padx=5, pady=5)

        self.capitalize_check = ttk.Checkbutton(
            form,
            text="Capitalize Words",
            variable=self.settings_vars["capitalize_words"],
        )
        self.capitalize_check.grid(row=5, column=0, columnspan=2, sticky="w", padx=5, pady=(8, 5))

        self.high_security_check = ttk.Checkbutton(
            form,
            text="Enable High Security Word-List Rules",
            variable=self.settings_vars["high_security_mode"],
        )
        self.high_security_check.grid(row=6, column=0, columnspan=2, sticky="w", padx=5, pady=(2, 5))

        ttk.Label(form, text="Reminder Days").grid(row=7, column=0, sticky="w", padx=5, pady=5)
        reminder_combo = ttk.Combobox(
            form,
            textvariable=self.settings_vars["reminder_days"],
            state="readonly",
            values=("30", "60", "90", "Off"),
            width=12,
        )
        reminder_combo.grid(row=7, column=1, sticky="w", padx=5, pady=5)

        help_text = (
            "Format examples:\n"
            "- word_symbol_word_numbers: Word;Word75\n"
            "- word_number_chunks: Word76Word64word23\n"
            "- scrambled: wd}o75(rrod$w8"
        )
        ttk.Label(form, text="Theme").grid(row=8, column=0, sticky="w", padx=5, pady=5)
        ttk.Combobox(
            form, textvariable=self.settings_vars["theme"], state="readonly",
            values=self.style.theme_names(), width=28,
        ).grid(row=8, column=1, sticky="ew", padx=5, pady=5)
        ttk.Label(form, text=help_text, justify="left").grid(row=9, column=0, columnspan=2, sticky="w", padx=5, pady=(8, 0))

        employee_frame = ttk.LabelFrame(container, text="Employee Status", padding=12)
        employee_frame.grid(row=0, column=1, sticky="new")

        ttk.Label(employee_frame, text="Employee Name").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.settings_employee_combo = ttk.Combobox(
            employee_frame,
            textvariable=self.settings_employee_var,
            width=25,
        )
        self.settings_employee_combo.grid(row=0, column=1, sticky="w", padx=5, pady=5)
        self._bind_employee_autocomplete(
            self.settings_employee_combo,
            self.settings_employee_var,
            include_inactive=True,
        )

        ttk.Button(
            employee_frame,
            text="Search",
            command=self.search_employee_for_settings,
        ).grid(row=0, column=2, sticky="w", padx=5, pady=5)
        action_button_row = ttk.Frame(employee_frame)
        action_button_row.grid(row=1, column=1, sticky="w", padx=5, pady=5)
        ttk.Button(
            action_button_row,
            text="Activate",
            command=lambda: self.set_employee_active_state(True),
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            action_button_row,
            text="Deactivate",
            command=lambda: self.set_employee_active_state(False),
        ).pack(side="left")
        ttk.Button(
            action_button_row,
            text="Clear employee",
            command=self.clear_settings_employee_field,
        ).pack(side="left", padx=(6, 0))
        ttk.Label(employee_frame, textvariable=self.employee_status_var, wraplength=340).grid(
            row=2, column=0, columnspan=3, sticky="w", padx=5, pady=(6, 0)
        )
        employee_frame.columnconfigure(1, weight=0)

        button_bar = ttk.Frame(container)
        button_bar.grid(row=3, column=0, columnspan=2, sticky="ew", pady=8)

        ttk.Button(button_bar, text="Save Settings", command=self.save_settings_from_form).pack(side="left", padx=4)
        ttk.Button(button_bar, text="Reload", command=self.load_settings_form).pack(side="left", padx=4)
        ttk.Button(button_bar, text="Generate Preview", command=self.generate_settings_preview).pack(side="left", padx=4)

        ttk.Label(button_bar, textvariable=self.settings_status_var).pack(side="right", padx=4)

        preview_frame = ttk.LabelFrame(container, text="Preview", padding=10)
        preview_frame.grid(row=1, column=1, sticky="ew")
        self.settings_preview_var = tk.StringVar(value="")
        ttk.Entry(preview_frame, textvariable=self.settings_preview_var, width=32, state="readonly").pack(fill="x", padx=4, pady=4)
        note = ("PUBLIC saves plaintext examples. Never enter real credentials." if self.public else
                "PRIVATE records stay in the encrypted vault. Generator preferences are stored separately.")
        ttk.Label(container, text=note, wraplength=340).grid(row=2, column=1, sticky="nw", padx=8)

        self.load_settings_form()
        self.refresh_employee_autocomplete_values()

    def search_employee_for_settings(self):
        """Locate employees by name fragment and show their active state."""
        query = self.settings_employee_var.get().strip()
        if not query:
            messagebox.showwarning("Employee Name Required", "Enter an employee name to search.")
            return
        if len(query) < MIN_EMPLOYEE_AUTOCOMPLETE_CHARS:
            messagebox.showwarning(
                "Employee Name Required",
                f"Enter at least {MIN_EMPLOYEE_AUTOCOMPLETE_CHARS} letters to search.",
            )
            return

        matches = self.storage.search_employees(query)
        if not matches:
            self.employee_status_var.set("No matching employee found.")
            messagebox.showinfo("No Match", "No employee matched the search value.")
            return

        exact_match = next(
            (
                row for row in matches
                if self._normalize_employee_name(row["employee_name"]) == self._normalize_employee_name(query)
            ),
            None,
        )
        selected = exact_match or matches[0]
        employee_name = selected["employee_name"]
        self.settings_employee_var.set(employee_name)
        self.employee_status_var.set(
            f"{employee_name} is currently {'Active' if selected['active'] else 'Deactivated'}."
        )

        if len(matches) > 1 and exact_match is None:
            preview_names = ", ".join(row["employee_name"] for row in matches[:5])
            messagebox.showinfo(
                "Multiple Matches",
                f"Found {len(matches)} employees. Selected: {employee_name}\nTop matches: {preview_names}",
            )

    def clear_settings_employee_field(self):
        """Clear the Settings employee search field and reset autocomplete values."""
        self.settings_employee_var.set("")
        if hasattr(self, "settings_employee_combo"):
            self.settings_employee_combo.configure(values=())

    def set_employee_active_state(self, is_active):
        """Activate or deactivate an employee and refresh visible records."""
        employee_name = self.settings_employee_var.get().strip()
        if not employee_name:
            messagebox.showwarning("Employee Name Required", "Enter or search an employee name first.")
            return

        try:
            resolved_name = self.storage.set_employee_active(employee_name, is_active)
            self._saved()
        except ValueError:
            messagebox.showwarning("Employee Update Failed", "Check the employee name and active data file.")
            self.clear_settings_employee_field()
            return
        except Exception as exc:
            self.handle_ui_exception(
                "Employee Update Error",
                "Unable to update employee status. Retry after reopening the vault.",
                "set_employee_active_state",
                exc,
            )
            self.clear_settings_employee_field()
            return

        self.settings_employee_var.set(resolved_name)
        self.employee_status_var.set(
            f"{resolved_name} is now {'Active' if is_active else 'Deactivated'}."
        )
        self.load_all_tabs()
        self.refresh_reminder_tab()
        self.refresh_employee_autocomplete_values()
        messagebox.showinfo(
            "Employee Updated",
            f"{resolved_name} is now {'active' if is_active else 'deactivated'}.",
        )
        self.clear_settings_employee_field()

    def _toggle_settings_fields(self):
        """Enable or disable fields based on selected password format."""
        selected_format = self.settings_vars["format"].get()
        is_scrambled = selected_format == "scrambled"

        self.words_entry.configure(state="disabled" if is_scrambled else "normal")
        self.capitalize_check.configure(state="disabled" if is_scrambled else "normal")
        self.letters_entry.configure(state="normal" if is_scrambled else "disabled")

    def load_settings_form(self):
        """Load persisted generator settings into the Settings tab form."""
        settings = self._settings()
        self.settings_vars["theme"].set(settings.get("theme", "clam"))
        self.settings_vars["format"].set(settings["format"])
        self.settings_vars["word_count"].set(str(settings["word_count"]))
        self.settings_vars["numbers_count"].set(str(settings["numbers_count"]))
        self.settings_vars["symbols_count"].set(str(settings["symbols_count"]))
        self.settings_vars["letters_count"].set(str(settings["letters_count"]))
        self.settings_vars["capitalize_words"].set(bool(settings["capitalize_words"]))
        self.settings_vars["high_security_mode"].set(bool(settings.get("high_security_mode", True)))
        reminder_days = settings.get("reminder_days", 90)
        self.settings_vars["reminder_days"].set(
            "Off" if str(reminder_days).lower() == "off" else str(reminder_days)
        )
        self.settings_status_var.set("Settings loaded")
        self.employee_status_var.set("")
        self._toggle_settings_fields()
        self.refresh_employee_autocomplete_values()

    def save_settings_from_form(self):
        """Validate and persist generator settings from the UI form."""
        try:
            reminder_raw = self.settings_vars["reminder_days"].get().strip()
            payload = {
                "format": self.settings_vars["format"].get(),
                "word_count": int(self.settings_vars["word_count"].get().strip()),
                "numbers_count": int(self.settings_vars["numbers_count"].get().strip()),
                "symbols_count": int(self.settings_vars["symbols_count"].get().strip()),
                "letters_count": int(self.settings_vars["letters_count"].get().strip()),
                "capitalize_words": bool(self.settings_vars["capitalize_words"].get()),
                "high_security_mode": bool(self.settings_vars["high_security_mode"].get()),
                "reminder_days": "off" if reminder_raw.lower() == "off" else int(reminder_raw),
            }
        except ValueError:
            messagebox.showerror(
                "Invalid Settings",
                "Word, number, symbol, and letter counts must be integers and reminder days must be 30, 60, 90, or Off.",
            )
            return

        if payload["word_count"] <= 0:
            messagebox.showerror("Invalid Settings", "Word count must be greater than 0.")
            return
        if payload["numbers_count"] < 0 or payload["symbols_count"] < 0:
            messagebox.showerror("Invalid Settings", "Numbers and symbols must be 0 or greater.")
            return
        if payload["letters_count"] <= 0:
            messagebox.showerror("Invalid Settings", "Scrambled letters must be greater than 0.")
            return

        theme = self.settings_vars["theme"].get()
        if theme not in self.style.theme_names():
            messagebox.showerror("Unavailable Theme", "Choose an installed Tk theme.")
            return
        payload["theme"] = theme
        try:
            saved = password_generator.update_password_settings(payload, public=self.public)
        except ValueError:
            if payload["high_security_mode"]:
                details = (
                    "These settings could make a weak or excessively large password. "
                    "Use at least 12 scrambled letters, or increase the words, digits, "
                    "and symbols for a word-based password. Limits: 16 words and "
                    "128 letters, digits, or symbols."
                )
            else:
                details = (
                    "These settings are invalid for the selected format. "
                    "Check counts, format, and word list data."
                )
            messagebox.showerror(
                "Invalid Settings",
                details,
            )
            return
        except Exception as exc:
            self.handle_ui_exception(
                "Save Failed",
                "Unable to save settings. Check the word list and try again.",
                "save_settings",
                exc,
            )
            return

        self.style.theme_use(theme)
        self._saved()
        self.load_settings_form()
        self.settings_status_var.set("Settings saved")
        self.refresh_reminder_tab()
        messagebox.showinfo("Settings Saved", f"Generator format set to: {saved['format']}")

    def generate_settings_preview(self):
        """Generate a one-click preview using current stored settings."""
        try:
            preview = self._generate_password()
        except (ValueError, FileNotFoundError):
            messagebox.showwarning("Generator Settings", GENERATOR_GUIDANCE)
            return
        except Exception as exc:
            self.handle_ui_exception(
                "Preview Error",
                "Unable to generate preview with current settings.",
                "generate_preview",
                exc,
            )
            return
        self.settings_preview_var.set(preview)


class StorageManager:
    """Encrypted local persistence for the first, single-owner release."""

    @classmethod
    def restore_missing_vault_from_full_backup(cls, backup_path, master_password):
        """Restore only a missing initialized vault from a complete encrypted backup."""
        vault_path = os.path.join(BASE_DIR, "json_files", "password_data.vault")
        initialized_path = os.path.join(BASE_DIR, ".password-vault-initialized")
        if not os.path.lexists(initialized_path):
            raise VaultCryptoError("No initialized vault marker exists; recovery is not available.")

        with vault_transaction_lock(vault_path):
            if os.path.lexists(vault_path):
                raise VaultCryptoError("The vault is not missing; recovery will not replace it.")
            backup = load_encrypted_file(backup_path, master_password)
            if not isinstance(backup, dict) or "records" in backup or not all(
                category_key in backup for category_key in CATEGORY_LABELS
            ):
                raise VaultCryptoError("Recovery requires a full backup with every category.")
            if set(backup) - (set(CATEGORY_LABELS) | {"exported_at", "employee_statuses"}):
                raise VaultCryptoError("The full backup contains unsupported fields; no data was restored.")

            payload = {}
            max_id = 0
            for category_key in CATEGORY_LABELS:
                records = backup[category_key]
                if not isinstance(records, list):
                    raise VaultCryptoError("Recovery requires a full backup with every category.")
                payload[category_key] = []
                for row in records:
                    if not isinstance(row, dict):
                        raise VaultCryptoError("The full backup contains an invalid record.")
                    record = dict(row)
                    record.setdefault("_revision", 1)
                    payload[category_key].append(record)
                    raw_id = record.get("password_id")
                    if type(raw_id) is int and raw_id > max_id:
                        max_id = raw_id
            payload["next_id"] = max_id + 1
            if "employee_statuses" in backup:
                payload["employee_statuses"] = backup["employee_statuses"]
            cls._validate_json_payload(payload)
            try:
                save_encrypted_file(vault_path, payload, master_password, overwrite=False)
            except FileExistsError as exc:
                raise VaultCryptoError("The vault is not missing; recovery will not replace it.") from exc

    def __init__(self, master_password):
        """Prepare the local vault without silently falling back to plaintext."""
        self.base_dir = BASE_DIR
        self.master_password = master_password
        self.vault_path = os.path.join(self.base_dir, "json_files", "password_data.vault")
        # Keep this outside json_files so loss of the entire vault directory
        # still leaves evidence that a vault previously existed.
        self.initialized_path = os.path.join(self.base_dir, ".password-vault-initialized")
        self.legacy_json_store_path = os.path.join(self.base_dir, "json_files", "password_data.json")
        self.json_store_path = self.vault_path
        self.table_map = {
            "password_book": "password_manager",
            "mobile_devices": "password_manager_mobile_devices",
            "computers": "password_manager_computers",
            "admin": "password_manager_admin",
        }
        self.use_database = False
        self.fallback_warning = ""

        # Initialization can create or migrate a vault, so it is a transaction.
        with vault_transaction_lock(self.vault_path):
            self._initialize_storage()

    def _initialize_storage(self):
        """Create an encrypted vault, refusing to consume a legacy plaintext file."""
        if os.path.exists(self.legacy_json_store_path):
            raise VaultCryptoError(
                "A legacy plaintext password_data.json exists. Move it aside and review it manually; "
                "this app will not read plaintext credentials automatically."
            )
        self._ensure_json_store_exists()
        LOGGER.info("storage_backend_selected backend=encrypted_local_vault")

    def _create_table_sql(self, table_name):
        """Return table DDL aligned with project SQL schema naming."""
        return f"""
        CREATE TABLE IF NOT EXISTS {table_name} (
            password_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            employee_name VARCHAR(255) NOT NULL,
            account_name VARCHAR(255) NOT NULL,
            username VARCHAR(255) NOT NULL,
            account_password TEXT NOT NULL,
            notes TEXT,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT uq_{table_name}_account UNIQUE(employee_name, account_name, username)
        );
        """

    def _ensure_json_store_exists(self):
        """Create or validate the encrypted local vault."""
        if not os.path.exists(self.json_store_path):
            if os.path.lexists(self.initialized_path):
                raise VaultCryptoError("The previously initialized encrypted vault is missing. Restore a clean backup.")
            seed = {
                "password_book": [],
                "mobile_devices": [],
                "computers": [],
                "admin": [],
                "employee_statuses": {},
                "next_id": 1,
            }
            save_encrypted_file(self.json_store_path, seed, self.master_password)
            self._mark_vault_initialized()
            return

        existing = load_encrypted_file(self.json_store_path, self.master_password)
        if not isinstance(existing, dict):
            raise VaultCryptoError("The encrypted vault payload is invalid.")

        changed = False
        for category_key in CATEGORY_LABELS:
            if category_key not in existing:
                existing[category_key] = []
                changed = True
            for record in existing[category_key]:
                if isinstance(record, dict) and "_revision" not in record:
                    record["_revision"] = 1
                    changed = True

        if "next_id" not in existing:
            existing["next_id"] = 1
            changed = True
        if "employee_statuses" not in existing:
            existing["employee_statuses"] = {}
            changed = True

        self._validate_json_payload(existing)

        if changed:
            self._save_json(existing)
        self._mark_vault_initialized()

    def _mark_vault_initialized(self):
        """Keep a non-secret, persistent marker so a missing vault is not reseeded on restart."""
        if os.path.lexists(self.initialized_path):
            return
        try:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            fd = os.open(self.initialized_path, flags, 0o600)
            try:
                os.write(fd, b"initialized\n")
                os.fsync(fd)
            finally:
                os.close(fd)
        except FileExistsError:
            pass
        except OSError as exc:
            raise VaultCryptoError("Unable to record encrypted vault initialization.") from exc

    @staticmethod
    def _validate_json_payload(payload):
        """Validate vault records and reject duplicate or unsafe IDs."""
        if not isinstance(payload, dict):
            raise VaultCryptoError("The encrypted vault payload is invalid.")
        seen_ids = set()
        max_id = 0
        required_fields = ("employee_name", "account_name", "username", "account_password")

        for category_key in CATEGORY_LABELS:
            records = payload.get(category_key)
            if not isinstance(records, list):
                raise VaultCryptoError("The encrypted vault contains an invalid category.")

            for record in records:
                if not isinstance(record, dict):
                    raise VaultCryptoError("The encrypted vault contains an invalid record.")
                raw_id = record.get("password_id")
                if type(raw_id) is not int or raw_id <= 0:
                    raise VaultCryptoError("The encrypted vault contains an invalid record ID.")
                password_id = raw_id
                if password_id in seen_ids:
                    raise VaultCryptoError(
                        "The encrypted vault contains duplicate record IDs. Restore a clean backup."
                    )
                seen_ids.add(password_id)
                max_id = max(max_id, password_id)
                revision = record.get("_revision")
                if type(revision) is not int or revision < 1:
                    raise VaultCryptoError("The encrypted vault contains an invalid record revision.")
                for field in required_fields:
                    value = record.get(field)
                    if not isinstance(value, str) or not value.strip():
                        raise VaultCryptoError("The encrypted vault contains an invalid record.")
                for field in ("phone_number", "website_url", "notes"):
                    if field in record and not isinstance(record[field], str):
                        raise VaultCryptoError("The encrypted vault contains an invalid record.")

        employee_statuses = payload.get("employee_statuses", {})
        if not isinstance(employee_statuses, dict):
            raise VaultCryptoError("The encrypted vault contains invalid employee status data.")
        for employee_key, status_record in employee_statuses.items():
            if not isinstance(employee_key, str) or not employee_key.strip():
                raise VaultCryptoError("The encrypted vault contains invalid employee status data.")
            if not isinstance(status_record, dict):
                raise VaultCryptoError("The encrypted vault contains invalid employee status data.")
            employee_name = status_record.get("employee_name")
            if not isinstance(employee_name, str) or not employee_name.strip():
                raise VaultCryptoError("The encrypted vault contains invalid employee status data.")
            active = status_record.get("active")
            if not isinstance(active, bool):
                raise VaultCryptoError("The encrypted vault contains invalid employee status data.")

        next_id = payload.get("next_id")
        if isinstance(next_id, bool) or not isinstance(next_id, int) or next_id <= max_id:
            raise VaultCryptoError("The encrypted vault has an invalid next record ID.")

    @staticmethod
    def _normalize_employee_name(employee_name):
        """Normalize employee names for stable lookups."""
        return str(employee_name).strip().casefold()

    def _employee_name_index_from_data(self, data):
        """Build a normalized employee-name index from records and saved status entries."""
        names_by_key = {}
        for category_key in CATEGORY_LABELS:
            for record in data.get(category_key, []):
                employee_name = str(record.get("employee_name", "")).strip()
                if not employee_name:
                    continue
                employee_key = self._normalize_employee_name(employee_name)
                if employee_key and employee_key not in names_by_key:
                    names_by_key[employee_key] = employee_name

        employee_statuses = data.get("employee_statuses", {})
        for employee_key, status_record in employee_statuses.items():
            if not isinstance(status_record, dict):
                continue
            employee_name = status_record.get("employee_name")
            if not isinstance(employee_name, str) or not employee_name.strip():
                continue
            normalized_key = self._normalize_employee_name(employee_key)
            if normalized_key and normalized_key not in names_by_key:
                names_by_key[normalized_key] = employee_name.strip()

        return names_by_key

    def _employee_activity_map_from_data(self, data):
        """Return normalized employee activity state, defaulting unknowns to active."""
        names_by_key = self._employee_name_index_from_data(data)
        activity_by_key = {employee_key: True for employee_key in names_by_key}

        employee_statuses = data.get("employee_statuses", {})
        for employee_key, status_record in employee_statuses.items():
            if not isinstance(status_record, dict):
                continue
            normalized_key = self._normalize_employee_name(employee_key)
            if normalized_key in activity_by_key:
                activity_by_key[normalized_key] = bool(status_record.get("active", True))

        return activity_by_key

    def _load_json(self):
        """Load and validate; never recreate a vault that vanished after unlock."""
        payload = load_encrypted_file(self.json_store_path, self.master_password)
        self._validate_json_payload(payload)
        return payload

    def _save_json(self, payload):
        """Persist the local vault with authenticated encryption and atomic replacement."""
        self._validate_json_payload(payload)
        save_encrypted_file(self.json_store_path, payload, self.master_password)

    def active_counts(self):
        data = self._load_json()
        active = self._employee_activity_map_from_data(data)
        return {
            key: sum(active.get(self._normalize_employee_name(row["employee_name"]), True) for row in data[key])
            for key in CATEGORY_LABELS
        }

    def fetch_records(self, category_key, search_filters=None):
        """Fetch records by category, optionally filtered by supported text fields."""
        if self.use_database:
            return self._db_fetch_records(category_key, search_filters)
        return self._json_fetch_records(category_key, search_filters)

    def fetch_record(self, category_key, password_id):
        """Fetch one record only after the encrypted vault has been unlocked."""
        for record in self.fetch_records(category_key):
            if int(record.get("password_id")) == int(password_id):
                return record
        return None

    def fetch_employee_activity_map(self):
        """Fetch employee activity states keyed by normalized employee name."""
        data = self._load_json()
        return self._employee_activity_map_from_data(data)

    def fetch_employee_names(self, query="", include_inactive=True):
        """Fetch sorted employee names, optionally filtered to active employees only."""
        query_text = str(query).strip().casefold()
        data = self._load_json()
        names_by_key = self._employee_name_index_from_data(data)
        activity_by_key = self._employee_activity_map_from_data(data)

        names = []
        for employee_key, employee_name in names_by_key.items():
            if not include_inactive and not activity_by_key.get(employee_key, True):
                continue
            if query_text and query_text not in employee_name.casefold():
                continue
            names.append(employee_name)

        return sorted(names, key=str.casefold)

    def search_employees(self, query):
        """Search employees by partial name and include each employee active state."""
        query_text = str(query).strip().casefold()
        data = self._load_json()
        names_by_key = self._employee_name_index_from_data(data)
        activity_by_key = self._employee_activity_map_from_data(data)

        matches = []
        for employee_key, employee_name in names_by_key.items():
            if query_text and query_text not in employee_name.casefold():
                continue
            matches.append(
                {
                    "employee_name": employee_name,
                    "active": activity_by_key.get(employee_key, True),
                }
            )

        return sorted(matches, key=lambda row: row["employee_name"].casefold())

    def set_employee_active(self, employee_name, is_active):
        """Persist active/deactivated state for an employee and return the resolved name."""
        candidate_name = str(employee_name).strip()
        if not candidate_name:
            raise ValueError("Employee name is required.")
        employee_key = self._normalize_employee_name(candidate_name)

        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            names_by_key = self._employee_name_index_from_data(data)
            if employee_key not in names_by_key:
                raise ValueError("Employee was not found in vault records.")
            resolved_name = names_by_key[employee_key]
            statuses = data.setdefault("employee_statuses", {})
            statuses[employee_key] = {
                "employee_name": resolved_name,
                "active": bool(is_active),
            }
            self._save_json(data)

        return resolved_name

    def add_record(self, category_key, payload):
        """Add one record to selected category."""
        if self.use_database:
            self._db_add_record(category_key, payload)
            return
        self._json_add_record(category_key, payload)

    def update_record(self, category_key, password_id, payload, *, expected_record):
        """Update one record only with an explicit selection-time snapshot."""
        if self.use_database:
            self._db_update_record(category_key, password_id, payload)
            return
        self._json_update_record(category_key, password_id, payload, expected_record)

    def delete_record(self, category_key, password_id, *, expected_record):
        """Delete one record only with an explicit selection-time snapshot."""
        if self.use_database:
            self._db_delete_record(category_key, password_id)
            return
        self._json_delete_record(category_key, password_id, expected_record)

    def fetch_all_due_password_reminders(self, days=90):
        """Return exact overdue records across all categories for reminder tab display."""
        all_due = []

        for category_key, label in CATEGORY_LABELS.items():
            records = self.fetch_records(category_key)
            threshold = datetime.now() - timedelta(days=days)

            for record in records:
                updated_at = self._parse_record_datetime(record.get("updated_at"), record.get("created_at"))
                if not updated_at or updated_at > threshold:
                    continue

                all_due.append(
                    {
                        "category_key": category_key,
                        "category_label": label,
                        "password_id": record.get("password_id"),
                        "employee_name": record.get("employee_name", ""),
                        "account_name": record.get("account_name", ""),
                        "username": record.get("username", ""),
                        "website_url": record.get("website_url", ""),
                        "updated_at": updated_at.strftime("%Y-%m-%d %H:%M:%S"),
                        "days_since_update": (datetime.now() - updated_at).days,
                    }
                )

        return sorted(
            all_due,
            key=lambda row: (row["category_label"], row["employee_name"].lower(), row["account_name"].lower()),
        )

    def export_records_to_file(self, category_key, file_path):
        """Export one category only as an encrypted vault backup."""
        ext = self._file_extension(file_path)
        if ext != ".vault":
            raise ValueError("Password backups must use the encrypted .vault format.")
        self._reject_live_vault_export_destination(file_path)
        records = [self._serialize_record(row) for row in self.fetch_records(category_key)]
        save_encrypted_file(
            file_path,
            {category_key: records, "exported_at": datetime.now().isoformat(timespec="seconds")},
            self.master_password,
            overwrite=False,
        )

    def export_template_to_file(self, category_key, file_path):
        """Export a header-only CSV/XLSX template for one category."""
        _ = category_key
        ext = self._file_extension(file_path)
        if ext not in (".csv", ".xlsx"):
            raise ValueError("Template export supports .csv or .xlsx only.")
        self._write_tabular_file(file_path, rows=[], include_category=False)

    def export_all_records_to_file(self, file_path):
        """Export all categories only as one encrypted vault backup."""
        ext = self._file_extension(file_path)
        if ext != ".vault":
            raise ValueError("Password backups must use the encrypted .vault format.")
        self._reject_live_vault_export_destination(file_path)
        # Read every category from one vault version, not separate moments.
        with vault_transaction_lock(self.vault_path):
            snapshot = self._load_json()
            payload = {
                category_key: [self._serialize_record(row) for row in snapshot[category_key]]
                for category_key in CATEGORY_LABELS
            }
            payload["employee_statuses"] = snapshot.get("employee_statuses", {})
        payload["exported_at"] = datetime.now().isoformat(timespec="seconds")
        save_encrypted_file(file_path, payload, self.master_password, overwrite=False)

    def _reject_live_vault_export_destination(self, file_path):
        """Prevent an export from replacing the active vault via a path alias."""
        destination = os.path.normcase(os.path.realpath(file_path))
        live_vault = os.path.normcase(os.path.realpath(self.vault_path))
        if destination == live_vault or (
            os.path.exists(file_path) and os.path.samefile(file_path, self.vault_path)
        ):
            raise ValueError("Backup destination must not be the active vault.")

    def export_all_template_to_file(self, file_path):
        """Export a header-only CSV/XLSX template for full category imports."""
        ext = self._file_extension(file_path)
        if ext not in (".csv", ".xlsx"):
            raise ValueError("Template export supports .csv or .xlsx only.")
        self._write_tabular_file(file_path, rows=[], include_category=True)

    def import_records_from_file(self, category_key, file_path, backup_password=None):
        """Import one category from an encrypted vault backup or tabular file."""
        ext = self._file_extension(file_path)
        if ext == ".vault":
            try:
                payload = load_encrypted_file(
                    file_path, self.master_password if backup_password is None else backup_password
                )
            except VaultCryptoError as exc:
                raise BackupUnlockError("The selected backup could not be unlocked.") from exc
            self._reject_conflicting_backup_shapes(payload)

            if isinstance(payload, list):
                records = payload
            elif isinstance(payload, dict) and isinstance(payload.get(category_key), list):
                records = payload[category_key]
            elif isinstance(payload, dict) and isinstance(payload.get("records"), list):
                records = payload["records"]
            else:
                raise ValueError("Import JSON must be a record list or include the selected category key.")
            self._validate_import_record_ids(records)
            return self._import_records(category_key, records, enforce_category=True)

        if ext == ".json":
            raise ValueError("Plaintext JSON imports are disabled. Use an encrypted .vault backup.")

        rows = self._read_tabular_file(file_path)
        self._validate_import_record_ids(rows)
        return self._import_records(category_key, rows, enforce_category=True)

    def import_all_records_from_file(self, file_path, backup_password=None):
        """Import all categories from an encrypted vault backup or tabular file."""
        ext = self._file_extension(file_path)

        if ext == ".vault":
            try:
                payload = load_encrypted_file(
                    file_path, self.master_password if backup_password is None else backup_password
                )
            except VaultCryptoError as exc:
                raise BackupUnlockError("The selected backup could not be unlocked.") from exc
            self._reject_conflicting_backup_shapes(payload)

            if isinstance(payload, dict):
                category_keys_present = [
                    category_key for category_key in CATEGORY_LABELS if category_key in payload
                ]
                if "records" in payload:
                    if category_keys_present:
                        raise ValueError("Full import contains conflicting backup structures: records and category keys.")
                    if not isinstance(payload["records"], list):
                        raise ValueError("Full import records must be a list.")
                    return self._import_full_rows(payload["records"], require_category=True)

                if not category_keys_present:
                    raise ValueError(
                        "Encrypted vault does not contain any recognized password categories "
                        "or a records list."
                    )

                for category_key in CATEGORY_LABELS:
                    if category_key not in payload:
                        continue
                    records = payload[category_key]
                    if not isinstance(records, list):
                        raise ValueError("Full import category values must be lists.")
                return self._import_full_category_payload(payload)

            if isinstance(payload, list):
                return self._import_full_rows(payload, require_category=True)

            raise ValueError("Unsupported encrypted vault structure for full import.")

        if ext == ".json":
            raise ValueError("Plaintext JSON imports are disabled. Use an encrypted .vault backup.")

        rows = self._read_tabular_file(file_path)
        return self._import_full_rows(rows, require_category=True)

    def _import_full_category_payload(self, payload):
        """Validate and atomically import a category-keyed backup payload."""
        grouped_rows = {category_key: [] for category_key in CATEGORY_LABELS}
        seen_ids = set()
        employee_statuses = payload.get("employee_statuses", {})
        if not isinstance(employee_statuses, dict):
            raise ValueError("Full import employee statuses must be an object.")
        for category_key in CATEGORY_LABELS:
            records = payload.get(category_key, [])
            if not isinstance(records, list):
                raise ValueError("Full import category values must be lists.")
            self._validate_import_rows(
                records,
                require_category=False,
                expected_category=category_key,
                seen_ids=seen_ids,
            )
            grouped_rows[category_key] = records
        return self._import_grouped_rows_atomically(
            grouped_rows,
            imported_employee_statuses=employee_statuses,
        )

    def _reject_conflicting_backup_shapes(self, payload):
        """A backup cannot be both a flat and category-keyed collection."""
        if isinstance(payload, dict) and "records" in payload and any(
            category_key in payload for category_key in CATEGORY_LABELS
        ):
            raise ValueError("Import contains conflicting backup structures: records and category keys.")

    def _import_full_rows(self, rows, require_category):
        """Validate every full-import row before changing storage, then import once."""
        self._validate_import_rows(rows, require_category=require_category)
        grouped_rows = self._group_rows_by_category(rows)
        return self._import_grouped_rows_atomically(grouped_rows)

    def _validate_import_rows(self, records, require_category, expected_category=None, seen_ids=None):
        """Reject malformed full-import rows before any record can be written."""
        self._validate_import_record_ids(records, seen_ids=seen_ids)
        category_key_by_label = {label.lower(): key for key, label in CATEGORY_LABELS.items()}
        for row in records:
            if not isinstance(row, dict):
                raise ValueError("Full imports require valid records with all required fields.")
            canonical = self._canonicalize_row_keys(row)
            if require_category:
                category_value = str(canonical.get("category", "")).strip().lower()
                row_category = category_key_by_label.get(category_value, category_value)
                if row_category not in CATEGORY_LABELS:
                    raise ValueError("Full imports require a valid Category for every row.")
            elif expected_category and canonical.get("category") not in (None, ""):
                category_value = str(canonical.get("category", "")).strip().lower()
                row_category = category_key_by_label.get(category_value, category_value)
                if row_category != expected_category:
                    raise ValueError("A category-keyed import row does not match its category.")
            if self._normalize_import_row(row) is None:
                raise ValueError("Full imports require Employee Name, Account Name, Username, and Password.")

    def _import_grouped_rows_atomically(self, grouped_rows, imported_employee_statuses=None):
        """Apply a validated local-vault import in memory and persist it with one save."""
        if self.use_database:
            raise NotImplementedError("Import into PostgreSQL is unsupported in this single-user stage.")

        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            normalized_by_category = {
                category_key: [self._normalize_import_row(row) for row in records]
                for category_key, records in grouped_rows.items()
            }
            self._preflight_import_keys(data, normalized_by_category)
            summary = {category_key: 0 for category_key in CATEGORY_LABELS}
            for category_key, rows in normalized_by_category.items():
                for normalized in rows:
                    self._json_upsert_record_in_data(data, category_key, normalized)
                    summary[category_key] += 1
            if imported_employee_statuses is not None:
                names_by_key = self._employee_name_index_from_data(data)
                merged_statuses = {}
                for employee_key, status_record in imported_employee_statuses.items():
                    if not isinstance(status_record, dict):
                        continue
                    normalized_key = self._normalize_employee_name(employee_key)
                    if normalized_key not in names_by_key:
                        continue
                    merged_statuses[normalized_key] = {
                        "employee_name": names_by_key[normalized_key],
                        "active": bool(status_record.get("active", True)),
                    }
                for employee_key, employee_name in names_by_key.items():
                    if employee_key not in merged_statuses:
                        merged_statuses[employee_key] = {
                            "employee_name": employee_name,
                            "active": True,
                        }
                data["employee_statuses"] = merged_statuses
            self._save_json(data)
            return summary

    @staticmethod
    def _import_key(category_key, row):
        """Compare account identity after the same whitespace and case normalization."""
        return (category_key,) + tuple(
            row[field].strip().casefold()
            for field in ("employee_name", "account_name", "username")
        )

    def _preflight_import_keys(self, data, normalized_by_category):
        """Reject every destination or batch collision before mutating the payload."""
        seen = {
            self._import_key(category_key, row)
            for category_key in CATEGORY_LABELS
            for row in data[category_key]
        }
        for category_key, rows in normalized_by_category.items():
            for row in rows:
                key = self._import_key(category_key, row)
                if key in seen:
                    raise RecordConflictError(
                        "Import contains an existing or repeated account; nothing was imported."
                    )
                seen.add(key)

    def _import_records(self, category_key, records, enforce_category=False):
        """Validate and import new rows without replacing existing credentials."""
        self._validate_import_record_ids(records)
        normalized_rows = []
        skipped = 0

        for row in records:
            if enforce_category and isinstance(row, dict):
                canonical = self._canonicalize_row_keys(row)
                category_value = str(canonical.get("category", "")).strip().lower()
                if category_value:
                    category_key_by_label = {
                        label.lower(): key for key, label in CATEGORY_LABELS.items()
                    }
                    row_category = category_key_by_label.get(category_value, category_value)
                    if row_category not in CATEGORY_LABELS or row_category != category_key:
                        skipped += 1
                        continue
            normalized = self._normalize_import_row(row)
            if not normalized:
                skipped += 1
                continue
            normalized_rows.append(normalized)

        if self.use_database:
            raise NotImplementedError("Import into PostgreSQL is unsupported in this single-user stage.")
        elif normalized_rows:
            # A category import is one vault transaction, not one write per row.
            with vault_transaction_lock(self.vault_path):
                data = self._load_json()
                self._preflight_import_keys(data, {category_key: normalized_rows})
                for row in normalized_rows:
                    self._json_upsert_record_in_data(data, category_key, row)
                self._save_json(data)

        return len(normalized_rows), skipped

    def _validate_import_record_ids(self, records, seen_ids=None):
        """Reject duplicate or malformed IDs supplied by an imported backup."""
        seen_ids = seen_ids if seen_ids is not None else set()
        for row in records:
            if not isinstance(row, dict):
                continue
            canonical = self._canonicalize_row_keys(row)
            raw_id = canonical.get("password_id")
            if raw_id in (None, ""):
                continue
            if isinstance(raw_id, bool):
                raise VaultCryptoError("The imported backup contains an invalid record ID.")
            if type(raw_id) is int:
                password_id = raw_id
            elif isinstance(raw_id, str) and re.fullmatch(r"[1-9][0-9]*", raw_id.strip()):
                try:
                    password_id = int(raw_id.strip())
                except ValueError as exc:
                    raise VaultCryptoError(
                        "The imported backup contains an invalid record ID."
                    ) from exc
            else:
                raise VaultCryptoError("The imported backup contains an invalid record ID.")
            if password_id <= 0:
                raise VaultCryptoError("The imported backup contains an invalid record ID.")
            if password_id in seen_ids:
                raise VaultCryptoError(
                    "The imported backup contains duplicate record IDs. Restore a clean backup."
                )
            seen_ids.add(password_id)

    def _validate_full_import_categories(self, records):
        """Reject full-import rows that cannot be routed to a known category."""
        category_key_by_label = {label.lower(): key for key, label in CATEGORY_LABELS.items()}
        for row in records:
            if not isinstance(row, dict):
                raise ValueError("Full imports require a valid Category for every row.")
            canonical = self._canonicalize_row_keys(row)
            category_value = str(canonical.get("category", "")).strip().lower()
            row_category = category_key_by_label.get(category_value, category_value)
            if row_category not in CATEGORY_LABELS:
                raise ValueError("Full imports require a valid Category for every row.")

    def _upsert_record(self, category_key, row):
        """Insert or update a row depending on backend and uniqueness tuple."""
        if self.use_database:
            self._db_upsert_record(category_key, row)
        else:
            self._json_upsert_record(category_key, row)

    def _db_fetch_records(self, category_key, search_filters):
        """Fetch category records from PostgreSQL using optional field filters."""
        table_name = self.table_map[category_key]
        search_filters = search_filters or {}
        employee_filter = f"%{str(search_filters.get('employee_name', '')).lower()}%"
        account_filter = f"%{str(search_filters.get('account_name', '')).lower()}%"
        username_filter = f"%{str(search_filters.get('username', '')).lower()}%"
        with get_db_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    f"""
                    SELECT
                        password_id,
                        employee_name,
                        account_name,
                        username,
                        account_password,
                        COALESCE(notes, ''),
                        created_at,
                        updated_at
                    FROM {table_name}
                                        WHERE LOWER(employee_name) LIKE %s
                                            AND LOWER(account_name) LIKE %s
                                            AND LOWER(username) LIKE %s
                    ORDER BY employee_name, account_name, username;
                    """,
                                        (employee_filter, account_filter, username_filter),
                )
                rows = cursor.fetchall()

        return [
            {
                "password_id": row[0],
                "employee_name": row[1],
                "account_name": row[2],
                "username": row[3],
                "account_password": row[4],
                "notes": row[5],
                "created_at": row[6],
                "updated_at": row[7],
            }
            for row in rows
        ]

    def _db_add_record(self, category_key, payload):
        """Insert new PostgreSQL row and raise friendly message on uniqueness conflict."""
        table_name = self.table_map[category_key]
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        f"""
                        INSERT INTO {table_name}
                        (employee_name, account_name, username, account_password, notes)
                        VALUES (%s, %s, %s, %s, %s);
                        """,
                        (
                            payload["employee_name"],
                            payload["account_name"],
                            payload["username"],
                            payload["account_password"],
                            payload["notes"],
                        ),
                    )
                conn.commit()
        except Exception as exc:
            if "unique" in str(exc).lower():
                raise ValueError("A record with this employee/account/username already exists.") from exc
            raise

    def _db_update_record(self, category_key, password_id, payload):
        """Update PostgreSQL row by id and refresh updated timestamp."""
        table_name = self.table_map[category_key]
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        f"""
                        UPDATE {table_name}
                        SET
                            employee_name = %s,
                            account_name = %s,
                            username = %s,
                            account_password = %s,
                            notes = %s,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE password_id = %s;
                        """,
                        (
                            payload["employee_name"],
                            payload["account_name"],
                            payload["username"],
                            payload["account_password"],
                            payload["notes"],
                            password_id,
                        ),
                    )
                    if cursor.rowcount == 0:
                        raise ValueError("The selected record no longer exists.")
                conn.commit()
        except Exception as exc:
            if "unique" in str(exc).lower():
                raise ValueError("A record with this employee/account/username already exists.") from exc
            raise

    def _db_delete_record(self, category_key, password_id):
        """Delete PostgreSQL row by id."""
        table_name = self.table_map[category_key]
        with get_db_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(f"DELETE FROM {table_name} WHERE password_id = %s;", (password_id,))
            conn.commit()

    def _db_upsert_record(self, category_key, row):
        """Upsert one PostgreSQL row based on unique employee/account/username tuple."""
        table_name = self.table_map[category_key]
        created_at = self._parse_record_datetime(row.get("created_at"), None) or datetime.now()
        updated_at = self._parse_record_datetime(row.get("updated_at"), row.get("created_at")) or datetime.now()

        with get_db_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    f"""
                    INSERT INTO {table_name}
                    (employee_name, account_name, username, account_password, notes, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT ON CONSTRAINT uq_{table_name}_account
                    DO UPDATE SET
                        account_password = EXCLUDED.account_password,
                        notes = EXCLUDED.notes,
                        updated_at = EXCLUDED.updated_at;
                    """,
                    (
                        row["employee_name"],
                        row["account_name"],
                        row["username"],
                        row["account_password"],
                        row.get("notes", ""),
                        created_at,
                        updated_at,
                    ),
                )
            conn.commit()

    def _json_fetch_records(self, category_key, search_filters):
        """Fetch category rows from JSON fallback using optional field filters."""
        data = self._load_json()
        all_records = data.get(category_key, [])
        search_filters = search_filters or {}
        employee_filter = str(search_filters.get("employee_name", "")).lower()
        account_filter = str(search_filters.get("account_name", "")).lower()
        username_filter = str(search_filters.get("username", "")).lower()
        phone_filter = str(search_filters.get("phone_number", "")).lower()
        website_filter = str(search_filters.get("website_url", "")).lower()

        filtered = []
        for record in all_records:
            employee_name = record.get("employee_name", "").lower()
            account_name = record.get("account_name", "").lower()
            username = record.get("username", "").lower()
            phone_number = record.get("phone_number", "").lower()
            website_url = record.get("website_url", "").lower()

            if employee_filter and employee_filter not in employee_name:
                continue
            if account_filter and account_filter not in account_name:
                continue
            if username_filter and username_filter not in username:
                continue
            if phone_filter and phone_filter not in phone_number:
                continue
            if website_filter and website_filter not in website_url:
                continue

            filtered.append(record)

        return sorted(
            filtered,
            key=lambda row: (
                row.get("employee_name", "").lower(),
                row.get("account_name", "").lower(),
                row.get("username", "").lower(),
            ),
        )

    def _sync_employee_status_entry(self, data, employee_name):
        """Ensure an employee status row exists and preserves previous active state."""
        normalized_name = self._normalize_employee_name(employee_name)
        if not normalized_name:
            return
        statuses = data.setdefault("employee_statuses", {})
        existing = statuses.get(normalized_name, {})
        statuses[normalized_name] = {
            "employee_name": str(employee_name).strip(),
            "active": bool(existing.get("active", True)),
        }

    def _json_add_record(self, category_key, payload):
        """Insert one row while holding the complete vault transaction lock."""
        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            records = data[category_key]
            self._json_ensure_not_duplicate(records, payload)

            now = datetime.now().isoformat(timespec="seconds")
            new_record = {
                "password_id": data["next_id"],
                "_revision": 1,
                "employee_name": payload["employee_name"],
                "account_name": payload["account_name"],
                "username": payload["username"],
                "phone_number": payload.get("phone_number", ""),
                "website_url": payload.get("website_url", ""),
                "account_password": payload["account_password"],
                "notes": payload["notes"],
                "created_at": now,
                "updated_at": now,
            }
            records.append(new_record)
            self._sync_employee_status_entry(data, payload["employee_name"])
            data["next_id"] += 1
            self._save_json(data)

    def _require_current_record(self, record, expected_record):
        """Reject edits made from a stale form, even after waiting for the lock."""
        if not isinstance(expected_record, dict) or record != expected_record:
            raise RecordConflictError("The selected record changed. Reload it before editing.")

    def _json_update_record(self, category_key, password_id, payload, expected_record):
        """Update one row only if it still matches the selected snapshot."""
        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            records = data[category_key]
            target = next(
                (record for record in records if record["password_id"] == int(password_id)),
                None,
            )
            self._require_current_record(target, expected_record)
            self._json_ensure_not_duplicate(records, payload, exclude_id=password_id)

            target["employee_name"] = payload["employee_name"]
            target["account_name"] = payload["account_name"]
            target["username"] = payload["username"]
            target["phone_number"] = payload.get("phone_number", "")
            target["website_url"] = payload.get("website_url", "")
            target["account_password"] = payload["account_password"]
            target["notes"] = payload["notes"]
            target["updated_at"] = datetime.now().isoformat(timespec="seconds")
            target["_revision"] += 1
            self._sync_employee_status_entry(data, payload["employee_name"])
            self._save_json(data)

    def _json_delete_record(self, category_key, password_id, expected_record):
        """Delete one row only if it still matches the selected snapshot."""
        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            records = data[category_key]
            matches = [
                index for index, record in enumerate(records)
                if record["password_id"] == int(password_id)
            ]
            if len(matches) > 1:
                raise VaultCryptoError(
                    "The encrypted vault contains duplicate record IDs. Restore a clean backup."
                )
            target = records[matches[0]] if matches else None
            self._require_current_record(target, expected_record)
            del records[matches[0]]
            self._save_json(data)

    def _json_upsert_record(self, category_key, row):
        """Upsert one JSON fallback row based on employee/account/username tuple."""
        with vault_transaction_lock(self.vault_path):
            data = self._load_json()
            self._json_upsert_record_in_data(data, category_key, row)
            self._save_json(data)

    def _json_upsert_record_in_data(self, data, category_key, row):
        """Upsert a row into an already-loaded payload without persisting it."""
        records = data[category_key]

        target = None
        for record in records:
            if (
                record.get("employee_name", "").lower() == row["employee_name"].lower()
                and record.get("account_name", "").lower() == row["account_name"].lower()
                and record.get("username", "").lower() == row["username"].lower()
            ):
                target = record
                break

        if target:
            target["phone_number"] = row.get("phone_number", "")
            target["website_url"] = row.get("website_url", "")
            target["account_password"] = row["account_password"]
            target["notes"] = row.get("notes", "")
            target["updated_at"] = (
                self._parse_record_datetime(row.get("updated_at"), row.get("created_at")) or datetime.now()
            ).isoformat(timespec="seconds")
            target["_revision"] += 1
            self._sync_employee_status_entry(data, row["employee_name"])
            return

        now = datetime.now()
        created_at = self._parse_record_datetime(row.get("created_at"), None) or now
        updated_at = self._parse_record_datetime(row.get("updated_at"), row.get("created_at")) or now

        records.append(
            {
                "password_id": data["next_id"],
                "_revision": 1,
                "employee_name": row["employee_name"],
                "account_name": row["account_name"],
                "username": row["username"],
                "phone_number": row.get("phone_number", ""),
                "website_url": row.get("website_url", ""),
                "account_password": row["account_password"],
                "notes": row.get("notes", ""),
                "created_at": created_at.isoformat(timespec="seconds"),
                "updated_at": updated_at.isoformat(timespec="seconds"),
            }
        )
        self._sync_employee_status_entry(data, row["employee_name"])
        data["next_id"] += 1

    def _json_ensure_not_duplicate(self, records, payload, exclude_id=None):
        """Enforce uniqueness tuple in JSON fallback mode."""
        new_key = (
            payload["employee_name"].lower(),
            payload["account_name"].lower(),
            payload["username"].lower(),
        )

        for record in records:
            if exclude_id is not None and int(record["password_id"]) == int(exclude_id):
                continue
            current_key = (
                record.get("employee_name", "").lower(),
                record.get("account_name", "").lower(),
                record.get("username", "").lower(),
            )
            if current_key == new_key:
                raise ValueError("A record with this employee/account/username already exists.")

    def _normalize_import_row(self, row):
        """Validate and normalize one imported row into internal field names."""
        if not isinstance(row, dict):
            return None

        canonical = self._canonicalize_row_keys(row)

        employee_name = (
            "" if canonical.get("employee_name") is None
            else str(canonical.get("employee_name")).strip()
        )
        account_name = (
            "" if canonical.get("account_name") is None
            else str(canonical.get("account_name")).strip()
        )
        username = (
            "" if canonical.get("username") is None
            else str(canonical.get("username")).strip()
        )
        account_password = (
            "" if canonical.get("account_password") is None
            else str(canonical.get("account_password"))
        )
        notes = (
            "" if canonical.get("notes") is None
            else str(canonical.get("notes")).strip()
        )
        phone_number = (
            "" if canonical.get("phone_number") is None
            else str(canonical.get("phone_number")).strip()
        )
        website_url = (
            "" if canonical.get("website_url") is None
            else str(canonical.get("website_url")).strip()
        )

        if not (employee_name and account_name and username and account_password.strip()):
            return None

        return {
            "employee_name": employee_name,
            "account_name": account_name,
            "username": username,
            "phone_number": phone_number,
            "website_url": website_url,
            "account_password": account_password,
            "notes": notes,
            "created_at": canonical.get("created_at"),
            "updated_at": canonical.get("updated_at"),
        }

    def _canonicalize_row_keys(self, row):
        """Normalize supported header variants into canonical internal keys."""
        key_map = {
            "employee_name": "employee_name",
            "employee name": "employee_name",
            "account_name": "account_name",
            "account name": "account_name",
            "username": "username",
            "phone_number": "phone_number",
            "phone number": "phone_number",
            "website_url": "website_url",
            "website url": "website_url",
            "account_password": "account_password",
            "account password": "account_password",
            "password": "account_password",
            "notes": "notes",
            "created_at": "created_at",
            "created at": "created_at",
            "updated_at": "updated_at",
            "updated at": "updated_at",
            "password_id": "password_id",
            "password id": "password_id",
            "category": "category",
        }

        normalized = {}
        for raw_key, value in row.items():
            key = str(raw_key).strip().lower()
            canonical_key = key_map.get(key)
            if canonical_key:
                normalized[canonical_key] = value

        return normalized

    def _group_rows_by_category(self, rows):
        """Group imported rows by category using supported label/key values."""
        grouped = {category_key: [] for category_key in CATEGORY_LABELS}
        label_to_key = {label.lower(): key for key, label in CATEGORY_LABELS.items()}

        for row in rows:
            if not isinstance(row, dict):
                continue
            canonical = self._canonicalize_row_keys(row)
            category_value = str(canonical.get("category", "")).strip().lower()

            if category_value in CATEGORY_LABELS:
                grouped[category_value].append(row)
                continue
            if category_value in label_to_key:
                grouped[label_to_key[category_value]].append(row)

        return grouped

    def _row_for_tabular_export(self, record, category_key=None):
        """Map one internal record to display-header row for CSV/XLSX export."""
        row = {
            EXPORT_HEADERS["employee_name"]: record.get("employee_name", ""),
            EXPORT_HEADERS["account_name"]: record.get("account_name", ""),
            EXPORT_HEADERS["username"]: record.get("username", ""),
            EXPORT_HEADERS["phone_number"]: record.get("phone_number", ""),
            EXPORT_HEADERS["website_url"]: record.get("website_url", ""),
            EXPORT_HEADERS["account_password"]: record.get("account_password", ""),
            EXPORT_HEADERS["notes"]: record.get("notes", ""),
        }
        if category_key:
            row[EXPORT_HEADERS["category"]] = CATEGORY_LABELS[category_key]
        return row

    def _write_tabular_file(self, file_path, rows, include_category):
        """Write rows to CSV or XLSX using required headers."""
        ext = self._file_extension(file_path)
        headers = [
            EXPORT_HEADERS["employee_name"],
            EXPORT_HEADERS["account_name"],
            EXPORT_HEADERS["username"],
            EXPORT_HEADERS["phone_number"],
            EXPORT_HEADERS["website_url"],
            EXPORT_HEADERS["account_password"],
            EXPORT_HEADERS["notes"],
        ]
        if include_category:
            headers.insert(0, EXPORT_HEADERS["category"])

        if ext == ".csv":
            with open(file_path, "w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=headers)
                writer.writeheader()
                for row in rows:
                    writer.writerow({header: row.get(header, "") for header in headers})
            return

        if ext == ".xlsx":
            if Workbook is None:
                raise RuntimeError("openpyxl is required for .xlsx export. Install openpyxl and try again.")
            workbook = Workbook()
            sheet = workbook.active
            sheet.title = "Passwords"
            sheet.append(headers)
            for row in rows:
                sheet.append([row.get(header, "") for header in headers])
            workbook.save(file_path)
            return

        raise ValueError("Unsupported export format. Use .json, .csv, or .xlsx")

    def _read_tabular_file(self, file_path):
        """Read CSV or XLSX rows as dictionaries keyed by file headers."""
        ext = self._file_extension(file_path)

        if ext == ".csv":
            with open(file_path, "r", newline="", encoding="utf-8-sig") as file:
                reader = csv.DictReader(file)
                return [dict(row) for row in reader]

        if ext == ".xlsx":
            if load_workbook is None:
                raise RuntimeError("openpyxl is required for .xlsx import. Install openpyxl and try again.")
            workbook = load_workbook(file_path)
            sheet = workbook.active
            values = list(sheet.values)
            if not values:
                return []
            headers = [str(cell).strip() if cell is not None else "" for cell in values[0]]
            rows = []
            for raw_row in values[1:]:
                row_dict = {}
                for index, header in enumerate(headers):
                    if not header:
                        continue
                    cell_value = raw_row[index] if index < len(raw_row) else ""
                    row_dict[header] = "" if cell_value is None else str(cell_value)
                rows.append(row_dict)
            return rows

        raise ValueError("Unsupported import format. Use .json, .csv, or .xlsx")

    def _serialize_record(self, row):
        """Convert row values to JSON-safe structures, including datetime conversion."""
        output = dict(row)
        for key in ("created_at", "updated_at"):
            value = output.get(key)
            if isinstance(value, datetime):
                output[key] = value.isoformat(timespec="seconds")
        return output

    def _parse_record_datetime(self, primary_value, fallback_value):
        """Parse datetime values from DB/Python/ISO-string sources."""
        value = primary_value if primary_value not in (None, "") else fallback_value
        if value in (None, ""):
            return None
        if isinstance(value, datetime):
            return value

        value_text = str(value).strip()
        try:
            return datetime.fromisoformat(value_text)
        except ValueError:
            try:
                return datetime.strptime(value_text, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return None

    def _file_extension(self, file_path):
        """Return lowercase file extension for import/export routing."""
        return os.path.splitext(file_path)[1].lower()


class PublicStorage(StorageManager):
    """Reuse record validation and CRUD, never private initialization or transfers."""

    def __init__(self):
        folder = os.path.join(BASE_DIR, "data")
        self.seed_path = os.path.join(folder, "password_manager_public.json")
        self.vault_path = os.path.join(folder, "password_manager_public.local.json")
        self.use_database = False
        self._load_json()

    @property
    def json_store_path(self):
        return self.vault_path if os.path.lexists(self.vault_path) else self.seed_path

    @classmethod
    def _validate_demo(cls, data):
        cls._validate_json_payload(data)
        if data.get("demo") is not True:
            raise ValueError("Expected fictional examples.")
        for key in CATEGORY_LABELS:
            for row in data[key]:
                for field in ("created_at", "updated_at"):
                    value = row.get(field)
                    if not isinstance(value, str) or datetime.fromisoformat(value).tzinfo is not None:
                        raise ValueError("Invalid demo timestamp.")
                for value in row.values():
                    if isinstance(value, str):
                        value.encode("utf-8")
                        if "\x00" in value:
                            raise ValueError("Invalid demo text.")

    def _load_json(self):
        path = self.json_store_path
        if os.path.islink(path) or os.stat(path).st_nlink != 1:
            raise ValueError("Linked examples are not supported.")
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        self._validate_demo(data)
        return data

    def _save_json(self, payload):
        self._validate_demo(payload)
        password_generator.save_json_file(self.vault_path, payload)

    @staticmethod
    def _blocked(*args, **kwargs):
        raise PermissionError("Transfers are disabled for PUBLIC examples.")

    import_records_from_file = import_all_records_from_file = _blocked
    export_records_to_file = export_all_records_to_file = _blocked
    export_template_to_file = export_all_template_to_file = _blocked
    restore_missing_vault_from_full_backup = _blocked


def main():
    """Unlock the local vault, then launch the password manager desktop application."""
    from cryptography.exceptions import InvalidTag

    root = tk.Tk()
    root.withdraw()
    vault_path = os.path.join(BASE_DIR, "json_files", "password_data.vault")
    initialized_path = os.path.join(BASE_DIR, ".password-vault-initialized")
    restored_password = None
    if not os.path.exists(vault_path) and os.path.lexists(initialized_path):
        if not messagebox.askyesno(
            "Vault Missing",
            "A previously initialized vault is missing. Restore it from a full "
            "encrypted backup now? Choose No to exit without modifying or creating a vault.",
            parent=root,
        ):
            root.destroy()
            return
        backup_path = filedialog.askopenfilename(
            title="Select Full Encrypted Backup",
            filetypes=[("Encrypted vault files", "*.vault")],
            parent=root,
        )
        if not backup_path:
            root.destroy()
            return
        restored_password = simpledialog.askstring(
            "Unlock Backup", "Enter the master password used for this full backup:",
            show="*", parent=root,
        )
        if restored_password is None:
            root.destroy()
            return
        try:
            StorageManager.restore_missing_vault_from_full_backup(backup_path, restored_password)
        except (VaultCryptoError, OSError, ValueError):
            messagebox.showerror(
                "Restore Failed",
                "No vault was restored. Confirm this is a full encrypted backup and the master password is correct.",
                parent=root,
            )
            root.destroy()
            return
    existing_vault = os.path.exists(vault_path)
    while True:
        if existing_vault:
            master_password = restored_password or simpledialog.askstring(
                "Unlock Vault", "Enter your master password:", show="*", parent=root
            )
            if master_password is None:
                root.destroy()
                return
        else:
            master_password = simpledialog.askstring(
                "Create Master Password",
                "Create a master password (12+ characters). It cannot be recovered:",
                show="*",
                parent=root,
            )
            if master_password is None:
                root.destroy()
                return
            confirmation = simpledialog.askstring(
                "Confirm Master Password", "Enter it again:", show="*", parent=root
            )
            if confirmation is None:
                root.destroy()
                return
            if master_password != confirmation:
                if messagebox.askretrycancel(
                    "Password Mismatch", "The master passwords did not match. Retry?", parent=root
                ):
                    continue
                root.destroy()
                return
        if len(master_password) < 12:
            if messagebox.askretrycancel(
                "Password Too Short", 
                "The master password must have at least 12 characters. Retry?", parent=root
            ):
                continue
            root.destroy()
            return
        try:
            app = PasswordManagerApp(root, master_password)
            break
        except VaultCryptoError as exc:
            if (
                existing_vault
                and restored_password is None
                and isinstance(exc.__cause__, InvalidTag)
            ):
                if messagebox.askretrycancel(
                    "Vault Locked",
                    "Unable to unlock the vault. Check the master password or file integrity. Retry?",
                    parent=root,
                ):
                    continue
            else:
                messagebox.showerror(
                    "Vault Locked", "The vault could not be opened. Check the vault and storage files.", parent=root
                )
            root.destroy()
            return
        except (OSError, ValueError, TypeError, RecursionError, OverflowError, tk.TclError):
            messagebox.showerror(
                "Startup Failed", "Check the vault, private settings and installed Tk theme before retrying.",
                parent=root,
            )
            root.destroy()
            return
    restored = restored_password is not None
    master_password = restored_password = confirmation = None
    if restored:
        messagebox.showinfo("Restore Complete", "The full encrypted backup was restored."
                            "Verify the records and create a new backup.", parent=root)
    vault_dir = os.path.dirname(vault_path)
    try:
        remnants_present = any(
            entry.name.startswith(".vault-") and entry.name.endswith(".tmp")
            for entry in os.scandir(vault_dir)
        )
    except OSError:
        remnants_present = False
    if remnants_present:
        messagebox.showwarning(
            "Vault Files Need Review",
            f"Temporary encrypted files were found in:\n{vault_dir}\n"
            "They may be from an interrupted save. Preserve them and review these files, "
            "the vault, and your backups before deciding whether cleanup is safe. "
            "The app scanned only this folder and has not deleted anything.",
            parent=root,
        )
    root.deiconify()
    root.mainloop()


if __name__ == "__main__":
    main()
