import os
import platform
import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

import editor
from vault import (
    DEFAULT_VAULT, VAULT_DIR, list_vault_files, make_new_vault_path,
    normalize_vault_filename, save_vault, unlock_matching_vault,
)

INACTIVITY_TIMEOUT_MS = 60_000
CLIPBOARD_TIMEOUT_MS = 15_000


def revision(path):
    stat = os.stat(path)
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


class PasswordManagerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Local Password Manager")
        self.root.geometry("940x570")
        self.root.minsize(800, 460)
        self._revision = None
        self._clipboard_timer = None
        self._copied = None

        self.vault_path: str = os.path.join(VAULT_DIR, DEFAULT_VAULT)
        self.master_password: str = ""
        self.entries: list[dict] = []
        self._inactivity_timer: str | None = None

        self._bind_activity_events()
        self.reset_inactivity_timer()
        self.show_unlock_screen()

    def _bind_activity_events(self) -> None:
        self.root.bind_all("<Any-KeyPress>", self._on_user_activity, add="+")
        self.root.bind_all("<Any-Button>", self._on_user_activity, add="+")
        self.root.bind_all("<Motion>", self._on_user_activity, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self.lock_and_exit)

    def _on_user_activity(self, _event=None) -> None:
        self.reset_inactivity_timer()

    def reset_inactivity_timer(self) -> None:
        if self._inactivity_timer is not None:
            try:
                self.root.after_cancel(self._inactivity_timer)
            except tk.TclError:
                pass
            self._inactivity_timer = None
        try:
            self._inactivity_timer = self.root.after(INACTIVITY_TIMEOUT_MS, self.lock_and_exit)
        except tk.TclError:
            pass

    def lock_and_exit(self) -> None:
        if self._inactivity_timer is not None:
            try:
                self.root.after_cancel(self._inactivity_timer)
            except tk.TclError:
                pass
            self._inactivity_timer = None

        self._forget_session()
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def clear_root(self) -> None:
        for widget in self.root.winfo_children():
            widget.destroy()

    def enable_paste(self, entry: ttk.Entry) -> None:
        def do_paste(_event=None):
            entry.focus_set()
            self.root.update_idletasks()
            try:
                text = self.root.clipboard_get()
            except tk.TclError:
                return "break"

            if text:
                clean_text = text.replace("\r\n", "").replace("\n", "").replace("\r", "")
                if entry.selection_present():
                    entry.delete("sel.first", "sel.last")
                entry.insert("insert", clean_text)
            return "break"

        def do_clear():
            entry.focus_set()
            entry.delete(0, "end")

        entry.bind("<Control-v>", do_paste)
        entry.bind("<Control-V>", do_paste)
        entry.bind("<<Paste>>", do_paste)

        menu = tk.Menu(entry, tearoff=0)
        menu.add_command(label="Paste", command=do_paste)
        menu.add_command(label="Clear", command=do_clear)

        def show_menu(event):
            entry.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

        entry.bind("<Button-3>", show_menu)

    def open_vaults_folder(self) -> None:
        system = platform.system()
        try:
            os.makedirs(VAULT_DIR, exist_ok=True)
            if system == "Windows":
                os.startfile(VAULT_DIR)  # type: ignore[attr-defined]
            elif system == "Darwin":
                subprocess.Popen(["open", VAULT_DIR])
            else:
                subprocess.Popen(["xdg-open", VAULT_DIR])
        except OSError as err:
            messagebox.showerror("Folder Error", f"Could not open vaults folder:\n{err}")

    def show_unlock_screen(self) -> None:
        self.clear_root()
        try:
            has_any_vault = bool(list_vault_files(VAULT_DIR))
        except OSError as err:
            ttk.Button(self.root, text="Retry opening vault folder",
                       command=self.show_unlock_screen).pack(expand=True)
            messagebox.showerror("Folder Error", str(err))
            return

        frame = ttk.Frame(self.root, padding=24)
        frame.place(relx=0.5, rely=0.5, anchor="center")

        heading = "Unlock Vault" if has_any_vault else "Create Initial Vault"
        ttk.Label(frame, text=heading, font=("TkDefaultFont", 14, "bold")).grid(
            row=0, column=0, columnspan=2, pady=(0, 12)
        )

        ttk.Label(frame, text="Master Password:").grid(row=1, column=0, sticky="e", padx=(0, 8))
        pw_entry = ttk.Entry(frame, show="*", width=28)
        pw_entry.grid(row=1, column=1, pady=4)
        self.enable_paste(pw_entry)
        pw_entry.focus_set()

        confirm_entry = None
        if not has_any_vault:
            ttk.Label(frame, text="Confirm Password:").grid(row=2, column=0, sticky="e", padx=(0, 8))
            confirm_entry = ttk.Entry(frame, show="*", width=28)
            confirm_entry.grid(row=2, column=1, pady=4)
            self.enable_paste(confirm_entry)

        def submit(_event=None):
            pw = pw_entry.get()
            if not pw:
                messagebox.showerror("Error", "Master password cannot be empty.")
                return

            if not has_any_vault:
                if confirm_entry and pw != confirm_entry.get():
                    messagebox.showerror("Error", "Passwords do not match.")
                    return
                if len(pw) < 10:
                    messagebox.showwarning("Weak Password", "Consider using at least 10+ characters.")
                self._create_vault(pw)
                return

            try:
                matched = unlock_matching_vault(pw, VAULT_DIR)
                if matched is None:
                    messagebox.showerror("Unlock Failed", "No vault matched this password.")
                    pw_entry.delete(0, "end")
                    return
                path, entries = matched
                self._revision = revision(path)
            except (OSError, ValueError) as err:
                messagebox.showerror("Cannot Open Vault", str(err))
                return
            self.vault_path, self.entries = path, entries
            self.master_password = pw
            self.show_vault_screen()

        btn_text = "Unlock" if has_any_vault else "Create Vault"
        submit_row = 3 if confirm_entry else 2
        ttk.Button(frame, text=btn_text, command=submit).grid(
            row=submit_row, column=0, columnspan=2, pady=(14, 0)
        )
        pw_entry.bind("<Return>", submit)
        if confirm_entry:
            confirm_entry.bind("<Return>", submit)

    def open_new_vault_dialog(self) -> None:
        """Allows creating a new vault only after an existing vault is already unlocked."""
        dialog = tk.Toplevel(self.root)
        dialog.title("Create New Vault")
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        dialog.transient(self.root)
        dialog.grab_set()

        frame = ttk.Frame(dialog, padding=18)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="New Master Password:").grid(row=0, column=0, sticky="e", padx=(0, 8), pady=4)
        new_pw_entry = ttk.Entry(frame, show="*", width=22)
        new_pw_entry.grid(row=0, column=1, pady=4)
        self.enable_paste(new_pw_entry)
        new_pw_entry.focus_set()

        ttk.Label(frame, text="Confirm Password:").grid(row=1, column=0, sticky="e", padx=(0, 8), pady=4)
        confirm_pw_entry = ttk.Entry(frame, show="*", width=22)
        confirm_pw_entry.grid(row=1, column=1, pady=4)
        self.enable_paste(confirm_pw_entry)

        def create_vault(_event=None):
            new_pw = new_pw_entry.get()
            confirm_pw = confirm_pw_entry.get()
            if not new_pw:
                messagebox.showerror("Error", "Master password cannot be empty.", parent=dialog)
                return
            if new_pw != confirm_pw:
                messagebox.showerror("Error", "Passwords do not match.", parent=dialog)
                return
            try:
                duplicate = unlock_matching_vault(new_pw, VAULT_DIR)
            except (OSError, ValueError) as err:
                messagebox.showerror("Cannot Check Vaults", str(err), parent=dialog)
                return
            if duplicate is not None:
                messagebox.showerror(
                    "Duplicate Password",
                    "That master password already unlocks an existing vault.",
                    parent=dialog,
                )
                return
            if len(new_pw) < 10:
                messagebox.showwarning(
                    "Weak Password", "Consider using at least 10+ characters.", parent=dialog
                )

            self._create_vault(new_pw, dialog)

        btns = ttk.Frame(frame)
        btns.grid(row=2, column=0, columnspan=2, pady=(14, 0))
        ttk.Button(btns, text="Create", command=create_vault).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Cancel", command=dialog.destroy).pack(side="left")

        new_pw_entry.bind("<Return>", create_vault)
        confirm_pw_entry.bind("<Return>", create_vault)

    def open_rename_vault_dialog(self) -> None:
        """Allows renaming the currently unlocked vault file inside VAULT_DIR."""
        dialog = tk.Toplevel(self.root)
        dialog.title("Rename Current Vault")
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        dialog.transient(self.root)
        dialog.grab_set()

        frame = ttk.Frame(dialog, padding=18)
        frame.pack(fill="both", expand=True)

        current_name = os.path.basename(self.vault_path)
        ttk.Label(frame, text=f"Current: {current_name}").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8)
        )

        ttk.Label(frame, text="New Vault Name:").grid(row=1, column=0, sticky="e", padx=(0, 8), pady=4)
        name_var = tk.StringVar()
        name_entry = ttk.Entry(frame, textvariable=name_var, width=24)
        name_entry.grid(row=1, column=1, pady=4)
        self.enable_paste(name_entry)
        name_entry.focus_set()

        hint_var = tk.StringVar(value="Saved as: vault_<name>.dat")
        ttk.Label(frame, textvariable=hint_var, foreground="gray").grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(2, 0)
        )

        def update_hint(*_args):
            try:
                hint_var.set(f"Saved as: {normalize_vault_filename(name_var.get())}")
            except ValueError:
                hint_var.set("Enter a non-empty vault name")

        name_var.trace_add("write", update_hint)

        def do_rename(_event=None):
            try:
                new_filename = normalize_vault_filename(name_var.get())
            except ValueError as err:
                messagebox.showerror("Invalid Name", str(err), parent=dialog)
                return

            new_path = os.path.join(VAULT_DIR, new_filename)
            if os.path.abspath(new_path) == os.path.abspath(self.vault_path):
                dialog.destroy()
                return

            if os.path.lexists(new_path):
                messagebox.showerror(
                    "Name Taken",
                    f"A vault named '{new_filename}' already exists.",
                    parent=dialog,
                )
                return

            try:
                self._check_revision()
                os.rename(self.vault_path, new_path)
            except OSError as err:
                messagebox.showerror("Rename Failed", f"Could not rename vault:\n{err}", parent=dialog)
                return

            self.vault_path = new_path
            dialog.destroy()
            self.show_vault_screen()

        btns = ttk.Frame(frame)
        btns.grid(row=3, column=0, columnspan=2, pady=(12, 0))
        ttk.Button(btns, text="Rename", command=do_rename).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Cancel", command=dialog.destroy).pack(side="left")

        name_entry.bind("<Return>", do_rename)

    show_vault_screen = editor.show_vault_screen

    def _create_vault(self, password, dialog=None):
        try:
            path = make_new_vault_path(password, VAULT_DIR)
            save_vault([], password, path, create=True)
            stamp = revision(path)
        except (ValueError, OSError) as err:
            messagebox.showerror("Cannot Create Vault", str(err), parent=dialog or self.root)
            return
        self._forget_session()
        self.vault_path, self.master_password, self._revision = path, password, stamp
        self.show_vault_screen()

    def _check_revision(self):
        if self._revision != revision(self.vault_path):
            raise OSError("Vault changed on disk. Lock and reopen it before editing.")

    def commit_entries(self, candidate: list[dict]) -> bool:
        try:
            self._check_revision()
            save_vault(candidate, self.master_password, self.vault_path)
        except (ValueError, OSError) as err:
            messagebox.showerror("Changes Not Saved", str(err))
            return False
        self.entries = candidate
        try:
            self._revision = revision(self.vault_path)
        except OSError:
            self._revision = None
            messagebox.showwarning("Saved", "File unavailable after saving. Reopen the vault.")
        return True

    def copy_secret(self, text: str) -> bool:
        self._expire_clipboard()
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self._copied = text
            self._clipboard_timer = self.root.after(CLIPBOARD_TIMEOUT_MS, self._expire_clipboard)
        except tk.TclError:
            self._expire_clipboard()
            messagebox.showerror("Copy Failed", "Clipboard unavailable. Please try again.")
            return False
        return True

    def _expire_clipboard(self):
        timer, self._clipboard_timer = self._clipboard_timer, None
        copied, self._copied = self._copied, None
        if timer is not None:
            self.root.after_cancel(timer)
        if copied is not None:
            try:
                if self.root.clipboard_get() == copied:
                    self.root.clipboard_clear()
            except tk.TclError:
                pass

    def _forget_session(self):
        self._expire_clipboard()
        self.master_password = ""
        self.entries = []
        self._revision = None

    def lock_vault(self) -> None:
        self._forget_session()
        self.show_unlock_screen()


if __name__ == "__main__":
    root = tk.Tk()
    PasswordManagerApp(root)
    root.mainloop()
