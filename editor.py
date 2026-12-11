"""Offline credential editor and password generator."""

import os
import secrets
import string
import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.font import nametofont

SYMBOLS = "!@#$%^&*()-_=+[]{}?"
REVEAL_MS = 15_000


def generate_password(length: int, *, uppercase=True, lowercase=True, digits=True, symbols=True) -> str:
    if type(length) is not int or not 8 <= length <= 128:
        raise ValueError("Enter a whole number from 8 to 128.")
    groups = [
        chars for enabled, chars in (
            (uppercase, string.ascii_uppercase),
            (lowercase, string.ascii_lowercase),
            (digits, string.digits),
            (symbols, SYMBOLS),
        ) if enabled
    ]
    if not groups:
        raise ValueError("Select at least one character type.")
    alphabet = "".join(groups)
    result = [secrets.choice(group) for group in groups]
    result.extend(secrets.choice(alphabet) for _ in range(length - len(groups)))
    secrets.SystemRandom().shuffle(result)
    return "".join(result)


def format_service_label(service: str) -> str:
    cleaned = service.strip().lower() or "account"
    return cleaned if cleaned.endswith("password") else f"{cleaned} password"


def format_service_password_string(service: str, password: str) -> str:
    return f"{format_service_label(service)}: {password}"


def matching_indices(entries, query):
    """Keep original row identities, even for duplicate names and filtered views."""
    needle = query.strip().casefold()
    return [
        i for i, entry in enumerate(entries)
        if needle in entry["service"].casefold() or needle in entry["username"].casefold()
    ]


def show_vault_screen(self) -> None:
    self.clear_root()
    panel = ttk.Frame(self.root, padding=12)
    panel.pack(fill="both", expand=True)
    header = ttk.Frame(panel)
    header.pack(fill="x", pady=(0, 10))
    for title, command in (
        ("Lock Vault", self.lock_vault),
        ("Rename Vault", self.open_rename_vault_dialog),
        ("New Vault", self.open_new_vault_dialog),
        ("Open Vaults Folder", self.open_vaults_folder),
    ):
        ttk.Button(header, text=title, command=command).pack(side="right", padx=(6, 0))
    ttk.Label(header, text=os.path.basename(self.vault_path), font=("TkDefaultFont", 13, "bold"),
              width=1).pack(fill="x", expand=True)

    form = ttk.LabelFrame(panel, text="Add Credential", padding=10)
    form.pack(fill="x")
    fields = []
    for col, title in enumerate(("Service", "Username", "Password")):
        form.columnconfigure(col, weight=1)
        ttk.Label(form, text=title).grid(row=0, column=col, sticky="w")
        field = ttk.Entry(form, width=14, show="*" if col == 2 else "")
        field.grid(row=1, column=col, sticky="ew", padx=(0, 8))
        self.enable_paste(field)
        fields.append(field)
    service, username, password = fields
    editing = None

    options = ttk.Frame(form)
    options.grid(row=2, column=0, columnspan=5, sticky="w", pady=(10, 0))
    ttk.Label(options, text="Length").pack(side="left")
    length = ttk.Spinbox(options, from_=8, to=128, width=5, wrap=False)
    length.set("20")
    length.pack(side="left", padx=(5, 14))
    choices = {}
    for key in ("uppercase", "lowercase", "digits", "symbols"):
        choices[key] = tk.BooleanVar(panel, True)
        ttk.Checkbutton(options, text=key.title(), variable=choices[key]).pack(side="left", padx=(0, 10))

    def generate():
        try:
            size = int(length.get())
        except ValueError:
            messagebox.showerror("Invalid Length", "Enter a whole number from 8 to 128.")
            return
        try:
            value = generate_password(size, **{k: v.get() for k, v in choices.items()})
        except ValueError as exc:
            messagebox.showerror("Password Generator", str(exc))
            return
        password.delete(0, "end")
        password.insert(0, value)

    ttk.Button(options, text="Generate", command=generate).pack(side="left")

    bar = ttk.Frame(panel)
    bar.pack(fill="x", pady=10)
    ttk.Label(bar, text="Search service or username").pack(side="left", padx=(0, 8))
    query = tk.StringVar(panel)
    search = ttk.Entry(bar, textvariable=query)
    search.pack(side="left", fill="x", expand=True)
    ttk.Button(bar, text="Clear", command=lambda: query.set("")).pack(side="left", padx=8)
    count = ttk.Label(bar)
    count.pack(side="right")

    actions = ttk.Frame(panel)
    actions.pack(side="bottom", fill="x", pady=(10, 0))
    table = ttk.Frame(panel)
    table.pack(fill="both", expand=True)
    table.columnconfigure(0, weight=1)
    table.rowconfigure(0, weight=1)
    columns = ("service", "username", "password")
    tree = ttk.Treeview(table, columns=columns, show="headings", selectmode="browse", height=7)
    for name in columns:
        tree.heading(name, text=name.title())
        tree.column(name, width=200, minwidth=100)
    tree.grid(row=0, column=0, sticky="nsew")
    vertical = ttk.Scrollbar(table, orient="vertical", command=tree.yview)
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal = ttk.Scrollbar(table, orient="horizontal", command=tree.xview)
    horizontal.grid(row=1, column=0, sticky="ew")
    tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)

    revealed = timer = copy_timer = None
    font = nametofont(ttk.Style(panel).lookup("Treeview", "font") or "TkDefaultFont")
    mask = "\u2022" * 8

    def hide():
        nonlocal revealed, timer
        if timer is not None:
            panel.after_cancel(timer)
            timer = None
        if revealed is not None:
            tree.set(revealed, "password", mask)
            tree.column("password", width=200)
            revealed = None

    def refresh(*_):
        hide()
        tree.delete(*tree.get_children())
        indices = matching_indices(self.entries, query.get())
        for key in ("service", "username"):
            width = max((font.measure(self.entries[i][key]) for i in indices), default=0)
            tree.column(key, width=max(200, width + 24))
        for i in indices:
            entry = self.entries[i]
            tree.insert("", "end", iid=str(i), values=(entry["service"], entry["username"], mask))
        count.configure(text=f"{len(indices)} of {len(self.entries)}")

    trace = query.trace_add("write", refresh)

    def cleanup(_):
        query.trace_remove("write", trace)
        if timer is not None:
            panel.after_cancel(timer)
        if copy_timer is not None:
            panel.after_cancel(copy_timer)

    panel.bind("<Destroy>", cleanup)

    def selected():
        rows = tree.selection()
        if not rows:
            messagebox.showinfo("Select Row", "Select a credential first.")
            return None
        return int(rows[0])

    def toggle():
        nonlocal revealed, timer
        index = selected()
        if index is None:
            return
        same = revealed == str(index)
        hide()
        if not same:
            revealed = str(index)
            value = self.entries[index]["password"]
            tree.column("password", width=max(200, font.measure(value) + 24))
            tree.set(revealed, "password", value)
            timer = panel.after(REVEAL_MS, hide)

    def copy(key):
        nonlocal copy_timer
        index = selected()
        if index is None:
            return
        item = self.entries[index]
        value = (format_service_password_string(item["service"], item["password"])
                 if key == "label" else item[key])
        if not value:
            messagebox.showinfo("Copy", "This credential has no username.")
        elif self.copy_secret(value):
            count.configure(text="Copied for 15 seconds")
            if copy_timer is not None:
                panel.after_cancel(copy_timer)
            copy_timer = panel.after(15_000, update_count)

    def update_count():
        nonlocal copy_timer
        copy_timer = None
        count.configure(text=f"{len(tree.get_children())} of {len(self.entries)}")

    def reset():
        nonlocal editing
        editing = None
        form.configure(text="Add Credential")
        for field in fields:
            field.delete(0, "end")
        service.focus_set()

    def edit(_=None):
        nonlocal editing
        index = selected()
        if index is None:
            return
        if any(field.get() for field in fields) and not messagebox.askyesno(
            "Discard Changes", "Discard the current form and edit the selected credential?"
        ):
            return
        hide()
        reset()
        editing = index
        form.configure(text=f"Edit Credential #{index + 1}")
        for field, key in zip(fields, columns):
            field.insert(0, self.entries[index][key])

    def save(_=None):
        name, user, secret = service.get().strip(), username.get().strip(), password.get()
        if not name or not secret:
            messagebox.showerror("Missing Fields", "Service and password are required.")
            return
        candidate = self.entries.copy()
        entry = {} if editing is None else candidate[editing].copy()
        entry.update(service=name, username=user, password=secret)
        # Older versions cached derived display text. Never keep stale passwords.
        entry.pop("service_label", None)
        entry.pop("labeled_password", None)
        if editing is None:
            candidate.append(entry)
        else:
            candidate[editing] = entry
        if self.commit_entries(candidate):
            index = len(candidate) - 1 if editing is None else editing
            reset()
            query.set("")
            tree.selection_set(str(index))
            tree.see(str(index))

    def delete():
        nonlocal editing
        index = selected()
        if index is None:
            return
        item = self.entries[index]
        if not messagebox.askyesno(
            "Delete Credential", f"Delete {item['service']} ({item['username']})? This cannot be undone.",
            default="no"
        ):
            return
        candidate = self.entries.copy()
        del candidate[index]
        if self.commit_entries(candidate):
            if editing == index:
                reset()
            elif editing is not None and editing > index:
                editing -= 1
                form.configure(text=f"Edit Credential #{editing + 1}")
            refresh()

    ttk.Button(form, text="Save", command=save).grid(row=1, column=3, padx=(0, 6))
    ttk.Button(form, text="Cancel", command=reset).grid(row=1, column=4)
    for title, command in (
        ("Edit", edit), ("Show / Hide Password", toggle),
        ("Copy Username", lambda: copy("username")),
        ("Copy Password", lambda: copy("password")),
        ("Copy With Label", lambda: copy("label")), ("Delete", delete),
    ):
        ttk.Button(actions, text=title, command=command).pack(side="left", padx=(0, 6))
    tree.bind("<<TreeviewSelect>>", lambda _: hide())
    tree.bind("<Return>", edit)
    tree.bind("<Delete>", lambda _: delete())
    password.bind("<Return>", save)
    refresh()
    service.focus_set()
