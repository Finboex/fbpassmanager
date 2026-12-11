import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from unittest.mock import Mock, patch

import app
import vault


def widgets(parent, kind):
    for child in parent.winfo_children():
        if isinstance(child, kind):
            yield child
        yield from widgets(child, kind)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.manager = app.PasswordManagerApp.__new__(app.PasswordManagerApp)
        self.root = self.manager.root = Mock()
        self.manager._clipboard_timer = self.manager._copied = None
        self.manager._inactivity_timer = None

    def test_expiry_and_recopy(self):
        m = self.manager
        m.copy_secret("example")
        self.root.after.assert_called_with(15000, m._expire_clipboard)
        m.copy_secret("example")
        self.root.after_cancel.assert_called_once()
        self.root.clipboard_get.return_value = "example"
        self.root.clipboard_clear.reset_mock()
        m._expire_clipboard()
        self.root.clipboard_clear.assert_called_once()
        self.assertIsNone(m._copied)

    def test_idle_exit_preserves_other_text(self):
        m = self.manager
        m.copy_secret("example")
        self.root.clipboard_clear.reset_mock()
        self.root.clipboard_get.return_value = "another app"
        m.reset_inactivity_timer()
        self.root.after.assert_called_with(60000, m.lock_and_exit)
        self.root.after.call_args.args[1]()
        self.root.clipboard_clear.assert_not_called()
        self.root.destroy.assert_called_once()

    @patch("app.messagebox.showerror")
    def test_failed_or_stale_save(self, error):
        m = self.manager
        m.entries, m.master_password = [], "sample"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "vault.dat")
            path.write_bytes(b"old")
            m.vault_path, m._revision = str(path), app.revision(path)
            with patch("app.save_vault", side_effect=OSError) as write:
                self.assertFalse(m.commit_entries([{}]))
                path.write_bytes(b"new version")
                self.assertFalse(m.commit_entries([{}]))
                write.assert_called_once()
            self.assertEqual(m.entries, [])
            self.assertEqual(error.call_count, 2)


class DesktopTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.errors = []
        self.root.report_callback_exception = lambda *args: self.errors.append(args[1])
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(app, "VAULT_DIR", self.folder))
        self.error = self.enterContext(patch("tkinter.messagebox.showerror"))
        self.manager = app.PasswordManagerApp(self.root)

    def click(self, label):
        button = next(b for b in widgets(self.root, ttk.Button) if b["text"] == label)
        button.invoke()
        self.root.update_idletasks()
        self.assertFalse(self.errors)
        self.error.assert_not_called()

    def fill(self, *values, parent=None):
        for field, value in zip(widgets(parent or self.root, ttk.Entry), values):
            field.delete(0, "end")
            field.insert(0, value)

    def test_vault_lifecycle(self):
        first, second = "sample master one", "sample master two"
        self.fill(first, first)
        self.click("Create Vault")
        self.fill("Sample site", "person", "demo value")
        self.click("Save")
        self.assertEqual(self.manager.entries[0]["password"], "demo value")
        self.click("Edit")
        self.fill("Sample site", "updated", "new demo")
        self.click("Save")
        self.assertEqual(len(self.manager.entries), 1)
        self.assertEqual(self.manager.entries[0]["username"], "updated")
        self.click("Show / Hide Password")
        self.click("Rename Vault")
        self.fill("work", parent=next(widgets(self.root, tk.Toplevel)))
        self.click("Rename")
        self.assertTrue(Path(self.folder, "vault_work.dat").exists())
        self.click("New Vault")
        self.fill(second, second, parent=next(widgets(self.root, tk.Toplevel)))
        self.click("Create")
        self.assertEqual(self.manager.entries, [])
        self.click("Lock Vault")
        self.assertFalse(self.manager.master_password)
        self.fill(first)
        self.click("Unlock")
        self.assertEqual(self.manager.entries[0]["service"], "Sample site")
        self.assertEqual(len(vault.list_vault_files(self.folder)), 2)
        tree = next(widgets(self.root, ttk.Treeview))
        tree.selection_set("0")
        with patch("tkinter.messagebox.askyesno", return_value=False):
            self.click("Delete")
        self.assertEqual(len(self.manager.entries), 1)
        with patch("tkinter.messagebox.askyesno", return_value=True):
            self.click("Delete")
        self.assertEqual(vault.try_load_vault(first, self.manager.vault_path), (True, []))
        self.root.after_cancel(self.manager._inactivity_timer)
