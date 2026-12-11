import string
import tkinter as tk
import unittest
from tkinter import ttk
from unittest.mock import Mock, patch

import editor


class EditorTests(unittest.TestCase):
    def test_generator(self):
        for size in (8, 128):
            result = editor.generate_password(size)
            self.assertEqual(len(result), size)
            for chars in (string.ascii_uppercase, string.ascii_lowercase, string.digits, editor.SYMBOLS):
                self.assertTrue(set(chars).intersection(result))
        self.assertTrue(editor.generate_password(10, uppercase=False, lowercase=False, symbols=False).isdigit())
        for size in (7, 129, 8.5):
            with self.assertRaises(ValueError):
                editor.generate_password(size)
        with self.assertRaises(ValueError):
            editor.generate_password(10, digits=False, uppercase=False, lowercase=False, symbols=False)

    def test_filter(self):
        entries = [dict(service="One", username="A", password="hidden"),
                   dict(service="One", username="Jean", password="secret")]
        self.assertEqual(editor.matching_indices(entries, " jean "), [1])
        self.assertEqual(editor.matching_indices(entries, "ONE"), [0, 1])
        self.assertEqual(editor.matching_indices(entries, "hidden"), [])

    def test_editor_flow(self):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        root.withdraw()
        self.addCleanup(root.destroy)
        failures = []
        root.report_callback_exception = lambda *exc: failures.append(exc)
        app = Mock(root=root, vault_path="vault.dat")
        app.entries = [dict(service="A", username="a", password="one"),
                       dict(service="B", username="b", password="two", labeled_password="old")]

        def commit(entries):
            app.entries = entries
            return True

        app.commit_entries.side_effect = commit
        editor.show_vault_screen(app)

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        widgets = list(descendants(root))
        buttons = {w["text"]: w for w in widgets if isinstance(w, ttk.Button)}
        tree = next(w for w in widgets if isinstance(w, ttk.Treeview))
        service, user, password, search = [w for w in widgets if type(w) is ttk.Entry]
        search.insert(0, "b")
        tree.selection_set("1")
        root.update()
        with patch.object(editor, "REVEAL_MS", 0):
            buttons["Show / Hide Password"].invoke()
            self.assertEqual(tree.set("1", "password"), "two")
            root.update()
            self.assertNotEqual(tree.set("1", "password"), "two")
        buttons["Edit"].invoke()
        password.insert("end", "!")
        buttons["Save"].invoke()
        self.assertEqual(app.entries[1]["password"], "two!")
        self.assertNotIn("labeled_password", app.entries[1])
        with patch.object(editor.messagebox, "askyesno", side_effect=[False, True]):
            buttons["Delete"].invoke()
            self.assertEqual(len(app.entries), 2)
            buttons["Delete"].invoke()
            self.assertEqual(len(app.entries), 1)
        self.assertEqual(app.entries[0]["service"], "A")
        tree.selection_set("0")
        buttons["Copy Password"].invoke()
        app.copy_secret.assert_called_once_with("one")
        buttons["Show / Hide Password"].invoke()
        for widget in root.winfo_children():
            widget.destroy()
        root.update()
        self.assertEqual(failures, [])
