import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

import vault


class VaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = temp.name
        self.path = Path(temp.name, "vault.dat")
        self.records = [dict(service="example", username="", password="sample\u2603")]

    def test_legacy_record(self):
        salt = bytes(range(16))
        key = hashlib.pbkdf2_hmac("sha256", b"sample", salt, 480000)
        token = Fernet(base64.urlsafe_b64encode(key)).encrypt(json.dumps(self.records).encode())
        self.path.write_text(json.dumps(dict(salt=base64.b64encode(salt).decode(),
                                             token=token.decode())), encoding="utf-8")
        self.assertEqual(vault.try_load_vault("sample", self.path), (True, self.records))

    def test_failed_write_preserves_original(self):
        vault.save_vault(self.records, "sample", self.path, create=True)
        before = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            vault.save_vault([], "other", self.path, create=True)
        with patch("vault.os.replace", side_effect=OSError), self.assertRaises(OSError):
            vault.save_vault([], "sample", self.path)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        vault.save_vault([], "sample", self.path)
        self.assertEqual(vault.try_load_vault("sample", self.path), (True, []))

    def test_multiple_vaults(self):
        vault.save_vault([], "first", self.path)
        second = vault.make_new_vault_path("second", self.directory)
        vault.save_vault(self.records, "second", second, create=True)
        self.assertIsNone(vault.unlock_matching_vault("wrong", self.directory))
        self.path.write_text('{"salt": 123, "token": null}', encoding="utf-8")
        self.assertEqual(vault.unlock_matching_vault("second", self.directory),
                         (second, self.records))
        with self.assertRaises(ValueError):
            vault.unlock_matching_vault("wrong", self.directory)

    def test_validation(self):
        for bad in [None, [{}], [dict(service="x", username="", password=42)]]:
            with self.assertRaises(ValueError):
                vault.save_vault(bad, "sample", self.path)
        self.assertFalse(self.path.exists())
        self.assertEqual(vault.normalize_vault_filename("Work.dat"), "vault_work.dat")
        with self.assertRaises(ValueError):
            vault.normalize_vault_filename("...")
