import base64
import json
import os
import re
import secrets
import tempfile

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def get_vault_dir() -> str:
    appdata = os.environ.get("APPDATA")
    if appdata:
        base_dir = os.path.join(appdata, "fbpassmanager")
    else:
        base_dir = os.path.join(os.path.expanduser("~"), ".fbpassmanager")
    vault_dir = os.path.join(base_dir, "vaults")
    return vault_dir


VAULT_DIR = get_vault_dir()
DEFAULT_VAULT = "vault.dat"
ITERATIONS = 480_000


def is_vault_filename(fname: str) -> bool:
    return fname == DEFAULT_VAULT or (fname.startswith("vault_") and fname.endswith(".dat"))


def list_vault_files(directory: str = VAULT_DIR) -> list[str]:
    """Finds existing vault files in the vaults directory."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    files = []
    for fname in sorted(os.listdir(directory)):
        full_path = os.path.join(directory, fname)
        if is_vault_filename(fname) and os.path.isfile(full_path):
            files.append(fname)
    return files


def normalize_vault_filename(raw_name: str) -> str:
    """Converts a user input like 'Work', 'vault_work', or 'vault_work.dat' into a valid vault filename."""
    cleaned = raw_name.strip()
    if not cleaned:
        raise ValueError("Vault name cannot be empty.")
    if cleaned.lower().endswith(".dat"):
        cleaned = cleaned[:-4]
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", cleaned).strip("_").lower()
    if not cleaned:
        raise ValueError("Include letters, numbers or hyphens in the vault name.")
    if cleaned == "vault":
        return DEFAULT_VAULT
    if not cleaned.startswith("vault_"):
        cleaned = f"vault_{cleaned}"
    return f"{cleaned}.dat"


def make_new_vault_path(master_password: str, directory: str = VAULT_DIR) -> str:
    """Returns 'vault.dat' in the vaults folder for the first vault, or a unique filename for extra vaults."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    first = os.path.join(directory, DEFAULT_VAULT)
    if not os.path.exists(first):
        return first
    return os.path.join(directory, f"vault_{secrets.token_hex(8)}.dat")


def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def _validate_entries(entries: list[dict]) -> None:
    if not isinstance(entries, list):
        raise ValueError("Expected a list of credentials.")
    for item in entries:
        if not isinstance(item, dict) or not all(
            isinstance(item.get(field), str) for field in ("service", "username", "password")
        ):
            raise ValueError("Invalid credential record.")


def save_vault(
    entries: list[dict], master_password: str, path: str, *, create: bool = False
) -> None:
    """Publish a complete encrypted snapshot. Creation never replaces another file."""
    _validate_entries(entries)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    salt = os.urandom(16)
    cipher = Fernet(derive_key(master_password, salt))
    payload = {
        "salt": base64.b64encode(salt).decode("ascii"),
        "token": cipher.encrypt(json.dumps(entries).encode("utf-8")).decode("ascii"),
    }

    # Same directory keeps replacement on one filesystem. Close before moving on Windows.
    temp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=directory, suffix=".tmp", delete=False
    )
    try:
        with temp:
            json.dump(payload, temp)
            temp.flush()
            os.fsync(temp.fileno())
        if not create:
            os.replace(temp.name, path)
        elif os.name == "nt":
            os.rename(temp.name, path)
        else:
            os.link(temp.name, path)
    except BaseException:
        try:
            os.unlink(temp.name)
        except OSError:
            pass
        raise
    if create and os.name != "nt":
        # The new file is already committed. Cleanup failure must not signal a failed save.
        try:
            os.unlink(temp.name)
        except OSError:
            pass


def try_load_vault(master_password: str, path: str) -> tuple[bool, list[dict]]:
    """Return False on authentication failure, raise ValueError for invalid data."""
    with open(path, encoding="utf-8") as file:
        payload = json.load(file)
    if not isinstance(payload, dict) or not all(
        isinstance(payload.get(field), str) for field in ("salt", "token")
    ):
        raise ValueError("Invalid vault format.")
    salt = base64.b64decode(payload["salt"], validate=True)
    if len(salt) != 16 or not payload["token"]:
        raise ValueError("Invalid vault data.")
    token = payload["token"].encode("ascii")
    cipher = Fernet(derive_key(master_password, salt))
    try:
        plaintext = cipher.decrypt(token)
    except InvalidToken:
        return False, []
    entries = json.loads(plaintext.decode("utf-8"))
    _validate_entries(entries)
    return True, entries


def unlock_matching_vault(
    master_password: str, directory: str = VAULT_DIR
) -> tuple[str, list[dict]] | None:
    """Keep trying other vaults if one file is malformed or unavailable."""
    unreadable = 0
    for fname in list_vault_files(directory):
        path = os.path.join(directory, fname)
        try:
            ok, entries = try_load_vault(master_password, path)
        except (OSError, ValueError, RecursionError):
            unreadable += 1
            continue
        if ok:
            return path, entries
    if unreadable:
        raise ValueError("No matching vault found. Some vault files could not be read.")
    return None
