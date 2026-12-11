"""Build the Windows release from the project virtual environment."""
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    root = Path(__file__).resolve().parent
    if sys.platform != "win32":
        raise SystemExit("Build the Windows executable on Windows.")
    # Python 3.15 provides an ABI compatibility DLL used by cryptography.
    base = Path(sys.base_prefix)
    binaries = []
    for dll in (base / "python3.dll", base / "abi3t-compat" / "python3t.dll"):
        if dll.is_file():
            binaries.extend(["--add-binary", f"{dll};."])

    with tempfile.TemporaryDirectory(prefix="fbpassmanager-") as temp:
        subprocess.run([
            sys.executable, "-m", "PyInstaller", "--onefile", "--windowed",
            "--noconfirm", "--name", "PasswordManager", "--specpath", temp,
            "--workpath", temp, "--distpath", str(root / "dist"),
            *binaries, str(root / "app.py"),
        ], cwd=root, check=True)


if __name__ == "__main__":
    main()
