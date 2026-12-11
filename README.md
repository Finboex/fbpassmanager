# fbpassmanager by Finboex

A local desktop password manager built with Python, Tkinter and cryptography.
The application runs offline. It has no account, sync service or telemetry.

## Download for Windows

1. Open [GitHub Releases](https://github.com/Finboex/fbpassmanager/releases).
2. Under **Assets**, download **PasswordManager.exe** from a release that includes it.
3. Run the downloaded file. No Python installation or installer is required.

To update, close the app and replace the old executable. Your vaults are stored
separately in `%APPDATA%\fbpassmanager\vaults`. See the backup instructions below.

## Run from source on Windows

Use Python 3.11 or newer with Tcl/Tk. From PowerShell in this directory:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Package installation may need internet access. For offline installation, supply
compatible wheels with pip's --no-index and --find-links options.
On Linux or macOS use .venv/bin/python and ensure Tk is installed.

## Work with vaults

1. Choose and confirm a unique master passphrase. There is no password reset.
2. Enter a service, optional username and password. Generate fills the password
   field using 8–128 characters and at least one of each selected character type.
   Choose Save to write the change.
3. Search by service or username. Select a row to copy, reveal, edit or delete.
   Enter on a row opens the editor. Enter in the password field saves.
   Delete requires confirmation. Cancel clears the form.
4. Use New Vault while unlocked to create a separate vault with a different
   master password. Rename Vault changes the filename. Finish saving edits
   before switching or renaming.
5. Lock Vault returns to the unlock screen. Enter a master password to open
   the first matching file. Checking many files can take a while.

Revealed passwords hide after 15 seconds or when selection changes. The copy
buttons request clipboard cleanup after 15 seconds, on lock and on exit if
the current text still matches. Clipboard history and other applications can
retain copies. After 60 seconds without activity in the app, it closes and
discards unsaved edits.

## Files and recovery

Windows uses %APPDATA%\fbpassmanager\vaults. Without APPDATA the app uses
~/.fbpassmanager/vaults. Check whether your operating system syncs that folder.
Vault filenames are visible. Each vault.dat or vault_*.dat contains a random
16-byte salt and a Fernet token. The key uses PBKDF2-HMAC-SHA256 with 480,000
iterations. Existing files use the same format.

Close the app and copy the encrypted files to a separate private location for
backup. To restore, keep the current files safe first, then copy the backup into
the vault folder under an unused supported filename. Retain the original master
password. Avoid editing a vault in two instances. The app checks file metadata
before saving, but does not lock files across processes.

## Test

Run `.\.venv\Scripts\python.exe -m unittest -v`. Tests use temporary files,
synthetic entries and simulated clipboard operations. Tk tests require a display.

## Build a Windows release

After the source setup above, run these commands from the project folder.
Install PyInstaller once per virtual environment.

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe -B build_exe.py
```

Close any running copy before rebuilding. The script includes the Python
compatibility DLLs when present and keeps intermediate files in a temporary
directory. Launch `dist\PasswordManager.exe` to check the build. Attach that
single file to a [new GitHub release](https://github.com/Finboex/fbpassmanager/releases/new)
for the corresponding source tag. The executable is ignored by Git.
