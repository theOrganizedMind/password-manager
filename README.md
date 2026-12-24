# Password Manager — encrypted local vault (Stage 1)

A Windows desktop password manager built with Python and Tkinter.

This review proposes changes to the original prototype for a first-stage,
single-owner vault. PRIVATE records are stored in an encrypted local `.vault`
file protected by a master password. The master password is never saved by the
application.

## What this stage supports

- Dashboard, Password Book, Mobile Devices, Computers, Admin, Reminders and Settings tabs
- Add, update, delete, search, and 90-day update reminders
- Employee activation/deactivation controls in **Settings** with employee-name search
- Passwords masked in the table and form until the owner chooses **Show**
- Employee Name autocomplete/dropdown suggestions while typing in tab forms
- Password generation using Python's cryptographically secure `secrets` module
- PRIVATE word-list source: if `json_files/` exists, use `json_files/word_list.json`; otherwise use `data/word_list.json`. PUBLIC uses only the bundled `data/word_list.json`.
- Settings option to enable/disable high-security word-list validation rules
- Encrypted per-category and full-vault backups using AES-256-GCM and scrypt
- Encrypted backup imports can use the backup's own master password when it
  differs from the currently open vault password. Import refuses any account
  identity already present or repeated in the incoming batch, without changing
  the destination vault.
- A new backup filename is required for every export; existing backups and the
  active vault are never deliberately replaced by the export action
- CSV/XLSX header-only templates for preparing imports
- CSV/XLSX imports as a deliberate one-time migration path

Imported CSV/XLSX files are plaintext source files. Importing them does not
encrypt, move, or erase those originals; handle and retire them separately.

## What this stage does not claim

- This is not yet a multi-user team service.
- There are no team accounts, roles, sharing rules, audit logs, or recovery
  workflow yet.
- PostgreSQL is intentionally not used in this stage because the original
  PostgreSQL schema stores passwords as plaintext. Import into that backend is
  unsupported; the inactive backend is not activated by this review.
- The application cannot protect secrets from someone who controls the Windows
  account, machine, or process running it.
- Same-host Windows instances coordinate vault writes, but this is not a
  network-synchronized vault and the lock does not coordinate other programs.
- Automated tests and a synthetic startup check do not prove the visible
  desktop workflow, backup recovery, or power-loss durability on your PC.
- The running app holds the unlocked master password in process memory. Its
  generator can copy a password to the system clipboard; clipboard history and
  other local programs may retain it. There is no automatic idle lock yet.

Do not call this production-ready for team use until Stage 2 has separately
specified and verified identities, authorization, recovery, auditability,
concurrency, deployment, and operational backup/restore.

## Security rules

- The master password must be at least 12 characters. If it is forgotten, the
  application cannot recover the vault.
- The encrypted vault is `json_files/password_data.vault`.
- The non-secret `.password-vault-initialized` marker is in the app directory,
  outside `json_files`; a persistent `password_data.vault.lock` file is beside
  the vault. Preserve both when moving the app and vault together.
  If a previously initialized vault disappears, the app refuses to create an
  empty replacement; restore a verified backup instead.
- A legacy `json_files/password_data.json` is rejected. It is not silently read
  or converted because it may contain plaintext credentials.
- Password backups must use `.vault`. Plaintext JSON/CSV/XLSX password exports
  are disabled.
- Exports do not overwrite an existing filename. Choose a fresh name for each
  backup, and verify that the saved file can be unlocked before relying on it.
- The export dialog suggests a timestamped filename. If startup finds
  temporary encrypted files beside the vault, it warns you to preserve and
  review them; it does not delete them automatically.
- A selected record must be reloaded if another app window changed it; the app
  refuses a stale edit or deletion instead of silently overwriting that change.
- Empty CSV/XLSX templates are allowed because they contain no credentials.
- Keep vault backups private and test that they can be unlocked before relying
  on them.

If the active vault goes missing, the app deliberately stops instead of making
an empty replacement. Preserve the whole app/vault directory first. On the
next launch, choose **Restore** and select a **full** encrypted backup; enter
the master password used for that backup. The app validates the complete
backup and restores it directly, without first opening an empty vault. A
one-category backup cannot be used for full recovery. Do not move/delete the
initialization marker to bypass this guard. Verify the restored records and
make a new backup. The restore has synthetic automated tests. Nick reports a
person-clicked restore with fake data on a disposable Windows profile; see
`docs/single-user-hardening-review.md` for its scope and limits. That report
does not establish recovery through a physical power failure.

## Installation

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running

```powershell
python password_manager.py
```

The first run asks the owner to create a master password. Later runs ask to
unlock the existing vault. Every launch starts in **PRIVATE**. You do not
need to add any records to try the examples.

### Trying the PUBLIC examples

1. After unlock, click **Open PUBLIC examples** and confirm. Switching
   discards unsaved form and settings changes. The orange banner, title
   and status identify PUBLIC; the green banner identifies PRIVATE.
2. The Dashboard counts accounts for active employees and overdue updates.
   Open **Password Book** and search for `Orbit`, or use **Ctrl+Tab** to
   explore the other categories. Select a row to edit it. **Show** reveals
   the password in the form, not the table.
3. In **Settings**, choose an installed Tk theme and click **Save Settings**.
   Theme, generator and reminder preferences are separate in each mode.
4. Stop screen sharing before clicking **Return to PRIVATE**. Enter your
   master password again. Cancelling or entering the wrong password keeps
   PUBLIC open. Close the app with **File > Exit**.

**PUBLIC is local plaintext, not an upload or a sanitized copy of your vault.**
Never enter real credentials or personal details. The five fictional records
in [the demo seed](data/password_manager_public.json) include all four
categories. Changes are saved to `data/password_manager_public.local.json`,
not the seed. Close all instances and remove only that local copy to reset
the examples. PUBLIC settings use `data/public_config.json`; PRIVATE uses
`json_files/private_config.json` or built-in defaults. The previous
root-level `public_config.json` is no longer a fallback for PRIVATE.
Keep local files out of commits and review any changes to the published seed.

Website launching, imports, restore, backups and template exports are
unavailable in PUBLIC. In PRIVATE, use the account toolbars for category
transfers or **File** / **Reminders** for all categories. Backups remain
encrypted; there is no plaintext credential export. **Help > Getting started**
summarizes these controls.

## Testing

Run from this repository. The `--confcutdir=.` option prevents an unrelated
parent-folder pytest configuration from being loaded.

```powershell
python -m pytest -q --override-ini addopts= --confcutdir=.
```

## Repository structure

```text
password_manager.py                 # Tkinter UI and encrypted-vault CRUD
password_generator.py               # secure password generation
data/password_manager_public.json   # fictional, publishable seed only
vault_crypto.py                     # scrypt + AES-GCM vault envelope
tests/                              # focused security and behavior tests
sql_functions/                      # retained source reference; not used in Stage 1
data/word_list.json                 # public word list for generation
requirements.txt
```

## License

This project is licensed under the MIT License. See `LICENSE.txt`.
