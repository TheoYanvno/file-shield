# 🗂️ FileShield

File integrity and ransomware-behavior detection: baseline a folder, watch every change, and alert on the bursts that look destructive, with a separate backup to restore from.

## What it does

- **Baseline** a chosen folder: every file's path, size, modified time, SHA-256, and how random its contents look (Shannon entropy; encrypted data is close to 8 bits per byte).
- **Watch** the folder every few seconds and record every change as an event: created, modified, deleted, and renamed (paired up by content, or by a new extension added to the old name, the way ransomware renames files). Only files whose size or time changed are hashed again, so large folders stay cheap. It works the same on Windows, macOS and Linux.
- **Detect ransomware-like behavior** in the last minute of events, each rule saying why it fired:

| Rule | Fires when | Severity |
|---|---|---|
| FS001 | 20 or more files changed, renamed or deleted in a minute | high |
| FS002 | 5 or more files rewritten with random-looking contents where they weren't before (photos, zips and other compressed formats are left out) | critical |
| FS003 | 3 or more files renamed to extensions like `.locked` or `.encrypted`, or with an extension added to their name | critical |
| FS004 | A file named like a ransom note appears (`README_DECRYPT…`, `HOW_TO_RECOVER…`) | critical |
| FS005 | 15 or more files deleted in a minute | high |

  Ordinary work (editing, renaming, adding files) stays quiet, and the same rule doesn't fire again for five minutes.
- **Alerts with a preserved history:** alerts and events are only ever added to the database, which is kept outside the watched folder. Each alert says what to do first: disconnect, don't pay, stop what's changing the files, then restore.
- **Recovery only from a separate backup:** `backup` keeps each file's contents once, by SHA-256, in a folder that must be outside the watched one (another drive is best). `restore` shows the plan first (what's changed or missing, and the files that weren't there at backup time), and with `--apply` copies back and checks every file's hash. It never deletes anything: the attacker's files are listed for you to remove.
- **A React dashboard** on this computer only: the alerts (acknowledge each one), what to do, and the event history.
- **A safe practice lab:** `lab make` fills a new folder with sample files, and `lab attack` imitates ransomware on them (random bytes, `.locked` names, a note). It only runs in a folder it made itself.

## Run it (Windows, macOS or Linux)

Python 3.10 or newer; nothing to install. Keep the database and the backup outside the watched folder.

```
python -m fileshield lab make C:\FileShieldLab
python -m fileshield --db C:\FileShield\fs.db baseline C:\FileShieldLab
python -m fileshield backup C:\FileShieldLab --to D:\FileShieldBackup
python -m fileshield --db C:\FileShield\fs.db watch          # leave it running
python -m fileshield --db C:\FileShield\fs.db serve          # http://127.0.0.1:8766

python -m fileshield lab attack C:\FileShieldLab             # in another window: watch the alerts arrive
python -m fileshield --db C:\FileShield\fs.db restore --from D:\FileShieldBackup           # the plan
python -m fileshield --db C:\FileShield\fs.db restore --from D:\FileShieldBackup --apply   # put the files back
python -m fileshield --db C:\FileShield\fs.db check          # what's different from the baseline
```

Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## What's next

- Windows file-change notifications (ReadDirectoryChangesW) alongside polling, to catch changes sooner
- An alert hook (email, a webhook, or a Windows notification)
- Naming the process making the changes, from Windows' own audit events

## Built with

Python (standard library: `hashlib`, `sqlite3`, `os.walk`, `http.server`), SQLite, React and esbuild. The plan's C#/.NET version with FileSystemWatcher is left for later; this one polls, which works everywhere and can't miss a change between readings.

## Responsible use

Built for learning and defense. Watch only folders and computers you own or are authorized to monitor; use the lab for the simulated attack.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
