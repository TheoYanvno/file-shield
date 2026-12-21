"""python -m fileshield <command>   (each takes --db, default fileshield.db, kept outside the watched folder)

  baseline FOLDER                 record the folder as it is now (paths, sizes, times, SHA-256)
  check                           what's changed since the baseline
  watch [--interval 2]            watch the folder and alert on ransomware-like behavior
  backup FOLDER --to DIR          a separate, content-addressed backup (another drive is best)
  restore --from DIR [--apply]    the restore plan; --apply restores changed and missing files
  serve [--port 8766]             the dashboard, on this computer only
  lab make DIR | lab attack DIR   a safe practice folder, and a simulated attack on it
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import backup as bk
from . import lab
from .monitor import Monitor
from .server import serve
from .store import Store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fileshield", description="File integrity monitoring and ransomware-behavior detection.")
    ap.add_argument("--db", default="fileshield.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("folder")
    sub.add_parser("check")
    w = sub.add_parser("watch")
    w.add_argument("--interval", type=float, default=2.0)
    k = sub.add_parser("backup")
    k.add_argument("folder")
    k.add_argument("--to", required=True)
    r = sub.add_parser("restore")
    r.add_argument("--from", dest="src", required=True)
    r.add_argument("--folder")
    r.add_argument("--apply", action="store_true")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8766)
    lb = sub.add_parser("lab")
    lb.add_argument("action", choices=["make", "attack"])
    lb.add_argument("folder")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        if a.cmd == "lab":
            n = lab.make(Path(a.folder)) if a.action == "make" else lab.attack(Path(a.folder))
            print(f"Made {n} sample files in {a.folder}." if a.action == "make" else f"Scrambled and renamed {n} files in {a.folder}, and left a note.")
            return 0
        if a.cmd == "serve":
            serve(a.db, a.port)
            return 0
        if a.cmd == "backup":
            res = bk.backup(Path(a.folder), Path(a.to))
            print(f"Backed up {res['files']} files ({res['newObjects']} new) to {a.to}.")
            return 0
        store = Store(a.db)
        if a.cmd == "baseline":
            if Path(a.db).resolve().is_relative_to(Path(a.folder).resolve()):
                raise ValueError("Keep the database outside the watched folder: --db C:\\FileShield\\fileshield.db")
            m = Monitor(store, Path(a.folder))
            print(f"Baseline of {m.baseline()} files in {m.folder}.")
        elif a.cmd == "check":
            d = Monitor(store).drift()
            print(json.dumps(d, indent=2) if any(d.values()) else "Nothing has changed since the baseline.")
            return 1 if any(d.values()) else 0
        elif a.cmd == "watch":
            m = Monitor(store)
            print(f"Watching {m.folder} every {a.interval:g} seconds. Ctrl+C to stop.")
            m.watch(a.interval)
        elif a.cmd == "restore":
            folder = Path(a.folder or store.meta("folder") or ".")
            res = bk.restore(folder, Path(a.src), apply=a.apply)
            print(f"Backup from {res['backupFrom']}: {len(res['restore'])} files to restore, {res['unchanged']} unchanged.")
            for p in res["restore"][:30]:
                print(f"  restore  {p}")
            if res["notInBackup"]:
                print(f"{len(res['notInBackup'])} files weren't in the backup (look at them, and remove them yourself if they're the attacker's):")
                for p in res["notInBackup"][:30]:
                    print(f"  extra    {p}")
            if res["applied"]:
                print(f"Restored {len(res['restored'])} files; {len(res['failed'])} failed their hash check.")
            elif res["restore"]:
                print("Nothing was changed. Add --apply to restore these files.")
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
