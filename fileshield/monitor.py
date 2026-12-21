"""Baselining a folder and watching it. Every few seconds the folder is read again (only files whose size or
time changed are hashed again), the changes are recorded as events, and the behavior rules look at the last
minute of events. Polling works the same on Windows, macOS and Linux and can't miss a change between readings."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import detect
from .scan import diff, snapshot
from .store import Store, iso


class Monitor:
    def __init__(self, store: Store, folder: Path | None = None):
        self.store = store
        saved = store.meta("folder")
        self.folder = Path(folder or saved or ".").resolve()
        if folder and saved and Path(saved) != self.folder:
            raise ValueError(f"This database watches {saved}. Use another --db for {self.folder}.")

    def _rows(self, table: str) -> dict[str, dict]:
        return {r["path"]: r for r in self.store.q(f"SELECT * FROM {table}")}

    def baseline(self) -> int:
        """The folder as it is now becomes the known-good state."""
        snap = snapshot(self.folder)
        rows = [(p, i["size"], i["mtime"], i["sha256"], i["entropy"]) for p, i in snap.items()]
        self.store.run("DELETE FROM baseline")
        self.store.run("DELETE FROM files")
        self.store.many("INSERT INTO baseline VALUES (?, ?, ?, ?, ?)", rows)
        self.store.many("INSERT INTO files VALUES (?, ?, ?, ?, ?, ?)", [r + (iso(),) for r in rows])
        self.store.set_meta("folder", str(self.folder))
        self.store.set_meta("baselined", iso())
        self.store.event("baseline", ".", info={"size": len(rows)})
        return len(rows)

    def drift(self) -> dict:
        """What's different from the baseline right now."""
        base = self._rows("baseline")
        if not base and self.store.meta("baselined") is None:
            raise ValueError("No baseline yet: python -m fileshield baseline <folder>")
        changes = diff(base, snapshot(self.folder, base))
        return {k: [c["path"] for c in changes if c["kind"] == k] for k in ("created", "modified", "deleted", "renamed")}

    def step(self, now: datetime | None = None) -> tuple[list[dict], list[detect.Alert]]:
        """One reading: record the changes since the last one, and raise any alerts."""
        before = self._rows("files")
        after = snapshot(self.folder, before)
        changes = diff(before, after)
        for c in changes:
            self.store.event(c["kind"], c["path"], c.get("old_path"), c["info"], c.get("before"))
        if changes:
            self.store.run("DELETE FROM files")
            self.store.many("INSERT INTO files VALUES (?, ?, ?, ?, ?, ?)", [(p, i["size"], i["mtime"], i["sha256"], i["entropy"], iso()) for p, i in after.items()])
        self.store.set_meta("lastCheck", iso())
        since = ((now or datetime.now(timezone.utc)) - timedelta(minutes=6)).isoformat(timespec="seconds")
        alerts = detect.check(self.store.q("SELECT * FROM events WHERE at >= ?", since), self.store.q("SELECT * FROM alerts WHERE at >= ?", since), now)
        for a in alerts:
            self.store.alert(a.rule, a.severity, a.title, a.detail, a.paths)
        return changes, alerts

    def watch(self, interval: float = 2.0, on_alert=None) -> None:
        if self.store.meta("baselined") is None:
            self.baseline()
        while True:
            changes, alerts = self.step()
            for c in changes:
                print(f"{iso()}  {c['kind']:<8} {c['path']}" + (f"  (was {c['old_path']})" if c.get("old_path") else ""), flush=True)
            for a in alerts:
                print(f"\n🚨 [{a.severity.upper()}] {a.title}: {a.detail}\n   {detect.WHAT_TO_DO}\n", flush=True)
                if on_alert:
                    on_alert(a)
            time.sleep(interval)

    def status(self) -> dict:
        return {"folder": str(self.folder), "baselined": self.store.meta("baselined"), "lastCheck": self.store.meta("lastCheck"),
                "files": self.store.q("SELECT COUNT(*) AS n FROM files")[0]["n"], "baselineFiles": self.store.q("SELECT COUNT(*) AS n FROM baseline")[0]["n"],
                "alerts": [dict(a, paths=json.loads(a["paths"])) for a in self.store.q("SELECT * FROM alerts ORDER BY id DESC LIMIT 100")],
                "events": self.store.q("SELECT * FROM events ORDER BY id DESC LIMIT 300"), "whatToDo": detect.WHAT_TO_DO}
