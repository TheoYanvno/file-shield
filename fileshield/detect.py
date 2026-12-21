"""The behavior rules. Ransomware has a recognizable shape: many files changed in a short time, contents that
suddenly look random (encrypted), new extensions like .locked, and a note telling you how to pay. Each rule
looks at the changes of the last minute and says why it fired."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

WINDOW = timedelta(seconds=60)
QUIET = timedelta(minutes=5)  # the same rule doesn't fire again for five minutes
BURST, MASS_DELETE, ENCRYPTED, NEW_EXTENSIONS = 20, 15, 5, 3
RANSOM_EXTENSIONS = {".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".crypto", ".lock", ".wncry", ".wnry", ".locky", ".cerber",
                     ".zepto", ".odin", ".pay", ".ransom", ".cryptolocker", ".kraken", ".darkness", ".nochance", ".id", ".r5a", ".aes", ".rsa"}
NOTE = re.compile(r"(readme|read_?me|how_?to|recover|restore|decrypt|instruction|help).*(decrypt|files|recover|restore|ransom|instructions?)|"
                  r"(decrypt|ransom).*\.(txt|html?|hta|url)$|^_?readme\.txt$|^!+.*read.*me", re.I)
# Formats that are compressed already, so high randomness is normal for them.
COMPRESSED = {".zip", ".gz", ".7z", ".rar", ".xz", ".bz2", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp3", ".mp4", ".mkv", ".mov", ".avi",
              ".docx", ".xlsx", ".pptx", ".pdf", ".odt", ".ods", ".jar", ".apk", ".msi", ".cab", ".heic", ".m4a", ".aac", ".ogg", ".flac"}


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    detail: str
    paths: list[str]


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    return "." + name.rsplit(".", 1)[-1] if "." in name else ""


def _parse(at: str) -> datetime:
    t = datetime.fromisoformat(at)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def check(events: list[dict], recent_alerts: list[dict], now: datetime | None = None) -> list[Alert]:
    """Alerts for the last minute of events (dicts with at, kind, path, old_path, entropy and before_entropy)."""
    now = now or datetime.now(timezone.utc)
    ev = [e for e in events if now - _parse(e["at"]) <= WINDOW]
    quiet = {a["rule"] for a in recent_alerts if now - _parse(a["at"]) <= QUIET}
    out: list[Alert] = []

    def fire(rule, severity, title, detail, paths):
        if rule not in quiet:
            out.append(Alert(rule, severity, title, detail, sorted(set(paths))[:50]))

    changed = [e for e in ev if e["kind"] in ("modified", "deleted", "renamed")]
    if len(changed) >= BURST:
        fire("FS001", "high", "Burst of file changes", f"{len(changed)} files were changed, renamed or deleted in the last minute.", [e["path"] for e in changed])
    deleted = [e for e in ev if e["kind"] == "deleted"]
    if len(deleted) >= MASS_DELETE:
        fire("FS005", "high", "Many files deleted", f"{len(deleted)} files were deleted in the last minute.", [e["path"] for e in deleted])
    scrambled = [e for e in ev if e["kind"] in ("modified", "created", "renamed") and (e.get("entropy") or 0) >= 7.5
                 and _ext(e["path"]) not in COMPRESSED and (e.get("before_entropy") is None or e["before_entropy"] < 6.5)]
    if len(scrambled) >= ENCRYPTED:
        fire("FS002", "critical", "Files rewritten with random-looking contents",
             f"{len(scrambled)} files now look encrypted (entropy above 7.5 bits per byte) where they didn't before.", [e["path"] for e in scrambled])
    exts = [e for e in ev if e["kind"] in ("renamed", "created") and (_ext(e["path"]) in RANSOM_EXTENSIONS
            or (e["kind"] == "renamed" and e.get("old_path") and e["path"].lower().startswith(e["old_path"].lower() + ".")))]
    if len(exts) >= NEW_EXTENSIONS:
        fire("FS003", "critical", "Files renamed to ransomware-style extensions",
             f"{len(exts)} files got extensions like {', '.join(sorted({_ext(e['path']) for e in exts})[:4])}.", [e["path"] for e in exts])
    notes = [e for e in ev if e["kind"] == "created" and NOTE.search(e["path"].rsplit("/", 1)[-1])]
    if notes:
        fire("FS004", "critical", "Ransom note created", f"A file named like a ransom note appeared: {notes[0]['path']}.", [e["path"] for e in notes])
    return out


WHAT_TO_DO = ("Disconnect this computer from the network (Wi-Fi off, cable out) now, but leave it on. Don't pay. "
              "Don't restore yet: first find and stop what's changing the files. Then restore from the separate backup "
              "(python -m fileshield restore --from <backup> to see the plan, add --apply to run it).")
