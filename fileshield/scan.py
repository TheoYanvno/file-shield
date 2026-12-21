"""Reading a folder: each file's size, modified time, SHA-256 and how random its contents look (Shannon entropy,
0 to 8 bits per byte; encrypted data is close to 8). Then comparing two readings into created, modified,
deleted and renamed (a file that vanished and reappeared elsewhere with the same SHA-256)."""
from __future__ import annotations

import hashlib
import math
import os
from collections import Counter
from pathlib import Path

SAMPLE = 64 * 1024  # entropy is measured on the first 64 KB: enough to tell encrypted from ordinary files


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def read_file(path: Path) -> dict | None:
    try:
        st = path.stat()
        h = hashlib.sha256()
        first = b""
        with open(path, "rb") as f:
            while chunk := f.read(1024 * 1024):
                if len(first) < SAMPLE:
                    first += chunk[: SAMPLE - len(first)]
                h.update(chunk)
        return {"size": st.st_size, "mtime": st.st_mtime, "sha256": h.hexdigest(), "entropy": round(entropy(first), 3)}
    except (OSError, PermissionError):
        return None  # in use or gone: read it next time


def snapshot(root: Path, previous: dict[str, dict] | None = None, skip: set[str] | None = None) -> dict[str, dict]:
    """{relative path: info} for every file under root. A file whose size and modified time haven't changed
    keeps its previous hash, so watching a large folder stays cheap."""
    previous = previous or {}
    skip = skip or set()
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            try:
                st = p.stat()
            except OSError:
                continue
            old = previous.get(rel)
            if old and old["size"] == st.st_size and old["mtime"] == st.st_mtime:
                out[rel] = old
                continue
            info = read_file(p)
            if info:
                out[rel] = info
    return out


def diff(before: dict[str, dict], after: dict[str, dict]) -> list[dict]:
    """The changes from one reading to the next, renames paired up by content."""
    gone = {p: i for p, i in before.items() if p not in after}
    new = {p: i for p, i in after.items() if p not in before}
    changes = []
    by_hash: dict[str, list[str]] = {}
    for p, i in gone.items():
        by_hash.setdefault(i["sha256"], []).append(p)
    for p, i in sorted(new.items()):
        olds = by_hash.get(i["sha256"])
        if olds:
            old = olds.pop(0)
            gone.pop(old)
            changes.append({"kind": "renamed", "path": p, "old_path": old, "info": i})
        else:
            # A new name that is an old name plus an extension (report.docx → report.docx.locked) is the same
            # file renamed and rewritten, the way ransomware does it.
            stem = next((g for g in gone if p.lower().startswith(g.lower() + ".") and "/" not in p[len(g):]), None)
            if stem:
                changes.append({"kind": "renamed", "path": p, "old_path": stem, "info": i, "before": gone.pop(stem)})
            else:
                changes.append({"kind": "created", "path": p, "info": i})
    for p in sorted(gone):
        changes.append({"kind": "deleted", "path": p, "info": before[p]})
    for p in sorted(set(before) & set(after)):
        if before[p]["sha256"] != after[p]["sha256"]:
            changes.append({"kind": "modified", "path": p, "info": after[p], "before": before[p]})
    return changes
