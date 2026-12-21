"""A safe practice folder: `lab make` fills a new folder with ordinary sample files, and `lab attack` imitates
what ransomware does to them (random bytes, new .locked names, a note) so you can see FileShield catch it.
It only ever touches a folder it made itself (one with its marker file), and nothing leaves that folder."""
from __future__ import annotations

import os
import random
from pathlib import Path

MARKER = ".fileshield-lab"
WORDS = "parish budget minutes invoice letter report schedule photo notes recipe plan inventory roster agenda draft".split()


def make(folder: Path, files: int = 40) -> int:
    folder = Path(folder)
    if folder.exists() and any(folder.iterdir()) and not (folder / MARKER).exists():
        raise ValueError(f"{folder} isn't empty. The lab needs a new or empty folder.")
    (folder / "documents").mkdir(parents=True, exist_ok=True)
    (folder / "spreadsheets").mkdir(exist_ok=True)
    (folder / MARKER).write_text("FileShield practice folder. Safe to delete.\n", encoding="utf-8")
    rng = random.Random(7)
    for i in range(files):
        sub, ext = ("documents", ".txt") if i % 2 else ("spreadsheets", ".csv")
        text = "\n".join(" ".join(rng.choice(WORDS) for _ in range(12)) for _ in range(60))
        (folder / sub / f"{rng.choice(WORDS)}-{i:02d}{ext}").write_text(text, encoding="utf-8")
    return files


def attack(folder: Path, count: int = 25) -> int:
    folder = Path(folder)
    if not (folder / MARKER).exists():
        raise ValueError("That folder isn't a FileShield lab (no marker file). The simulation only runs in a folder `lab make` created.")
    targets = sorted(p for p in folder.rglob("*") if p.is_file() and p.name != MARKER and not p.name.endswith(".locked"))[:count]
    for p in targets:
        p.write_bytes(os.urandom(max(256, p.stat().st_size)))
        p.rename(p.with_name(p.name + ".locked"))
    (folder / "README_DECRYPT_FILES.txt").write_text("This is a FileShield simulation, not real ransomware. Restore with: python -m fileshield restore\n", encoding="utf-8")
    return len(targets)
