"""Backups kept apart from the watched folder, and restoring from them.

The backup is content-addressed: each file's contents are stored once under its SHA-256, with a manifest of
which path had which contents. Restoring never deletes anything: it puts back files that are missing or changed,
checks each one's hash after copying, and lists the files that weren't there at backup time (encrypted copies,
ransom notes) for you to look at and remove yourself."""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .scan import snapshot


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def backup(folder: Path, dest: Path) -> dict:
    folder, dest = Path(folder), Path(dest)
    if _inside(dest, folder) or _inside(folder, dest):
        raise ValueError("Keep the backup outside the watched folder (ideally another drive), or ransomware reaches it too.")
    snap = snapshot(folder)
    objects = dest / "objects"
    copied = 0
    for rel, info in snap.items():
        target = objects / info["sha256"][:2] / info["sha256"]
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".part")
            shutil.copyfile(folder / rel, tmp)
            if hashlib.sha256(tmp.read_bytes()).hexdigest() != info["sha256"]:
                tmp.unlink()
                continue  # changed while copying; the next backup gets it
            tmp.replace(target)
            copied += 1
    manifest = {"folder": str(folder.resolve()), "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "files": {rel: {"sha256": i["sha256"], "size": i["size"]} for rel, i in snap.items()}}
    stamp = manifest["at"].replace(":", "-")
    (dest / "manifests").mkdir(parents=True, exist_ok=True)
    (dest / "manifests" / f"{stamp}.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return {"files": len(snap), "newObjects": copied, "manifest": f"{stamp}.json"}


def latest_manifest(dest: Path) -> dict:
    found = sorted((Path(dest) / "manifests").glob("*.json"))
    if not found:
        raise ValueError(f"No backup in {dest}. Make one with: python -m fileshield backup <folder> --to {dest}")
    return json.loads(found[-1].read_text(encoding="utf-8"))


def restore_plan(folder: Path, dest: Path) -> dict:
    m = latest_manifest(dest)
    now = snapshot(Path(folder))
    restore = [rel for rel, i in sorted(m["files"].items()) if now.get(rel, {}).get("sha256") != i["sha256"]]
    extra = sorted(p for p in now if p not in m["files"])
    return {"backupFrom": m["at"], "restore": restore, "notInBackup": extra, "unchanged": len(m["files"]) - len(restore)}


def restore(folder: Path, dest: Path, apply: bool = False) -> dict:
    plan = restore_plan(folder, dest)
    if not apply:
        return plan | {"applied": False}
    m = latest_manifest(dest)
    done, failed = [], []
    for rel in plan["restore"]:
        digest = m["files"][rel]["sha256"]
        src = Path(dest) / "objects" / digest[:2] / digest
        target = Path(folder) / rel
        if not _inside(target, Path(folder)):
            failed.append(rel)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".fileshield-restore")
        shutil.copyfile(src, tmp)
        if hashlib.sha256(tmp.read_bytes()).hexdigest() == digest:
            tmp.replace(target)
            done.append(rel)
        else:
            tmp.unlink()
            failed.append(rel)
    return plan | {"applied": True, "restored": done, "failed": failed}
