"""FileShield on a lab folder: baseline, drift, each behavior rule, quiet on ordinary work, backup and restore."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fileshield import backup as bk  # noqa: E402
from fileshield import detect, lab  # noqa: E402
from fileshield.monitor import Monitor  # noqa: E402
from fileshield.scan import diff, entropy, snapshot  # noqa: E402
from fileshield.store import Store  # noqa: E402


class FileShieldTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.lab = self.root / "lab"
        lab.make(self.lab)
        self.store = Store(str(self.root / "fs.db"))
        self.m = Monitor(self.store, self.lab)
        self.m.baseline()

    def tearDown(self):
        self.store.db.close()
        self.tmp.cleanup()

    def rules(self):
        return {a.rule for a in self.m.step()[1]}

    def test_entropy_tells_text_from_encrypted(self):
        self.assertLess(entropy(b"the parish budget minutes " * 200), 5)
        self.assertGreater(entropy(os.urandom(65536)), 7.9)

    def test_diff_pairs_renames_by_content(self):
        a = {"x.txt": {"sha256": "1", "size": 1, "mtime": 1, "entropy": 1}}
        self.assertEqual(diff(a, {"y.txt": a["x.txt"]})[0] | {"info": None}, {"kind": "renamed", "path": "y.txt", "old_path": "x.txt", "info": None})

    def test_ordinary_work_is_quiet(self):
        files = sorted(self.lab.rglob("*.txt"))
        files[0].write_text("an edited letter", encoding="utf-8")
        files[1].rename(files[1].with_name("renamed-letter.txt"))
        (self.lab / "documents" / "new-notes.txt").write_text("new notes", encoding="utf-8")
        changes, alerts = self.m.step()
        self.assertEqual(sorted(c["kind"] for c in changes), ["created", "modified", "renamed"])
        self.assertEqual(alerts, [])
        self.assertEqual(self.m.drift()["renamed"], ["documents/renamed-letter.txt"])

    def test_a_simulated_attack_trips_every_rule(self):
        lab.attack(self.lab)
        self.assertEqual(self.rules(), {"FS001", "FS002", "FS003", "FS004"})
        self.assertEqual(self.rules(), set(), "no repeat alerts within five minutes")
        self.assertEqual(len(self.store.q("SELECT * FROM alerts")), 4)
        renamed = self.store.q("SELECT * FROM events WHERE kind = 'renamed'")
        self.assertEqual(len(renamed), 25, "renamed and rewritten, with the entropy before and after")
        self.assertTrue(all(e["before_entropy"] < 6 and e["entropy"] > 7.5 for e in renamed))

    def test_mass_deletion(self):
        for p in sorted(self.lab.rglob("*.csv"))[:16]:
            p.unlink()
        self.assertEqual(self.rules(), {"FS005"})

    def test_rules_on_their_own(self):
        now = datetime.now(timezone.utc)
        at = now.isoformat()
        ev = lambda kind, path, **k: {"at": at, "kind": kind, "path": path, "old_path": k.get("old"), "entropy": k.get("e"), "before_entropy": k.get("b")}
        self.assertEqual([a.rule for a in detect.check([ev("created", "HOW_TO_DECRYPT.html")], [], now)], ["FS004"])
        self.assertEqual(detect.check([ev("modified", f"p{i}.jpg", e=7.9, b=7.8) for i in range(10)], [], now), [], "photos are random-looking already")
        self.assertEqual([a.rule for a in detect.check([ev("renamed", f"f{i}.docx.xyz1", old=f"f{i}.docx") for i in range(3)], [], now)], ["FS003"])
        old = (now - timedelta(minutes=5)).isoformat()
        self.assertEqual(detect.check([{**ev("deleted", f"f{i}"), "at": old} for i in range(30)], [], now), [], "outside the one-minute window")

    def test_lab_attack_only_in_a_lab(self):
        other = self.root / "real"
        other.mkdir()
        (other / "keep.txt").write_text("mine")
        with self.assertRaises(ValueError):
            lab.attack(other)
        with self.assertRaises(ValueError):
            lab.make(other)
        self.assertEqual((other / "keep.txt").read_text(), "mine")

    def test_backup_and_restore(self):
        with self.assertRaises(ValueError):
            bk.backup(self.lab, self.lab / "backup")
        dest = self.root / "backup"
        self.assertEqual(bk.backup(self.lab, dest)["files"], 41)
        before = snapshot(self.lab)
        lab.attack(self.lab)
        plan = bk.restore(self.lab, dest)
        self.assertEqual((plan["applied"], len(plan["restore"])), (False, 25))
        self.assertIn("README_DECRYPT_FILES.txt", plan["notInBackup"])
        done = bk.restore(self.lab, dest, apply=True)
        self.assertEqual((len(done["restored"]), done["failed"]), (25, []))
        after = snapshot(self.lab)
        self.assertTrue(all(after[p]["sha256"] == i["sha256"] for p, i in before.items()))
        self.assertTrue((self.lab / "README_DECRYPT_FILES.txt").exists(), "restore never deletes; it lists")
        self.assertEqual(bk.restore_plan(self.lab, dest)["restore"], [])


if __name__ == "__main__":
    unittest.main()
