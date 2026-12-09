"""Tests for the schema freeze check: each refusal, and what stays allowed."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_migrations as cm  # noqa: E402


class SchemaFreezeTest(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.dir = os.path.join(self.root, "migration")
        os.mkdir(self.dir)
        self.lock_path = os.path.join(self.root, "migration.lock")
        self.write("V1__baseline.sql", "CREATE TABLE a (id int);\n")

    def tearDown(self):
        shutil.rmtree(self.root)

    def write(self, name, body):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as handle:
            handle.write(body)

    def lock(self, frozen=True, names=None):
        names = names if names is not None else cm.migrations(self.dir)
        lock = cm.Lock(frozen, [(cm.sha256(os.path.join(self.dir, n)), n) for n in names])
        with open(self.lock_path, "w", encoding="utf-8") as handle:
            handle.write(lock.render())
        return lock

    def run_check(self, *extra):
        return cm.main(["--lock", self.lock_path, "--dir", self.dir, *extra])

    def test_migrations_matching_a_frozen_lock_pass(self):
        lock = self.lock()
        self.assertEqual([], cm.problems(lock, self.dir))
        self.assertEqual(0, self.run_check())

    def test_an_edited_baseline_fails(self):
        lock = self.lock()
        self.write("V1__baseline.sql", "CREATE TABLE a (id bigint);\n")
        self.assertIn("edited after it was locked", " ".join(cm.problems(lock, self.dir)))
        self.assertEqual(1, self.run_check())

    def test_a_deleted_migration_fails(self):
        self.write("V2__add_b.sql", "CREATE TABLE b (id int);\n")
        lock = self.lock()
        os.remove(os.path.join(self.dir, "V2__add_b.sql"))
        self.assertIn("locked but deleted", " ".join(cm.problems(lock, self.dir)))

    def test_a_new_migration_must_be_locked(self):
        lock = self.lock()
        self.write("V2__add_b.sql", "CREATE TABLE b (id int);\n")
        self.assertIn("not in the lock", " ".join(cm.problems(lock, self.dir)))

    def test_appending_a_higher_version_is_allowed(self):
        base = self.lock()
        self.write("V2__add_b.sql", "CREATE TABLE b (id int);\n")
        lock = self.lock()
        self.assertEqual([], cm.problems(lock, self.dir, base))

    def test_a_version_below_a_locked_one_fails(self):
        self.write("V3__add_c.sql", "CREATE TABLE c (id int);\n")
        self.lock()
        self.write("V2__add_b.sql", "CREATE TABLE b (id int);\n")
        lock = self.lock(names=["V1__baseline.sql", "V3__add_c.sql", "V2__add_b.sql"])
        self.assertIn("is not above the version before it", " ".join(cm.problems(lock, self.dir)))

    def test_a_badly_named_migration_fails(self):
        lock = self.lock()
        self.write("V2_add_b.sql", "CREATE TABLE b (id int);\n")
        self.assertIn("not a versioned migration name", " ".join(cm.problems(lock, self.dir)))

    def test_a_changed_base_entry_fails_even_if_the_lock_matches_the_files(self):
        base = self.lock()
        self.write("V1__baseline.sql", "CREATE TABLE a (id bigint);\n")
        lock = self.lock()
        self.assertEqual(["lock: the base branch's entries changed; a locked line is never edited, "
                          "reordered or removed, only appended to"], cm.problems(lock, self.dir, base))

    def test_the_freeze_is_never_lifted(self):
        base = self.lock()
        lock = self.lock(frozen=False)
        self.assertIn("the freeze is never lifted", " ".join(cm.problems(lock, self.dir, base)))

    def test_the_freeze_pr_may_rewrite_an_unfrozen_base(self):
        base = self.lock(frozen=False)
        self.write("V1__baseline.sql", "CREATE TABLE a (id bigint);\n")
        lock = self.lock()
        self.assertEqual([], cm.problems(lock, self.dir, base))

    def test_before_the_freeze_problems_are_reported_but_pass(self):
        self.lock(frozen=False)
        self.write("V1__baseline.sql", "CREATE TABLE a (id bigint);\n")
        self.assertEqual(0, self.run_check())

    def test_write_rewrites_the_entries_and_keeps_the_flag(self):
        self.lock(frozen=False)
        self.write("V1__baseline.sql", "CREATE TABLE a (id bigint);\n")
        self.assertEqual(0, self.run_check("--write"))
        with open(self.lock_path, encoding="utf-8") as handle:
            lock, parse_problems = cm.Lock.parse(handle.read())
        self.assertEqual([], parse_problems)
        self.assertFalse(lock.frozen)
        self.assertEqual([], cm.problems(lock, self.dir))

    def test_a_lock_without_the_flag_is_malformed(self):
        _, parse_problems = cm.Lock.parse("%s  V1__baseline.sql\n" % ("0" * 64))
        self.assertIn("no 'frozen: true|false' line", " ".join(parse_problems))


if __name__ == "__main__":
    unittest.main()
