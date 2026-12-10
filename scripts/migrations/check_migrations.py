#!/usr/bin/env python3
"""Schema freeze check (W-61, EXIT-CRITERIA EC-13).

After the freeze, a migration that has landed is never edited, reordered or
deleted, and every schema change is a new, higher-versioned V<n> migration.
src/main/resources/db/migration.lock records each migration's SHA-256 in
version order, under a `frozen:` flag.

Until the lock says `frozen: true` the check only reports. Once frozen it
fails on: an edited or deleted migration, a migration the lock does not
record, a version at or below the highest one already locked, a name that is
not V<n>__<description>.sql, and, given the base branch's lock, any change to
it other than appending entries (including unfreezing).

  check_migrations.py [--lock FILE] [--dir DIR] [--base-lock FILE]
  check_migrations.py --write [--lock FILE] [--dir DIR]   (rewrite the entries; the freeze PR only)
"""

import argparse
import hashlib
import os
import re
import sys

LOCK = "src/main/resources/db/migration.lock"
MIGRATIONS = "src/main/resources/db/migration"
NAME = re.compile(r"^V([1-9][0-9]*)__[a-z0-9_]+\.sql$")
HEADER = ("# Schema freeze lock (W-61). One line per migration, in version order:\n"
          "#   <sha256>  <file>\n"
          "# After the freeze a line is never changed or removed; a new migration appends one.\n")


class Lock:
    def __init__(self, frozen, entries):
        self.frozen = frozen
        self.entries = entries  # [(sha256, file)] in lock order

    @staticmethod
    def parse(text):
        frozen, entries, problems = None, [], []
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("frozen:"):
                value = line.split(":", 1)[1].strip()
                if value not in ("true", "false"):
                    problems.append("lock line %d: frozen must be true or false, not %r" % (number, value))
                frozen = value == "true"
                continue
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                problems.append("lock line %d: expected '<sha256>  <file>', got %r" % (number, line))
                continue
            entries.append((parts[0], parts[1]))
        if frozen is None:
            problems.append("lock: no 'frozen: true|false' line")
        return Lock(bool(frozen), entries), problems

    def render(self):
        body = "".join("%s  %s\n" % entry for entry in self.entries)
        return HEADER + "frozen: %s\n" % ("true" if self.frozen else "false") + body


def version(name):
    match = NAME.match(name)
    return int(match.group(1)) if match else None


def sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def migrations(directory):
    return sorted((n for n in os.listdir(directory) if not n.startswith(".")),
                  key=lambda n: (version(n) is None, version(n) or 0, n))


def problems(lock, directory, base=None):
    found = []
    files = migrations(directory)
    for name in files:
        if version(name) is None:
            found.append("%s: not a versioned migration name (V<n>__<description>.sql)" % name)
    locked = {}
    highest = 0
    for digest, name in lock.entries:
        if name in locked:
            found.append("%s: locked twice" % name)
        locked[name] = digest
        v = version(name)
        if v is None:
            found.append("%s: locked under a name that is not V<n>__<description>.sql" % name)
        elif v <= highest:
            found.append("%s: version %d is not above the version before it (%d); "
                         "a new migration takes the next version" % (name, v, highest))
        else:
            highest = v
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            found.append("%s: locked but deleted; a landed migration is never removed" % name)
        elif sha256(path) != digest:
            found.append("%s: edited after it was locked (sha256 %s, locked %s); "
                         "change the schema in a new migration instead" % (name, sha256(path), digest))
    for name in files:
        if version(name) is not None and name not in locked:
            found.append("%s: not in the lock; append '%s  %s'" % (name, sha256(os.path.join(directory, name)), name))
    # Before the freeze the base lock is only a report, and the freeze PR rewrites
    # its entries (--write); from the freeze on, a locked line is immutable.
    if base is not None and base.frozen:
        if not lock.frozen:
            found.append("lock: the base branch is frozen; the freeze is never lifted")
        if lock.entries[:len(base.entries)] != base.entries:
            found.append("lock: the base branch's entries changed; a locked line is never edited, "
                         "reordered or removed, only appended to")
    return found


def main(argv):
    parser = argparse.ArgumentParser(description="Enforce the schema freeze.")
    parser.add_argument("--lock", default=LOCK)
    parser.add_argument("--dir", default=MIGRATIONS)
    parser.add_argument("--base-lock", help="the base branch's lock, to require append-only changes")
    parser.add_argument("--write", action="store_true", help="rewrite the entries from the migrations")
    args = parser.parse_args(argv)

    with open(args.lock, encoding="utf-8") as handle:
        lock, found = Lock.parse(handle.read())
    if args.write:
        lock.entries = [(sha256(os.path.join(args.dir, n)), n) for n in migrations(args.dir)]
        with open(args.lock, "w", encoding="utf-8") as handle:
            handle.write(lock.render())
        print("schema freeze: wrote %d entries to %s (frozen: %s)" % (len(lock.entries), args.lock, lock.frozen))
        return 0
    base = None
    if args.base_lock:
        with open(args.base_lock, encoding="utf-8") as handle:
            base, base_problems = Lock.parse(handle.read())
        found += ["base " + p for p in base_problems]
    found += problems(lock, args.dir, base)
    mode = "enforced" if lock.frozen else "report only, not frozen yet"
    for problem in found:
        print("schema freeze (%s): %s" % (mode, problem))
    if not found:
        print("schema freeze (%s): %d migrations match the lock" % (mode, len(lock.entries)))
    return 1 if found and lock.frozen else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
