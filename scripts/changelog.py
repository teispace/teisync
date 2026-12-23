#!/usr/bin/env python3
"""The design changelog: one file per entry in docs/changelog.d/, rendered into a table.

    python3 scripts/changelog.py check     # every entry parses; CI runs it
    python3 scripts/changelog.py render    # the table, as Markdown, on stdout

Standard library only. An entry is `docs/changelog.d/YYYY-MM-DD-<slug>.md` holding two lines:

    change: §6.2: what changed in the design
    why: the reason, with its issue (#172)

The date is the file name's. The table lists the entries in file-name order: by date, then on one day by the rest
of the name (the entries moved from design.md carry a two-digit sequence after the date that keeps their order).
docs/changelog.d/README.md says the same for authors. `render` (or `render()`, imported) is the table
for the docs site (#209) to put at the `<!-- teisync:changelog -->` marker in docs/design.md; nothing renders into a
committed file, so a pull request only ever adds its own entry and never edits a line another one edits.
"""

from __future__ import annotations

import datetime
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIR = os.path.join("docs", "changelog.d")
DESIGN = os.path.join("docs", "design.md")
MARKER = "<!-- teisync:changelog -->"

NAME = re.compile(r"^(\d{4}-\d{2}-\d{2})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
FIELDS = ("change", "why")
# A `|` ends a table cell unless it is escaped.
BARE_PIPE = re.compile(r"(?<!\\)\|")


class Entry:
    """One row of the table."""

    def __init__(self, name: str, date: str, change: str, why: str):
        self.name = name
        self.date = date
        self.change = change
        self.why = why


def parse(name: str, text: str) -> tuple[Entry | None, list[str]]:
    """An entry from its file name and text, or the reasons it isn't one."""
    errors = []
    m = NAME.match(name)
    if not m:
        return None, [f"{name}: the name must be YYYY-MM-DD-<slug>.md, the slug lowercase letters, digits and dashes"]
    date = m.group(1)
    try:
        datetime.date.fromisoformat(date)
    except ValueError:
        errors.append(f"{name}: {date} is not a date")
    lines = [line for line in text.splitlines() if line.strip()]
    values = {}
    for line in lines:
        key, sep, value = line.partition(":")
        if not sep or key not in FIELDS:
            errors.append(f"{name}: {line[:60]!r} is not a `change:` or `why:` line")
            continue
        if key in values:
            errors.append(f"{name}: `{key}:` appears twice")
        value = value.strip()
        if not value:
            errors.append(f"{name}: `{key}:` is empty")
        if BARE_PIPE.search(value):
            errors.append(f"{name}: `{key}:` holds a bare `|`; write `\\|`, or it splits the table cell")
        values[key] = value
    for key in FIELDS:
        if key not in values:
            errors.append(f"{name}: no `{key}:` line")
    if [line.partition(":")[0] for line in lines] != list(FIELDS) and not errors:
        errors.append(f"{name}: `change:` comes first, then `why:`")
    if not text.endswith("\n"):
        errors.append(f"{name}: no newline at the end")
    if errors:
        return None, errors
    return Entry(name, date, values["change"], values["why"]), []


def load(root: str = ROOT) -> tuple[list[Entry], list[str]]:
    """Every entry in file-name order, and every error found on the way."""
    entries, errors = [], []
    directory = os.path.join(root, DIR)
    names = sorted(n for n in os.listdir(directory) if n != "README.md")
    for name in names:
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            errors.append(f"{name}: not a file")
            continue
        with open(path, encoding="utf-8") as f:
            entry, errs = parse(name, f.read())
        errors += errs
        if entry:
            entries.append(entry)
    seen: dict[str, str] = {}
    for e in entries:
        key = e.date + " " + e.change
        if key in seen:
            errors.append(f"{e.name}: the same entry as {seen[key]}")
        seen[key] = e.name
    return entries, errors


def table(entries: list[Entry]) -> str:
    """The Markdown table, newest last."""
    rows = ["| Date | Change | Why |", "|---|---|---|"]
    rows += [f"| {e.date} | {e.change} | {e.why} |" for e in entries]
    return "\n".join(rows) + "\n"


def render(root: str = ROOT) -> str:
    """The table, for the docs site; an error names every bad entry."""
    entries, errors = load(root)
    if errors:
        raise ValueError("\n".join(errors))
    return table(entries)


def design_errors(root: str = ROOT) -> list[str]:
    """docs/design.md keeps the marker and no rows: entries live in their own files."""
    with open(os.path.join(root, DESIGN), encoding="utf-8") as f:
        text = f.read()
    _, heading, section = text.partition("\n## Changelog\n")
    if not heading:
        return [f"{DESIGN}: no `## Changelog` section"]
    errors = []
    if MARKER not in section:
        errors.append(f"{DESIGN}: the changelog section lost its `{MARKER}` marker")
    if re.search(r"^\|\s*\d{4}-\d{2}-\d{2}\s*\|", section, re.M):
        errors.append(
            f"{DESIGN}: the changelog section has a table row; move it to a new file in {DIR}/ (see its README.md)"
        )
    return errors


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) == 2 else ""
    if command == "check":
        entries, errors = load()
        errors += design_errors()
        for e in errors:
            print(e, file=sys.stderr)
        if errors:
            return 1
        print(f"{len(entries)} changelog entries")
        return 0
    if command == "render":
        try:
            sys.stdout.write(render())
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        return 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
