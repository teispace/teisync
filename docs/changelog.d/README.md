# Design changelog entries

The changelog of [the design](../design.md) is one file per entry here, so pull requests never edit the same
lines: each adds its own file and touches no shared table.

**Name:** `YYYY-MM-DD-<slug>.md`, the date the change lands and a slug from its subject or issue, in lowercase
letters, digits and dashes: `2026-12-23-history-172.md`.

**Content:** two lines, the table's two cells, each on one line (Markdown is fine; write a `|` as `\|`):

```text
change: §6.2: what changed in the design
why: the reason, with its issue (#172)
```

**Order:** the table lists entries by file name, so by date, then on one day by slug. The entries moved here from
the old table in `design.md` carry a two-digit sequence after the date (`2026-12-05-03-…`) that keeps their order;
add one to a new entry only if it must sort before or after another of the same day.

**Check and render:** `python3 scripts/changelog.py check` (CI runs it) and `python3 scripts/changelog.py render`,
which prints the table. No rendered copy is committed: the docs site (#209) is to render the table into the
design's Changelog section, at its `<!-- teisync:changelog -->` marker, when it builds.
