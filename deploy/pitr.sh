#!/usr/bin/env bash
# Point-in-time recovery for the production compose's Postgres (docs/operations.md, "Backups and restore").
# Postgres archives every finished WAL segment into the pgbackup volume (compose.prod.yml); this script takes base
# backups into the same volume and restores from them.
#
#   ./pitr.sh backup                  a base backup (daily, from cron)
#   ./pitr.sh list                    the base backups and the archived WAL
#   ./pitr.sh restore <time>|latest   stop teisync, restore Postgres to that moment (e.g. '2026-12-23 09:15:00+00'),
#                                     give the database a new epoch, start teisync
#   ./pitr.sh prune <keep>            keep the newest <keep> base backups and the WAL they need
#
# Run it from anywhere on the machine; it works on deploy/compose.prod.yml beside it. A backup on the machine it
# protects is not a backup: copy the pgbackup volume off it as well (docs/operations.md).
set -euo pipefail
cd "$(dirname "$0")"

compose=(docker compose -f compose.prod.yml)
b=/var/lib/postgresql/backup

psql() { "${compose[@]}" exec -T -u postgres postgres psql -U teisync -d teisync -v ON_ERROR_STOP=1 -Atq "$@"; }
# A one-off container with the postgres service's volumes, as root.
in_volumes() { "${compose[@]}" run --rm --no-deps -T --entrypoint sh postgres -euc "$@"; }

backup() {
  local partial="$b/base/.partial-$$" name
  # Tar format, compressed, with the WAL it needs streamed alongside (pg_wal.tar.gz): each one restores on its own.
  "${compose[@]}" exec -T -u postgres postgres pg_basebackup -U teisync -D "$partial" -Ft -z -c fast
  # Named for when it finished: a restore can reach any moment after that, and none before.
  name="$(date -u +%Y%m%dT%H%M%SZ)"
  "${compose[@]}" exec -T -u postgres postgres mv "$partial" "$b/base/$name"
  echo "base backup $name"
}

list() {
  in_volumes 'cd "$1"; echo "base backups:"; ls base; echo "archived WAL: $(ls wal | wc -l) files, $(ls wal | head -1) to $(ls wal | tail -1)"' \
    sh "$b"
}

restore() {
  local target="${1:?usage: pitr.sh restore <time>|latest}" cut base seg start
  start="$(date +%s)"
  cut=99999999T999999Z
  if [[ $target != latest ]]; then
    cut="$(date -u -d "$target" +%Y%m%dT%H%M%SZ)"
  fi
  # The newest base backup that finished before the target.
  base="$(in_volumes 'ls "$1/base"' sh "$b" | sort | awk -v cut="$cut" '$0 < cut' | tail -1)"
  [[ -n $base ]] || { echo "no base backup from before $target" >&2; exit 1; }
  echo "restoring to $target from base backup $base"

  "${compose[@]}" stop teisync
  # While Postgres still runs, the WAL segment in progress goes to the archive too, so the target can be the last
  # moment before the stop. If the archive doesn't take it, nothing has changed yet: teisync starts again and the
  # restore stops here (PITR_FORCE=1 restores anyway, from what the archive has).
  if seg="$(psql -c 'SELECT pg_walfile_name(pg_switch_wal())' 2>/dev/null)"; then
    local archived=
    for _ in $(seq 60); do
      if [[ "$(psql -c "SELECT coalesce(last_archived_wal >= '$seg', false) FROM pg_stat_archiver")" == t ]]; then
        archived=1
        break
      fi
      sleep 1
    done
    if [[ -z $archived && -z ${PITR_FORCE:-} ]]; then
      psql -c 'SELECT last_archived_wal, last_failed_wal, last_failed_time FROM pg_stat_archiver' >&2
      "${compose[@]}" up -d teisync
      echo "WAL segment $seg didn't reach the archive in 60 s (above: the archiver's state); nothing was restored" >&2
      exit 1
    fi
  else
    echo "Postgres isn't answering: restoring from what the archive has" >&2
  fi
  "${compose[@]}" stop postgres

  # The data it replaces goes to pre-restore/<time> in the backup volume: delete it once the restore is good.
  in_volumes '
    b=$1 base=$2 target=$3 d=$PGDATA
    aside="$b/pre-restore/$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir -p "$aside"
    for f in "$d"/* "$d"/.[!.]*; do if [ -e "$f" ]; then mv "$f" "$aside/"; fi; done
    tar xzf "$b/base/$base/base.tar.gz" -C "$d"
    tar xzf "$b/base/$base/pg_wal.tar.gz" -C "$d/pg_wal"
    {
      echo "restore_command = '"'"'cp $b/wal/%f \"%p\"'"'"'"
      [ "$target" = latest ] || echo "recovery_target_time = '"'"'$target'"'"'"
      echo "recovery_target_action = '"'"'promote'"'"'"
    } >> "$d/postgresql.auto.conf"
    touch "$d/recovery.signal"
    chown -R postgres:postgres "$d"
    chmod 700 "$d"
    echo "the replaced data is in $aside"
  ' sh "$b" "$base" "$target"

  "${compose[@]}" up -d postgres
  # Replays the archive up to the target, then promotes: the database takes writes again on a new timeline.
  local promoted=
  for _ in $(seq 600); do
    if [[ "$(psql -c 'SELECT pg_is_in_recovery()' 2>/dev/null)" == f ]]; then promoted=1; break; fi
    sleep 1
  done
  if [[ -z $promoted ]]; then
    "${compose[@]}" logs --tail 50 postgres >&2
    echo "Postgres didn't finish recovering in 10 minutes (above: its log)" >&2
    exit 1
  fi
  psql -c 'ALTER SYSTEM RESET restore_command' -c 'ALTER SYSTEM RESET recovery_target_time' \
    -c 'ALTER SYSTEM RESET recovery_target_action' -c 'SELECT pg_reload_conf()' > /dev/null
  # A new epoch: the server makes one at start when there is none, so devices can tell this database from the one
  # they last saw.
  psql -c "DELETE FROM meta WHERE key = 'backend_epoch'"
  "${compose[@]}" up -d --wait teisync
  echo "restored to $target from base backup $base in $(( $(date +%s) - start )) s"
}

prune() {
  local keep="${1:?usage: pitr.sh prune <keep>}"
  [[ $keep =~ ^[1-9][0-9]*$ ]] || { echo "keep at least one base backup" >&2; exit 1; }
  # The oldest base backup kept names the first WAL segment it needs (its backup_label); older segments go.
  in_volumes '
    b=$1 keep=$2
    n=$(ls "$b/base" | wc -l)
    [ "$n" -gt "$keep" ] || { echo "$n base backups, nothing to prune"; exit 0; }
    oldest=$(ls "$b/base" | sort | tail -n "$keep" | head -1)
    first=$(tar xzf "$b/base/$oldest/base.tar.gz" -O backup_label | sed -n "s/^START WAL LOCATION: .*(file \([0-9A-F]*\))$/\1/p")
    [ -n "$first" ] || { echo "no START WAL LOCATION in $oldest" >&2; exit 1; }
    for old in $(ls "$b/base" | sort | head -n $((n - keep))); do rm -rf "${b:?}/base/$old"; echo "removed base backup $old"; done
    rm -rf "$b"/base/.partial-*   # left by a base backup that failed
    pg_archivecleanup "$b/wal" "$first"
    echo "kept WAL from $first"
  ' sh "$b" "$keep"
}

case "${1:-}" in
  backup) backup ;;
  list) list ;;
  restore) restore "${2:-}" ;;
  prune) prune "${2:-}" ;;
  *) sed -n '2,13p' "$0" >&2; exit 2 ;;
esac
