#!/usr/bin/env bash
# Stops the xlate demo. Pass --purge to delete the scratch directory too.
set -uo pipefail
work="${TMPDIR:-/tmp}/xlate-demo"
quiet=0; purge=0
for a in "$@"; do
  case "$a" in --quiet) quiet=1 ;; --purge) purge=1 ;; esac
done
# The program a process runs, by its full path: from /proc, or from ps on macOS.
program() { readlink "/proc/$1/exe" 2>/dev/null || ps -o comm= -p "$1" 2>/dev/null; }
real="$(cd "$work" 2>/dev/null && pwd -P)"
for n in xlate upstream; do
  f="$work/$n.pid"
  if [ -f "$f" ]; then
    pid="$(cat "$f" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      # After a reboot the number in an old file can be anybody's.
      case "$(program "$pid")" in
        "$work/$n"|"$real/$n"|"$real/$n (deleted)")
          kill "$pid" 2>/dev/null && { [ "$quiet" = 1 ] || echo "stopped $n (pid $pid)"; } ;;
        *) echo "pid $pid is not the demo's $n any more, left running" ;;
      esac
    fi
    rm -f "$f"
  fi
done
if [ "$purge" = 1 ]; then
  rm -rf "$work"
  [ "$quiet" = 1 ] || echo "removed $work"
fi
