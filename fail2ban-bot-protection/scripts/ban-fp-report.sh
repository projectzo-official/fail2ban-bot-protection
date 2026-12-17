#!/usr/bin/env bash
# ban-fp-report.sh: list IPs banned by fail2ban that also show signs of being a real person.
#
# Reads the fail2ban log for "Ban <ip>" lines since a cut-off time, then makes one pass over the
# web server access logs (plain or .gz, combined log format) and reports every banned IP that:
#   - arrived with ad-click parameters (utm_*, fbclid, gclid, gbraid, wbraid, msclkid), or
#   - requested a path that only signed-in users reach (--human-paths), or
#   - loaded at least --min-pages pages successfully (default 3).
# Read-only: it never unbans anything.
#
# Usage:
#   ban-fp-report.sh [--since "YYYY-MM-DD HH:MM"] [--f2b-log FILE] [--human-paths REGEX]
#                    [--min-pages N] ACCESS_LOG [ACCESS_LOG ...]
#   ban-fp-report.sh --help | --version
#
# Exit status: 0 = no banned IP looks human, 1 = at least one does, 2 = usage or input error.
#
# Example:
#   sudo ./ban-fp-report.sh --since "$(date -d '-1 day' '+%F %R')" \
#        --human-paths '^/(account|dashboard|checkout)' /var/log/nginx/access.log*

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Projectzo

set -euo pipefail

VERSION=1.0.1
AWK="${AWK:-awk}"   # override to test other implementations: AWK=mawk, AWK=gawk
SINCE="$(date -d '-1 day' '+%Y-%m-%d %H:%M' 2>/dev/null || date -v-1d '+%Y-%m-%d %H:%M')"
F2B_LOG=/var/log/fail2ban.log
HUMAN_PATHS='^/(account|dashboard|checkout|thank-you)'
MIN_PAGES=3
AD_RE='[?&](utm_[a-z]+|fbclid|gclid|gbraid|wbraid|msclkid)='
ASSET_RE='[.](css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|txt|xml|json)$'

usage() {
  # Print the header comment: line 2 up to the first line that is not a comment.
  "$AWK" 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
  exit "${1:-0}"
}
die() { echo "ban-fp-report: $*" >&2; exit 2; }
need_arg() { { [ $# -ge 2 ] && [ -n "$2" ]; } || die "option $1 needs a value"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --since)        need_arg "$@"; SINCE="$2"; shift 2 ;;
    --f2b-log)      need_arg "$@"; F2B_LOG="$2"; shift 2 ;;
    --human-paths)  need_arg "$@"; HUMAN_PATHS="$2"; shift 2 ;;
    --min-pages)    need_arg "$@"; MIN_PAGES="$2"; shift 2 ;;
    -h|--help)      usage 0 ;;
    --version)      echo "ban-fp-report $VERSION"; exit 0 ;;
    --)             shift; break ;;
    -*)             echo "ban-fp-report: unknown option: $1" >&2; usage 2 ;;
    *)              break ;;
  esac
done

[ $# -ge 1 ] || { echo "ban-fp-report: give at least one access log" >&2; usage 2; }
case "$SINCE" in
  [0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]\ [0-2][0-9]:[0-5][0-9]) ;;
  *) die "--since must look like \"YYYY-MM-DD HH:MM\", got \"$SINCE\"" ;;
esac
case "$MIN_PAGES" in
  ''|*[!0-9]*) die "--min-pages must be a whole number, got \"$MIN_PAGES\"" ;;
esac
[ -r "$F2B_LOG" ] || die "cannot read fail2ban log $F2B_LOG (run as root, or pass --f2b-log)"
for f in "$@"; do
  [ -r "$f" ] || die "cannot read access log $f"
done

BANS="$(mktemp)"
trap 'rm -f "$BANS"' EXIT

# 1) Bans since the cut-off. Line format:
#    "YYYY-MM-DD HH:MM:SS,mmm fail2ban.actions [pid]: NOTICE [jail] Ban 192.0.2.1"
#    "Restore Ban" lines (bans re-applied after a restart) are not new bans and are skipped.
#    Rotated logs (fail2ban.log.1, fail2ban.log.2.gz) are read too.
set +e
# shellcheck disable=SC2016  # $1, $2 belong to awk, not the shell
gzip -dcf "$F2B_LOG"* 2>/dev/null | "$AWK" -v since="$SINCE" '
  {
    ts = $1 " " substr($2, 1, 5)
    if (ts < since) next
    if (match($0, /\[[^]]+\] Ban [^ ]+$/)) {
      s = substr($0, RSTART + 1, RLENGTH - 1)      # "jail] Ban ip"
      split(s, p, /\] Ban /)
      print p[2], p[1], $1, substr($2, 1, 8)       # ip jail date time
    }
  }' | sort -u -k1,1 > "$BANS"
rc=("${PIPESTATUS[@]}")
set -e
{ [ "${rc[1]}" -eq 0 ] && [ "${rc[2]}" -eq 0 ]; } || die "could not parse $F2B_LOG"

if [ ! -s "$BANS" ]; then
  echo "No bans since $SINCE."
  exit 0
fi

# 2) One pass over the access logs: score each banned IP.
#    Regexes go through the environment, because awk -v rewrites their backslashes.
set +e
# shellcheck disable=SC2016  # $1, $2 belong to awk, not the shell
gzip -dcf "$@" | BANS="$BANS" AD_RE="$AD_RE" HUMAN_PATHS="$HUMAN_PATHS" ASSET_RE="$ASSET_RE" \
                 MIN_PAGES="$MIN_PAGES" "$AWK" '
  BEGIN {
    bans = ENVIRON["BANS"]; adre = ENVIRON["AD_RE"]; hp = ENVIRON["HUMAN_PATHS"]
    assetre = ENVIRON["ASSET_RE"]; minp = ENVIRON["MIN_PAGES"] + 0
    while ((getline line < bans) > 0) {
      split(line, b, " "); jail[b[1]] = b[2]; when[b[1]] = b[3] " " b[4]
    }
    close(bans)
  }
  ($1 in jail) {
    ip = $1
    split($0, q, "\"")                  # q[2] = request, q[3] = " status bytes ", q[6] = user agent
    split(q[2], r, " "); url = r[2]
    split(q[3], st, " "); status = st[1] + 0
    total[ip]++
    if (url ~ adre) ads[ip]++
    path = url; sub(/\?.*/, "", path)
    if (path ~ hp) app[ip]++
    if (status >= 200 && status < 400 && path !~ assetre) pages[ip]++
    if (!(ip in ua)) ua[ip] = substr(q[6], 1, 80)
  }
  END {
    n = 0
    for (ip in total) {
      if (ads[ip] + 0 > 0 || app[ip] + 0 > 0 || pages[ip] + 0 >= minp) {
        if (n++ == 0) printf "%-19s %-22s %-39s %4s %4s %5s  %s\n", "BANNED AT", "JAIL", "IP", "ADS", "APP", "PAGES", "FIRST USER AGENT"
        printf "%-19s %-22s %-39s %4d %4d %5d  %s\n", when[ip], jail[ip], ip, ads[ip], app[ip], pages[ip], ua[ip]
      }
    }
    if (n == 0) { print "No banned IP shows a human signal."; exit 0 }
    printf "\n%d banned IP(s) look like real people. Check the rule that banned them before unbanning.\n", n
    exit 1
  }'
rc=("${PIPESTATUS[@]}")
set -e
[ "${rc[0]}" -eq 0 ] || die "could not read the access logs"
exit "${rc[1]}"
