#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Projectzo
#
# Test suite for fail2ban-bot-protection.
#   - ban-fp-report.sh: behaviour on synthetic fail2ban and nginx logs (documentation IP ranges only)
#   - shellcheck on every shell script            (skipped if shellcheck is not installed)
#   - nginx -t on examples/nginx-human-signal.conf (skipped if nginx is not installed)
#   - fail2ban-regex on examples/filter.d          (skipped if fail2ban-regex is not installed)
#
# Usage: tests/run-tests.sh            (set AWK=mawk or AWK=gawk to test another awk)
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SKILL="$ROOT/fail2ban-bot-protection"
REPORT="$SKILL/scripts/ban-fp-report.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0 FAIL=0 SKIP=0
ok()   { PASS=$((PASS + 1)); echo "ok    $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/      /'; }
skip() { SKIP=$((SKIP + 1)); echo "skip  $1"; }

# run NAME EXPECTED_EXIT [ARGS...]: runs the report, keeps stdout+stderr in $OUT
run() {
  local name="$1" want="$2"; shift 2
  OUT="$("$REPORT" "$@" 2>&1)"; local got=$?
  if [ "$got" -eq "$want" ]; then ok "$name (exit $got)"; else bad "$name: exit $got, expected $want" "$OUT"; fi
}
has()     { case "$OUT" in *"$2"*) ok "$1" ;; *) bad "$1: output lacks \"$2\"" "$OUT" ;; esac; }
has_not() { case "$OUT" in *"$2"*) bad "$1: output must not contain \"$2\"" "$OUT" ;; *) ok "$1" ;; esac; }

echo "== fixtures (awk: ${AWK:-awk})"
F2B="$TMP/fail2ban.log"
cat > "$F2B" <<'EOF'
2026-01-09 08:00:00,001 fail2ban.actions        [812]: NOTICE  [web-fingerprint] Ban 192.0.2.50
2026-01-10 09:00:00,001 fail2ban.filter         [812]: INFO    [web-fingerprint] Found 203.0.113.7
2026-01-10 11:33:07,123 fail2ban.actions        [812]: NOTICE  [web-fingerprint] Ban 203.0.113.7
2026-01-10 11:40:00,456 fail2ban.actions        [812]: NOTICE  [web-impossible-paths] Ban 198.51.100.20
2026-01-10 12:05:00,789 fail2ban.actions        [812]: NOTICE  [web-declared-tools] Ban 2001:db8::1
2026-01-10 12:10:00,000 fail2ban.actions        [812]: NOTICE  [web-fingerprint] Ban 198.51.100.30
2026-01-10 12:30:00,000 fail2ban.actions        [812]: NOTICE  [web-fingerprint] Restore Ban 192.0.2.60
EOF
# Older rotated fail2ban log, compressed: one more ban inside the window.
printf '%s\n' '2026-01-10 10:00:00,000 fail2ban.actions        [811]: NOTICE  [web-fingerprint] Ban 192.0.2.77' \
  | gzip -c > "$F2B.2.gz"

UA_PHONE='Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36'
L() { printf '%s - - [10/Jan/2026:%s +0000] "%s HTTP/2.0" %s 512 "-" "%s"\n' "$1" "$2" "$3" "$4" "$5"; }
{
  # 203.0.113.7: arrived from an ad (2 ad-tagged requests, one in the rotated log below)
  L 203.0.113.7  11:33:06 "GET /pricing?utm_source=social&utm_medium=paid" 200 "$UA_PHONE"
  L 203.0.113.7  11:33:07 "GET /assets/site.css"                           200 "$UA_PHONE"
  # 198.51.100.20: scanner, only impossible paths -> must NOT be reported
  L 198.51.100.20 11:39:58 "GET /.env"         404 "curl/8.5.0"
  L 198.51.100.20 11:39:59 "GET /.git/config"  404 "curl/8.5.0"
  # 2001:db8::1: reached a signed-in area
  L 2001:db8::1   12:04:00 "GET /dashboard"     200 "$UA_PHONE"
  # 198.51.100.30: three normal pages, no other signal
  L 198.51.100.30 12:09:00 "GET /"              200 "$UA_PHONE"
  L 198.51.100.30 12:09:10 "GET /features"      200 "$UA_PHONE"
  L 198.51.100.30 12:09:20 "GET /about"         200 "$UA_PHONE"
  L 198.51.100.30 12:09:21 "GET /logo.png"      200 "$UA_PHONE"
  # 192.0.2.50: banned BEFORE the window, ad visitor -> must NOT be reported
  L 192.0.2.50    08:00:00 "GET /?gclid=abc"    200 "$UA_PHONE"
  # 192.0.2.60: "Restore Ban" is not a new ban -> must NOT be reported
  L 192.0.2.60    12:29:00 "GET /?fbclid=abc"   200 "$UA_PHONE"
  # 203.0.113.99: human signals but never banned -> must NOT be reported
  L 203.0.113.99  12:00:00 "GET /dashboard"     200 "$UA_PHONE"
} > "$TMP/access.log"
L 203.0.113.7 11:30:00 "GET /?fbclid=xyz" 200 "$UA_PHONE" | gzip -c > "$TMP/access.log.2.gz"

echo "== ban-fp-report.sh"
SINCE='2026-01-10 00:00'
run "reports human-looking bans" 1 --since "$SINCE" --f2b-log "$F2B" "$TMP/access.log" "$TMP/access.log.2.gz"
has     "ad-click visitor reported"            "203.0.113.7"
has     "signed-in IPv6 visitor reported"      "2001:db8::1"
has     "multi-page visitor reported"          "198.51.100.30"
has     "jail name shown"                      "web-declared-tools"
has     "summary line"                         "3 banned IP(s) look like real people"
has_not "scanner not reported"                 "198.51.100.20"
has_not "ban before window not reported"       "192.0.2.50"
has_not "Restore Ban not treated as a ban"     "192.0.2.60"
has_not "unbanned visitor not reported"        "203.0.113.99"
has_not "rotated ban without traffic ignored"  "192.0.2.77"
case "$(printf '%s\n' "$OUT" | grep '203.0.113.7')" in
  *" 2    0     2 "*) ok "counts include the rotated .gz access log" ;;
  *) bad "counts include the rotated .gz access log" "$OUT" ;;
esac

run "--min-pages raises the page threshold" 1 --since "$SINCE" --f2b-log "$F2B" --min-pages 5 "$TMP/access.log"
has_not "multi-page visitor dropped at --min-pages 5" "198.51.100.30"

run "--human-paths is configurable" 1 --since "$SINCE" --f2b-log "$F2B" --human-paths '^/nothing$' --min-pages 99 "$TMP/access.log"
has_not "dashboard no longer counts as signed-in area" "2001:db8::1"

run "no bans in window" 0 --since '2026-02-01 00:00' --f2b-log "$F2B" "$TMP/access.log"
has "no-bans message" "No bans since 2026-02-01 00:00."

printf '%s\n' '2026-01-10 11:40:00,456 fail2ban.actions [812]: NOTICE  [web-impossible-paths] Ban 198.51.100.20' > "$TMP/bot-only.log"
run "only bots banned" 0 --since "$SINCE" --f2b-log "$TMP/bot-only.log" "$TMP/access.log"
has "all-clear message" "No banned IP shows a human signal."

run "missing fail2ban log"  2 --since "$SINCE" --f2b-log "$TMP/none.log" "$TMP/access.log"
has "explains missing log" "cannot read fail2ban log"
run "missing access log"    2 --since "$SINCE" --f2b-log "$F2B" "$TMP/none-access.log"
run "malformed --since"     2 --since "yesterday" --f2b-log "$F2B" "$TMP/access.log"
run "non-numeric --min-pages" 2 --min-pages abc --f2b-log "$F2B" "$TMP/access.log"
run "option without value"  2 --since
run "unknown option"        2 --bogus "$TMP/access.log"
run "no access log given"   2 --f2b-log "$F2B"
run "--help"                0 --help
has "help shows usage" "Usage:"
run "--version"             0 --version
has "version string" "ban-fp-report 1."

echo "== shellcheck"
if command -v shellcheck >/dev/null 2>&1; then
  if OUT="$(shellcheck -x "$REPORT" "$ROOT/tests/run-tests.sh" 2>&1)"; then ok "shellcheck clean"; else bad "shellcheck" "$OUT"; fi
else
  skip "shellcheck not installed"
fi

echo "== nginx example"
if command -v nginx >/dev/null 2>&1; then
  # High port: nginx -t binds listen sockets on Linux, and CI runs without root.
  sed -e "s#/var/log/nginx/#$TMP/#g" -e "s#listen 80;#listen 127.0.0.1:18080;#" \
      "$SKILL/examples/nginx-human-signal.conf" > "$TMP/example.conf"
  cat > "$TMP/nginx.conf" <<EOF
pid $TMP/nginx.pid;
error_log $TMP/error.log;
events {}
http {
    client_body_temp_path $TMP; proxy_temp_path $TMP; fastcgi_temp_path $TMP;
    uwsgi_temp_path $TMP; scgi_temp_path $TMP;
    include $TMP/example.conf;
}
EOF
  if OUT="$(nginx -t -q -e "$TMP/error.log" -p "$TMP" -c "$TMP/nginx.conf" 2>&1)"; then
    ok "nginx -t accepts the example"
  else
    bad "nginx -t rejects the example" "$OUT"
  fi
else
  skip "nginx not installed"
fi

echo "== fail2ban filter"
if command -v fail2ban-regex >/dev/null 2>&1; then
  printf '%s\n' '192.0.2.10 [10/Jan/2026:11:33:07 +0000] "GET /.env HTTP/1.1" 404 "curl/8.5.0"' \
                '2001:db8::5 [10/Jan/2026:11:33:08 +0000] "GET /.git/config HTTP/1.1" 404 ""' > "$TMP/jail.log"
  OUT="$(fail2ban-regex "$TMP/jail.log" "$SKILL/examples/filter.d/web-jail-line.conf" 2>&1)"
  case "$OUT" in
    *"Lines: 2 lines, 0 ignored, 2 matched, 0 missed"*) ok "filter matches IPv4 and IPv6 jail lines" ;;
    *) bad "filter matches IPv4 and IPv6 jail lines" "$OUT" ;;
  esac
else
  skip "fail2ban-regex not installed"
fi

echo
echo "passed $PASS, failed $FAIL, skipped $SKIP"
[ "$FAIL" -eq 0 ]
