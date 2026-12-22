#!/usr/bin/env bash
# End-to-end test: runs the real service as root and scans ONLY loopback
# (127.0.0.0/29), in raw and connect modes. Used by CI; safe to run locally.
set -euo pipefail

BIN="${BIN:-/tmp/ashunter}"
ROOT="$(mktemp -d)"
export ASHUNTER_DATA="$ROOT/data" ASHUNTER_DB="$ROOT/db/ashunter.db" ASHUNTER_SOCK="$ROOT/ashunter.sock" ASHUNTER_LOG="$ROOT/ashunter.log"
AS="AS64500"
DIR="$ASHUNTER_DATA/$AS"

a() { echo "+ ashunter $*"; "$BIN" "$@"; }
fail() { echo "FAIL: $*"; echo "--- service log"; cat "$ASHUNTER_LOG" || true; exit 1; }
cleanup() { kill "$HTTP_PID" 2>/dev/null || true; pkill -f "$BIN daemon" 2>/dev/null || true; }
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

python3 -m http.server 8080 --bind 127.0.0.2 >/dev/null 2>&1 &
HTTP_PID=$!
sleep 1

# The first command must start the service on its own.
a version
a status
a as add "$AS" e2e test || true
a use "$AS"
a prefix add "$AS" 127.0.0.0/29 127.0.0.0/30
a prefix list "$AS"
a set ports 8080,22 >/dev/null
a setg ports 8080,22
a setg rate 500
a setg wait 1s
a setg egress direct
a show options

# --- direct scan (raw sockets) ---
a scan "$AS"
a stats "$AS"
a results "$AS"
grep -qx 127.0.0.2 "$DIR/127.0.0.0_29/127.0.0.0_30/alives.txt" || fail "127.0.0.2 missing from the /30 folder"
grep -q 127.0.0.2 "$DIR/127.0.0.0_29/alives.txt" && fail "127.0.0.2 duplicated in the /29 folder"
[ "$(find "$DIR" -name alives.txt -exec cat {} + | sort | uniq -d | wc -l)" -eq 0 ] || fail "duplicated IPs across alives.txt"
[ "$(find "$DIR" -name alives.txt -exec cat {} + | wc -l)" -eq 8 ] || fail "expected the 8 loopback IPs alive"
grep -qE '"open": \[[0-9, ]*8080' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" || fail "metadata.json lacks the open port"
grep -qE '"ttl": [0-9]+' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" || fail "metadata.json lacks the TTL"
grep -q '"confidence"' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" && fail "metadata.json still has confidence"
[ "$(find "$DIR" -name alives.txt -empty | wc -l)" -eq 0 ] || fail "empty alives.txt files"
grep -q '"first_seen"' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" || fail "metadata.json lacks first_seen"
ls "$DIR/_history"/*/snapshot.txt >/dev/null || fail "no history snapshot"
grep -q '+127.0.0.2' "$DIR/changes.log" || fail "changes.log lacks the first appearance"

# --- second scan: nothing changed ---
a setg egress direct
a scan "$AS"
a diff "$AS"
a jobs

# --- again with the options of scan #1, then its results back in the folders ---
a setg ports 9
OUT=$(a scan "#1")
echo "$OUT"
echo "$OUT" | grep -q "ports 8080,22" || fail "scan #1 did not reuse the ports of scan #1"
grep -q '"run_id": 3' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" || fail "scan #3 did not write the folders"
a alives "#1"
grep -q '"run_id": 1' "$DIR/127.0.0.0_29/127.0.0.0_30/metadata.json" || fail "alives #1 did not write the results of scan #1"
[ "$(find "$DIR" -name alives.txt -exec cat {} + | wc -l)" -eq 8 ] || fail "alives #1: expected the 8 loopback IPs"
a setg ports 8080,22

# --- schedules ---
a schedule add 30 2 '*' '*' 1-5 "$AS"
a schedule add @every 6h "$AS"
a schedule list
a auto off
a status

# --- full case deletion ---
a as del "$AS" -y
[ ! -e "$DIR" ] || fail "AS folder still present after 'as del'"
a as list
echo "E2E OK"
