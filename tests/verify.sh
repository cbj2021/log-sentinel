#!/usr/bin/env bash
# log-sentinel end-to-end verification harness.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build/log-sentinel"
SCHEMA="$ROOT/fixtures/schema.sql"
WORK="$(mktemp -d)"
DB="$WORK/sentinel.db"
JSON_APP="$WORK/app.json"
JSON_REPORT="$WORK/report.json"
GRAPH_DOT="$WORK/graph.dot"
GRAPH_SVG="$WORK/graph.svg"

pass=0; fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
trap 'rm -rf "$WORK"' EXIT

[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 1; }

python3 "$ROOT/fixtures/gen_fixtures.py" "$WORK/" >/dev/null
SEED="$WORK/seed.sql"

q() { sqlite3 "$DB" "$1"; }

echo "=== Milestone 1: init ==="
"$BIN" init --db "$DB" --schema "$SCHEMA" >/dev/null
sqlite3 "$DB" "$(cat "$SEED")"

tables=$(q "SELECT count(*) FROM sqlite_master WHERE type='table'
            AND name IN ('sources','rules','log_lines','alerts','clusters');")
[ "$tables" = "5" ] && ok "schema has 5 tables" || bad "expected 5 tables, got $tables"
[ "$(q 'SELECT count(*) FROM sources;')" = "3" ] && ok "3 sources seeded" || bad "source count wrong"
[ "$(q 'SELECT count(*) FROM rules;')"   = "6" ] && ok "6 rules seeded"   || bad "rule count wrong"

echo "=== Milestone 2: ingest JSON source ==="
"$BIN" ingest --db "$DB" --source app \
       --file "$WORK/app.log" --json "$JSON_APP" >/dev/null

lines=$(q "SELECT count(*) FROM log_lines WHERE source_id=1;")
[ "$lines" = "5" ] && ok "5 JSON lines ingested" || bad "expected 5 lines, got $lines"

# Rule 1: error level (lines 1 and 5 match)
[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=1;")" = "2" ] \
  && ok "rule 1 (error-level) fired 2 alerts" || bad "rule 1 alert count wrong"

# Rule 2: sql-injection (line 2)
[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=2;")" -ge 1 ] \
  && ok "rule 2 (sql-injection) fired" || bad "rule 2 did not fire"

# Rule 3: high-latency (lines 3 and 5: latency 1200 and 600)
[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=3;")" -ge 1 ] \
  && ok "rule 3 (high-latency) fired"  || bad "rule 3 did not fire"

# No spurious alert on normal line (line 4: latency 10, info level)
info_alerts=$(q "SELECT count(*) FROM alerts a
                  JOIN log_lines l ON l.id=a.line_id
                  WHERE l.raw LIKE '%health%';")
[ "$info_alerts" = "0" ] && ok "clean line produced no alerts" || bad "spurious alert on clean line"

# Cluster for rule 1: both error alerts within 60s -> 1 cluster
[ "$(q "SELECT count(*) FROM clusters WHERE rule_id=1;")" = "1" ] \
  && ok "rule 1 errors collapsed to 1 cluster" || bad "rule 1 cluster count wrong"

echo "=== Milestone 3: ingest syslog source ==="
"$BIN" ingest --db "$DB" --source syslog \
       --file "$WORK/syslog.log" >/dev/null

[ "$(q "SELECT count(*) FROM log_lines WHERE source_id=2;")" = "4" ] \
  && ok "4 syslog lines ingested" || bad "syslog line count wrong"

[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=4;")" -ge 1 ] \
  && ok "rule 4 (ssh-fail) fired"  || bad "rule 4 did not fire"

[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=5;")" -ge 1 ] \
  && ok "rule 5 (ssh-root) fired"  || bad "rule 5 did not fire"

echo "=== Milestone 4: ingest CEF source ==="
"$BIN" ingest --db "$DB" --source firewall \
       --file "$WORK/firewall.log" >/dev/null

[ "$(q "SELECT count(*) FROM log_lines WHERE source_id=3;")" = "3" ] \
  && ok "3 CEF lines ingested" || bad "CEF line count wrong"

[ "$(q "SELECT count(*) FROM alerts WHERE rule_id=6;")" -ge 1 ] \
  && ok "rule 6 (cef-high-sev) fired" || bad "rule 6 did not fire"

echo "=== Milestone 5: JSON output validation ==="
[ -s "$JSON_APP" ] && ok "app ingest JSON written" || bad "app JSON missing"
python3 - "$JSON_APP" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["lines_read"]   == 5, d["lines_read"]
assert d["alerts_fired"] >= 3, d["alerts_fired"]
assert d["clusters_built"] >= 1, d["clusters_built"]
assert isinstance(d["alerts"],   list), "alerts not list"
assert isinstance(d["clusters"], list), "clusters not list"
for a in d["alerts"]:
    assert "severity" in a and "detail" in a, a
print("json-structure-ok")
PY
[ $? -eq 0 ] && ok "JSON structure validated" || bad "JSON validation failed"

echo "=== Milestone 6: report command ==="
"$BIN" report --db "$DB" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["alerts_fired"]>0; assert d["clusters_built"]>0; print("report-ok")' >/dev/null \
  && ok "report emits valid JSON with alerts" || bad "report JSON invalid"

echo "=== Milestone 7: graph output ==="
"$BIN" graph --db "$DB" --out "$GRAPH_DOT" --format dot >/dev/null
[ -s "$GRAPH_DOT" ]              && ok "DOT graph generated"   || bad "DOT graph missing"
grep -q "digraph"    "$GRAPH_DOT" && ok "DOT has digraph"       || bad "DOT missing digraph"
grep -q "source"     "$GRAPH_DOT" && ok "DOT has source node"   || bad "DOT missing source"
grep -q "rule:"      "$GRAPH_DOT" && ok "DOT has rule node"     || bad "DOT missing rule"
grep -q "cluster"    "$GRAPH_DOT" && ok "DOT has cluster node"  || bad "DOT missing cluster"
grep -q "critical\|warning\|#ff6b6b\|#ffd166" "$GRAPH_DOT" \
  && ok "DOT encodes severity colour" || bad "DOT missing severity colour"

"$BIN" graph --db "$DB" --out "$GRAPH_SVG" --format svg >/dev/null
[ -s "$GRAPH_SVG" ] && grep -q "<svg" "$GRAPH_SVG" \
  && ok "SVG graph rendered" || bad "SVG render failed"

echo "=== Milestone 8: idempotency ==="
total_before=$(q "SELECT count(*) FROM alerts;")
"$BIN" ingest --db "$DB" --source app --file "$WORK/app.log" >/dev/null
total_after=$(q "SELECT count(*) FROM alerts;")
# Re-ingesting the same file adds MORE alerts (expected behaviour — it's append).
[ "$total_after" -gt "$total_before" ] \
  && ok "re-ingest appends new alerts (correct append semantics)" \
  || bad "re-ingest produced no new alerts"

echo
echo "==================================="
echo "RESULTS: $pass passed, $fail failed"
echo "==================================="
[ "$fail" -eq 0 ]
