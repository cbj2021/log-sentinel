# log-sentinel

A C++17 CLI that ingests structured log lines (JSON, syslog RFC3164, CEF),
evaluates configurable alert rules against them, writes alerts and clusters
back to SQLite, and renders an alert-timeline graph with the Graphviz C API.

## Components

| File | Role |
|------|------|
| `fixtures/schema.sql` | SQLite schema: sources, rules, log_lines, alerts, clusters |
| `src/parser.cpp` | Multi-format log parser (JSON/syslog/CEF + auto-detect) using jansson |
| `src/engine.cpp` | Rule evaluator: regex, eq, contains, gt, lt operators |
| `src/ingestor.cpp` | Per-line ingest loop, alert firing, time-window clustering |
| `src/db.cpp` | SQLite access layer with typed accessors |
| `src/graph.cpp` | Alert timeline graph via Graphviz C API (gvc/cgraph) |
| `src/main.cpp` | CLI: `init`, `ingest`, `report`, `graph` |
| `fixtures/gen_fixtures.py` | Fixture generator: seed SQL + JSON/syslog/CEF log files |
| `tests/unit_tests.cpp` | 37 unit tests: parser, engine, ingestor roundtrip |
| `tests/verify.sh` | 25-check end-to-end milestone harness |

## Dependencies

`g++` (C++17), `cmake`, `libsqlite3-dev`, `libssl-dev`, `libgraphviz-dev`, `libjansson-dev`

```bash
sudo apt-get install -y libsqlite3-dev libssl-dev libgraphviz-dev libjansson-dev cmake sqlite3 g++ pkg-config
```

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

## Usage

```bash
# 1. Initialise database
log-sentinel init --db sentinel.db --schema fixtures/schema.sql

# 2. Seed sources + rules (from fixture SQL or your own)
sqlite3 sentinel.db < fixtures/seed.sql

# 3. Ingest log files
log-sentinel ingest --db sentinel.db --source app      --file app.log
log-sentinel ingest --db sentinel.db --source syslog   --file /var/log/syslog
log-sentinel ingest --db sentinel.db --source firewall --file firewall.log

# pipe from stdin
tail -f app.log | log-sentinel ingest --db sentinel.db --source app --stdin

# 4. Report
log-sentinel report --db sentinel.db

# 5. Render graph
log-sentinel graph --db sentinel.db --out graph.svg --format svg
```

## Log formats

| Format | Detection |
|--------|-----------|
| `json` | Lines starting with `{` |
| `syslog` | RFC3164: `Mon DD HH:MM:SS host proc[pid]: msg` |
| `cef` | Lines starting with `CEF:` |
| `raw` | Fallback — full line stored as message |

## Rule operators

| Operator | Description |
|----------|-------------|
| `regex` | Case-insensitive ECMAScript regex against field or message |
| `eq` | Exact string equality |
| `contains` | Substring match |
| `gt` / `lt` | Numeric comparison |

## Graph

Nodes: sources (green cylinder) → rules (rectangle, severity-coloured) → clusters (diamond).
Critical = red `#ff6b6b`, warning = amber `#ffd166`, info = teal `#aed9e0`.
Critical edges rendered bold red.

## Verification

```bash
./build/unit_tests          # 37 unit tests
./tests/verify.sh           # 25 milestone checks
```
