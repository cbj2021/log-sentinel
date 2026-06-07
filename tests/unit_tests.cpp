#include "parser.hpp"
#include "engine.hpp"
#include "db.hpp"
#include "ingestor.hpp"

#include <cassert>
#include <cstdio>
#include <sstream>
#include <cstring>

using namespace sentinel;

static int pass_count = 0, fail_count = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { std::printf("FAIL: %s\n", msg); fail_count++; } \
    else         { std::printf("ok:   %s\n", msg); pass_count++; } \
} while(0)

// ── Parser tests ──────────────────────────────────────────────────────────────

static void test_json_parser() {
    auto p = parse_line(R"({"level":"error","message":"oops","latency":600})", "json");
    CHECK(p.format == "json",          "json format detected");
    CHECK(p.level  == "error",         "json level parsed");
    CHECK(p.message == "oops",         "json message parsed");
    CHECK(p.fields.count("latency"),   "json numeric field present");
    CHECK(p.fields["latency"] == "600","json numeric field value");
    CHECK(!p.as_json.empty(),          "json as_json non-empty");
}

static void test_json_timestamp() {
    auto p = parse_line(R"({"timestamp":"2023-11-14T22:13:20Z","msg":"hi"})", "json");
    CHECK(p.ts.has_value(), "json timestamp parsed");
    CHECK(*p.ts > 0,        "json timestamp positive");
}

static void test_syslog_parser() {
    auto p = parse_line(
        "Nov 14 22:13:20 host sshd[1234]: Failed password for bob from 10.0.0.1",
        "syslog");
    CHECK(p.format == "syslog",              "syslog format");
    CHECK(p.fields["host"] == "host",        "syslog host");
    CHECK(p.fields["process"] == "sshd",     "syslog process");
    CHECK(p.fields["pid"] == "1234",         "syslog pid");
    CHECK(p.message.find("Failed") != std::string::npos, "syslog message");
}

static void test_cef_parser() {
    auto p = parse_line(
        "CEF:0|Acme|FW|1.0|100|Port Scan|9|src=1.2.3.4 dst=5.6.7.8",
        "cef");
    CHECK(p.format == "cef",                  "cef format");
    CHECK(p.fields["device_vendor"] == "Acme","cef vendor");
    CHECK(p.fields["severity"] == "9",        "cef severity");
    CHECK(p.fields["src"] == "1.2.3.4",       "cef ext src");
}

static void test_autodetect() {
    auto j = parse_line(R"({"x":1})", "auto");
    CHECK(j.format == "json", "autodetect json");
    auto c = parse_line("CEF:0|V|P|1|1|N|5|", "auto");
    CHECK(c.format == "cef",  "autodetect cef");
}

static void test_raw_fallback() {
    auto p = parse_line("this is just plain text", "json");
    CHECK(p.format == "raw", "raw fallback on bad json");
    CHECK(p.message == "this is just plain text", "raw message preserved");
}

// ── Engine tests ──────────────────────────────────────────────────────────────

static void test_engine_regex() {
    Rule r{1,"r",std::nullopt,"critical",std::nullopt,"regex","Failed password",""};
    auto p = parse_line("Nov 14 22:00:00 h sshd[1]: Failed password for bob", "syslog");
    CHECK(evaluate_rule(r, p), "regex matches");
    auto p2 = parse_line("Nov 14 22:00:00 h sshd[1]: Accepted publickey for alice", "syslog");
    CHECK(!evaluate_rule(r, p2), "regex no-match");
}

static void test_engine_eq() {
    Rule r{1,"r",std::nullopt,"critical","level","eq","error",""};
    auto p = parse_line(R"({"level":"error","message":"x"})", "json");
    CHECK(evaluate_rule(r, p), "eq matches");
    auto p2 = parse_line(R"({"level":"info","message":"x"})", "json");
    CHECK(!evaluate_rule(r, p2), "eq no-match");
}

static void test_engine_gt() {
    Rule r{1,"r",std::nullopt,"warning","latency","gt","500",""};
    auto p = parse_line(R"({"message":"x","latency":600})", "json");
    CHECK(evaluate_rule(r, p), "gt matches");
    auto p2 = parse_line(R"({"message":"x","latency":100})", "json");
    CHECK(!evaluate_rule(r, p2), "gt no-match");
}

static void test_engine_contains() {
    Rule r{1,"r",std::nullopt,"warning",std::nullopt,"contains","root",""};
    auto p = parse_line("Nov 14 22:00:00 h sshd[1]: session opened for root", "syslog");
    CHECK(evaluate_rule(r, p), "contains matches");
}

static void test_engine_missing_field() {
    Rule r{1,"r",std::nullopt,"warning","latency","gt","500",""};
    auto p = parse_line(R"({"message":"no latency here"})", "json");
    CHECK(!evaluate_rule(r, p), "missing field -> no match");
}

// ── Ingestor + DB integration test ───────────────────────────────────────────

static void test_ingest_roundtrip() {
    // Use an in-memory DB.
    Db db(":memory:");
    db.exec_file("fixtures/schema.sql");
    db.exec("INSERT INTO sources(id,name,format) VALUES (1,'test','json');");
    db.exec("INSERT INTO rules(id,name,source_id,severity,field,operator,value,description)"
            " VALUES (1,'err',1,'critical','level','eq','error','');");

    auto src = db.source_by_name("test");
    assert(src);

    std::istringstream in(
        R"({"level":"error","message":"boom"})" "\n"
        R"({"level":"info","message":"ok"})"    "\n"
        R"({"level":"error","message":"again"})" "\n");

    auto stats = ingest(db, in, *src, 1700000000, 120);
    CHECK(stats.lines_read   == 3, "ingest: 3 lines read");
    CHECK(stats.lines_stored == 3, "ingest: 3 lines stored");
    CHECK(stats.alerts_fired == 2, "ingest: 2 alerts fired");
    CHECK(db.alert_count()   == 2, "db: 2 alerts in table");
    // Both error alerts within 120s -> 1 cluster.
    CHECK(stats.clusters_built == 1, "ingest: 1 cluster built");
    CHECK(db.cluster_count() == 1,   "db: 1 cluster in table");
}

static void test_severity_rank() {
    CHECK(severity_rank("info")     < severity_rank("warning"),  "info < warning");
    CHECK(severity_rank("warning")  < severity_rank("critical"), "warning < critical");
}

int main() {
    test_json_parser();
    test_json_timestamp();
    test_syslog_parser();
    test_cef_parser();
    test_autodetect();
    test_raw_fallback();
    test_engine_regex();
    test_engine_eq();
    test_engine_gt();
    test_engine_contains();
    test_engine_missing_field();
    test_ingest_roundtrip();
    test_severity_rank();

    std::printf("\n");
    if (fail_count == 0)
        std::printf("ALL %d UNIT TESTS PASSED\n", pass_count);
    else
        std::printf("%d passed, %d FAILED\n", pass_count, fail_count);
    return fail_count == 0 ? 0 : 1;
}
