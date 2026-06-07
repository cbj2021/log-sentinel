#include "db.hpp"
#include <sqlite3.h>
#include <stdexcept>
#include <fstream>
#include <sstream>

namespace sentinel {

static void chk(int rc, sqlite3* db, const char* ctx) {
    if (rc != SQLITE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW)
        throw std::runtime_error(std::string(ctx) + ": " + sqlite3_errmsg(db));
}

Db::Db(const std::string& path) {
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
        std::string m = sqlite3_errmsg(db_); sqlite3_close(db_);
        throw std::runtime_error("open db: " + m);
    }
    sqlite3_exec(db_, "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;",
                 nullptr, nullptr, nullptr);
}
Db::~Db() { if (db_) sqlite3_close(db_); }

void Db::exec(const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string m = err ? err : "?"; sqlite3_free(err);
        throw std::runtime_error("exec: " + m);
    }
}
void Db::exec_file(const std::string& p) {
    std::ifstream f(p); if (!f) throw std::runtime_error("cannot read: " + p);
    std::stringstream ss; ss << f.rdbuf(); exec(ss.str());
}

template<typename F>
static void query(sqlite3* db, const std::string& sql, F&& cb) {
    sqlite3_stmt* st = nullptr;
    chk(sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr), db, "prepare");
    while (sqlite3_step(st) == SQLITE_ROW) cb(st);
    sqlite3_finalize(st);
}
static std::string cs(sqlite3_stmt* st, int i) {
    const char* t = (const char*)sqlite3_column_text(st, i); return t ? t : "";
}
static std::optional<std::string> ocs(sqlite3_stmt* st, int i) {
    if (sqlite3_column_type(st, i) == SQLITE_NULL) return std::nullopt;
    return cs(st, i);
}
static std::optional<int64_t> oi64(sqlite3_stmt* st, int i) {
    if (sqlite3_column_type(st, i) == SQLITE_NULL) return std::nullopt;
    return sqlite3_column_int64(st, i);
}

std::vector<Source> Db::sources() {
    std::vector<Source> v;
    query(db_, "SELECT id,name,format,path FROM sources ORDER BY id",
          [&](sqlite3_stmt* st){ v.push_back({sqlite3_column_int64(st,0),
              cs(st,1), cs(st,2), ocs(st,3)}); });
    return v;
}
std::optional<Source> Db::source_by_name(const std::string& name) {
    std::optional<Source> out;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT id,name,format,path FROM sources WHERE name=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW)
        out = Source{sqlite3_column_int64(st,0), cs(st,1), cs(st,2), ocs(st,3)};
    sqlite3_finalize(st);
    return out;
}
std::vector<Rule> Db::rules() {
    std::vector<Rule> v;
    query(db_, "SELECT id,name,source_id,severity,field,operator,value,description"
               " FROM rules ORDER BY id",
          [&](sqlite3_stmt* st){ v.push_back({sqlite3_column_int64(st,0),
              cs(st,1), oi64(st,2), cs(st,3), ocs(st,4),
              cs(st,5), cs(st,6), cs(st,7)}); });
    return v;
}
std::vector<Rule> Db::rules_for_source(int64_t sid) {
    std::vector<Rule> v;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT id,name,source_id,severity,field,operator,value,description"
        " FROM rules WHERE source_id IS NULL OR source_id=? ORDER BY id",
        -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, sid);
    while (sqlite3_step(st) == SQLITE_ROW)
        v.push_back({sqlite3_column_int64(st,0), cs(st,1), oi64(st,2),
                     cs(st,3), ocs(st,4), cs(st,5), cs(st,6), cs(st,7)});
    sqlite3_finalize(st);
    return v;
}

int64_t Db::insert_line(const LogLine& l) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO log_lines(source_id,ingested_at,ts,raw,parsed_json)"
        " VALUES(?,?,?,?,?)", -1, &st, nullptr);
    if (l.source_id) sqlite3_bind_int64(st,1,*l.source_id); else sqlite3_bind_null(st,1);
    sqlite3_bind_int64(st,2,l.ingested_at);
    if (l.ts) sqlite3_bind_int64(st,3,*l.ts); else sqlite3_bind_null(st,3);
    sqlite3_bind_text(st,4,l.raw.c_str(),-1,SQLITE_TRANSIENT);
    if (l.parsed_json) sqlite3_bind_text(st,5,l.parsed_json->c_str(),-1,SQLITE_TRANSIENT);
    else sqlite3_bind_null(st,5);
    int rc = sqlite3_step(st); sqlite3_finalize(st);
    chk(rc, db_, "insert_line");
    return sqlite3_last_insert_rowid(db_);
}
int64_t Db::insert_alert(const Alert& a) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO alerts(rule_id,line_id,source_id,severity,fired_at,detail)"
        " VALUES(?,?,?,?,?,?)", -1, &st, nullptr);
    sqlite3_bind_int64(st,1,a.rule_id);
    sqlite3_bind_int64(st,2,a.line_id);
    if (a.source_id) sqlite3_bind_int64(st,3,*a.source_id); else sqlite3_bind_null(st,3);
    sqlite3_bind_text(st,4,a.severity.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(st,5,a.fired_at);
    sqlite3_bind_text(st,6,a.detail.c_str(),-1,SQLITE_TRANSIENT);
    int rc = sqlite3_step(st); sqlite3_finalize(st);
    chk(rc, db_, "insert_alert");
    return sqlite3_last_insert_rowid(db_);
}
int64_t Db::insert_cluster(const Cluster& c) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO clusters(rule_id,severity,first_at,last_at,alert_count,summary)"
        " VALUES(?,?,?,?,?,?)", -1, &st, nullptr);
    if (c.rule_id) sqlite3_bind_int64(st,1,*c.rule_id); else sqlite3_bind_null(st,1);
    sqlite3_bind_text(st,2,c.severity.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_int64(st,3,c.first_at);
    sqlite3_bind_int64(st,4,c.last_at);
    sqlite3_bind_int(st,5,c.alert_count);
    sqlite3_bind_text(st,6,c.summary.c_str(),-1,SQLITE_TRANSIENT);
    int rc = sqlite3_step(st); sqlite3_finalize(st);
    chk(rc, db_, "insert_cluster");
    return sqlite3_last_insert_rowid(db_);
}

void Db::clear_alerts()   { exec("DELETE FROM alerts;"); }
void Db::clear_clusters() { exec("DELETE FROM clusters;"); }

std::vector<Alert> Db::alerts() {
    std::vector<Alert> v;
    query(db_, "SELECT id,rule_id,line_id,source_id,severity,fired_at,detail"
               " FROM alerts ORDER BY fired_at",
          [&](sqlite3_stmt* st){ v.push_back({sqlite3_column_int64(st,0),
              sqlite3_column_int64(st,1), sqlite3_column_int64(st,2),
              oi64(st,3), cs(st,4), sqlite3_column_int64(st,5), cs(st,6)}); });
    return v;
}
std::vector<Cluster> Db::clusters() {
    std::vector<Cluster> v;
    query(db_, "SELECT id,rule_id,severity,first_at,last_at,alert_count,summary"
               " FROM clusters ORDER BY first_at",
          [&](sqlite3_stmt* st){ v.push_back({sqlite3_column_int64(st,0),
              oi64(st,1), cs(st,2), sqlite3_column_int64(st,3),
              sqlite3_column_int64(st,4), sqlite3_column_int(st,5), cs(st,6)}); });
    return v;
}
int Db::alert_count()   { int n=0; query(db_,"SELECT COUNT(*) FROM alerts",   [&](sqlite3_stmt* st){ n=sqlite3_column_int(st,0); }); return n; }
int Db::cluster_count() { int n=0; query(db_,"SELECT COUNT(*) FROM clusters", [&](sqlite3_stmt* st){ n=sqlite3_column_int(st,0); }); return n; }
int Db::line_count()    { int n=0; query(db_,"SELECT COUNT(*) FROM log_lines",[&](sqlite3_stmt* st){ n=sqlite3_column_int(st,0); }); return n; }

} // namespace sentinel
