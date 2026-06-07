#pragma once
#include <string>
#include <vector>
#include <optional>
#include <cstdint>

struct sqlite3;

namespace sentinel {

struct Source {
    int64_t id;
    std::string name;
    std::string format;   // json | syslog | cef
    std::optional<std::string> path;
};

struct Rule {
    int64_t id;
    std::string name;
    std::optional<int64_t> source_id;
    std::string severity;
    std::optional<std::string> field;
    std::string op;       // regex | eq | contains | gt | lt
    std::string value;
    std::string description;
};

struct LogLine {
    int64_t id;
    std::optional<int64_t> source_id;
    int64_t ingested_at;
    std::optional<int64_t> ts;
    std::string raw;
    std::optional<std::string> parsed_json;
};

struct Alert {
    int64_t id;
    int64_t rule_id;
    int64_t line_id;
    std::optional<int64_t> source_id;
    std::string severity;
    int64_t fired_at;
    std::string detail;
};

struct Cluster {
    int64_t id;
    std::optional<int64_t> rule_id;
    std::string severity;
    int64_t first_at;
    int64_t last_at;
    int alert_count;
    std::string summary;
};

class Db {
public:
    explicit Db(const std::string& path);
    ~Db();
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    void exec(const std::string& sql);
    void exec_file(const std::string& path);

    std::vector<Source>  sources();
    std::optional<Source> source_by_name(const std::string& name);
    std::vector<Rule>    rules();
    std::vector<Rule>    rules_for_source(int64_t source_id);

    int64_t insert_line(const LogLine& l);
    int64_t insert_alert(const Alert& a);
    int64_t insert_cluster(const Cluster& c);

    void    clear_alerts();
    void    clear_clusters();

    std::vector<Alert>   alerts();
    std::vector<Cluster> clusters();
    int alert_count();
    int cluster_count();
    int line_count();

    sqlite3* raw() { return db_; }

private:
    sqlite3* db_ = nullptr;
};

} // namespace sentinel
