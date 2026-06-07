#include "ingestor.hpp"
#include "parser.hpp"
#include "engine.hpp"
#include <jansson.h>
#include <map>
#include <string>
#include <sstream>

namespace sentinel {

IngestStats ingest(Db& db, std::istream& in,
                   const Source& src,
                   int64_t now,
                   int cluster_window_secs) {
    IngestStats stats;
    auto rules = db.rules_for_source(src.id);

    // Cluster state: rule_id -> {last_alert_time, cluster_id, count}
    struct ClusterState { int64_t last_at; int64_t cluster_id; int count; int64_t first_at; };
    std::map<int64_t, ClusterState> cstate;

    std::string raw;
    while (std::getline(in, raw)) {
        if (raw.empty()) continue;
        stats.lines_read++;

        ParsedLine pl = parse_line(raw, src.format);

        LogLine ll;
        ll.source_id   = src.id;
        ll.ingested_at = now;
        ll.ts          = pl.ts;
        ll.raw         = raw;
        ll.parsed_json = pl.as_json;
        int64_t line_id = db.insert_line(ll);
        stats.lines_stored++;

        for (const auto& rule : rules) {
            if (!evaluate_rule(rule, pl)) continue;

            Alert a;
            a.rule_id   = rule.id;
            a.line_id   = line_id;
            a.source_id = src.id;
            a.severity  = rule.severity;
            a.fired_at  = pl.ts ? *pl.ts : now;
            a.detail    = "rule '" + rule.name + "' matched: " + pl.message.substr(0, 120);
            db.insert_alert(a);
            stats.alerts_fired++;

            // Clustering.
            auto it = cstate.find(rule.id);
            if (it == cstate.end() ||
                (a.fired_at - it->second.last_at) > cluster_window_secs) {
                // New cluster.
                Cluster c;
                c.rule_id     = rule.id;
                c.severity    = rule.severity;
                c.first_at    = a.fired_at;
                c.last_at     = a.fired_at;
                c.alert_count = 1;
                c.summary     = rule.name + ": " + pl.message.substr(0, 80);
                int64_t cid   = db.insert_cluster(c);
                stats.clusters_built++;
                cstate[rule.id] = {a.fired_at, cid, 1, a.fired_at};
            } else {
                // Extend existing cluster — update last_at and count in DB.
                it->second.last_at = a.fired_at;
                it->second.count++;
                db.exec("UPDATE clusters SET last_at=" +
                        std::to_string(a.fired_at) + ", alert_count=" +
                        std::to_string(it->second.count) +
                        " WHERE id=" + std::to_string(it->second.cluster_id) + ";");
            }
        }
    }
    return stats;
}

int cluster_alerts(Db& db, int window) {
    // Re-cluster: clear clusters and rebuild from existing alerts.
    db.clear_clusters();
    auto alerts = db.alerts();
    std::map<int64_t, std::pair<int64_t,int64_t>> cmap; // rule_id -> (last_at, cid)
    int built = 0;
    for (const auto& a : alerts) {
        auto it = cmap.find(a.rule_id);
        if (it == cmap.end() || (a.fired_at - it->second.first) > window) {
            Cluster c;
            c.rule_id = a.rule_id; c.severity = a.severity;
            c.first_at = c.last_at = a.fired_at;
            c.alert_count = 1; c.summary = a.detail.substr(0,80);
            int64_t cid = db.insert_cluster(c);
            cmap[a.rule_id] = {a.fired_at, cid};
            built++;
        } else {
            it->second.first = a.fired_at;
            db.exec("UPDATE clusters SET last_at=" + std::to_string(a.fired_at) +
                    ", alert_count = alert_count+1 WHERE id=" +
                    std::to_string(it->second.second) + ";");
        }
    }
    return built;
}

std::string stats_to_json(const IngestStats& s, Db& db) {
    auto alerts  = db.alerts();
    auto clusters = db.clusters();

    json_t* root = json_object();
    json_object_set_new(root, "lines_read",     json_integer(s.lines_read));
    json_object_set_new(root, "lines_stored",   json_integer(s.lines_stored));
    json_object_set_new(root, "alerts_fired",   json_integer(s.alerts_fired));
    json_object_set_new(root, "clusters_built", json_integer(s.clusters_built));

    json_t* as = json_array();
    for (const auto& a : alerts) {
        json_t* o = json_object();
        json_object_set_new(o, "id",       json_integer(a.id));
        json_object_set_new(o, "rule_id",  json_integer(a.rule_id));
        json_object_set_new(o, "severity", json_string(a.severity.c_str()));
        json_object_set_new(o, "fired_at", json_integer(a.fired_at));
        json_object_set_new(o, "detail",   json_string(a.detail.c_str()));
        json_array_append_new(as, o);
    }
    json_object_set_new(root, "alerts", as);

    json_t* cs = json_array();
    for (const auto& c : clusters) {
        json_t* o = json_object();
        json_object_set_new(o, "id",          json_integer(c.id));
        json_object_set_new(o, "severity",    json_string(c.severity.c_str()));
        json_object_set_new(o, "first_at",    json_integer(c.first_at));
        json_object_set_new(o, "last_at",     json_integer(c.last_at));
        json_object_set_new(o, "alert_count", json_integer(c.alert_count));
        json_object_set_new(o, "summary",     json_string(c.summary.c_str()));
        json_array_append_new(cs, o);
    }
    json_object_set_new(root, "clusters", cs);

    char* raw = json_dumps(root, JSON_INDENT(2) | JSON_PRESERVE_ORDER);
    std::string out = raw ? raw : "{}";
    free(raw); json_decref(root);
    return out;
}

} // namespace sentinel
