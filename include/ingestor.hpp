#pragma once
#include "db.hpp"
#include <string>
#include <istream>

namespace sentinel {

struct IngestStats {
    int lines_read    = 0;
    int lines_stored  = 0;
    int alerts_fired  = 0;
    int clusters_built = 0;
};

// Ingest from a stream, tag lines with source, evaluate rules, write to DB.
// cluster_window_secs: group alerts for the same rule within this window.
IngestStats ingest(Db& db, std::istream& in,
                   const Source& src,
                   int64_t now,
                   int cluster_window_secs = 60);

// Cluster alerts already in the DB (re-cluster after a full run).
int cluster_alerts(Db& db, int cluster_window_secs = 60);

// Serialise IngestStats + alert summary to JSON string.
std::string stats_to_json(const IngestStats& s, Db& db);

} // namespace sentinel
