#pragma once
#include "db.hpp"
#include <string>

namespace sentinel {

// Render an alert timeline graph using the Graphviz C API.
// Nodes: sources, rules, clusters (colour-coded by severity).
// Edges: source -> rule -> cluster.
// format: dot | svg | png
bool render_graph(Db& db, const std::string& out_path, const std::string& format);

} // namespace sentinel
