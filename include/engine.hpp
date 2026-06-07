#pragma once
#include "db.hpp"
#include "parser.hpp"
#include <string>

namespace sentinel {

// Evaluate a single rule against a parsed log line.
// Returns true if the rule matches (alert should fire).
bool evaluate_rule(const Rule& rule, const ParsedLine& line);

// Severity ordering: info < warning < critical.
int severity_rank(const std::string& sev);

} // namespace sentinel
