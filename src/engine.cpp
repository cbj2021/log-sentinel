#include "engine.hpp"
#include <regex>
#include <stdexcept>
#include <algorithm>

namespace sentinel {

int severity_rank(const std::string& s) {
    if (s == "critical") return 2;
    if (s == "warning")  return 1;
    return 0; // info
}

bool evaluate_rule(const Rule& rule, const ParsedLine& line) {
    // Determine the target string to evaluate against.
    std::string target;
    if (rule.field) {
        auto v = get_field(line, *rule.field);
        if (!v) return false;   // field absent -> no match
        target = *v;
    } else {
        target = line.message;  // full-message match when no field specified
    }

    const std::string& op  = rule.op;
    const std::string& val = rule.value;

    if (op == "regex") {
        try {
            return std::regex_search(target, std::regex(val,
                std::regex::ECMAScript | std::regex::icase));
        } catch (...) { return false; }
    }
    if (op == "eq")       return target == val;
    if (op == "contains") return target.find(val) != std::string::npos;
    if (op == "gt") {
        try { return std::stod(target) > std::stod(val); } catch (...) { return false; }
    }
    if (op == "lt") {
        try { return std::stod(target) < std::stod(val); } catch (...) { return false; }
    }
    return false;
}

} // namespace sentinel
