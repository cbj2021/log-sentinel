#pragma once
#include <string>
#include <optional>
#include <map>
#include <cstdint>

namespace sentinel {

// Parsed representation of a single log line.
struct ParsedLine {
    std::optional<int64_t> ts;           // epoch seconds
    std::string            level;        // normalized severity if present
    std::string            message;      // primary message text
    std::map<std::string,std::string> fields; // all key-value pairs
    std::string            format;       // "json" | "syslog" | "cef" | "raw"
    std::string            as_json;      // canonical JSON serialization
};

// Attempt to parse a log line in the given format hint.
// Falls back to "raw" if parsing fails.
ParsedLine parse_line(const std::string& raw, const std::string& format_hint);

// Retrieve a field value from a ParsedLine by name.
std::optional<std::string> get_field(const ParsedLine& p, const std::string& field);

} // namespace sentinel
