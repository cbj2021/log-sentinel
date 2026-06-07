#include "parser.hpp"
#include <jansson.h>
#include <regex>
#include <sstream>
#include <ctime>
#include <cstring>

namespace sentinel {

// ── helpers ──────────────────────────────────────────────────────────────────

static std::string json_map(const std::map<std::string,std::string>& m) {
    json_t* o = json_object();
    for (auto& kv : m) json_object_set_new(o, kv.first.c_str(), json_string(kv.second.c_str()));
    char* s = json_dumps(o, JSON_COMPACT); std::string r = s ? s : "{}";
    free(s); json_decref(o); return r;
}

// Parse ISO-8601 / RFC-3339 subset to epoch. Returns 0 on failure.
static int64_t parse_ts(const std::string& s) {
    struct tm t{}; t.tm_isdst = -1;
    // Try "%Y-%m-%dT%H:%M:%S" with optional fractional / Z / offset.
    const char* p = strptime(s.c_str(), "%Y-%m-%dT%H:%M:%S", &t);
    if (p) return (int64_t)timegm(&t);
    // Try syslog: "Jan  1 12:34:56"
    p = strptime(s.c_str(), "%b %d %H:%M:%S", &t);
    if (p) {
        time_t now = time(nullptr);
        struct tm* y = gmtime(&now);
        t.tm_year = y->tm_year;
        return (int64_t)timegm(&t);
    }
    return 0;
}

// ── JSON parser ───────────────────────────────────────────────────────────────

static ParsedLine parse_json(const std::string& raw) {
    ParsedLine p; p.format = "json";
    json_error_t err;
    json_t* root = json_loads(raw.c_str(), 0, &err);
    if (!root || !json_is_object(root)) { if(root) json_decref(root); p.format="raw"; p.message=raw; p.as_json=json_map({}); return p; }

    const char* key; json_t* val;
    json_object_foreach(root, key, val) {
        std::string sv;
        if (json_is_string(val))  sv = json_string_value(val);
        else if (json_is_integer(val)) sv = std::to_string(json_integer_value(val));
        else if (json_is_real(val))    sv = std::to_string(json_real_value(val));
        else if (json_is_true(val))    sv = "true";
        else if (json_is_false(val))   sv = "false";
        else continue;
        p.fields[key] = sv;
    }
    json_decref(root);

    // Normalise common field names.
    for (auto& k : {"time","timestamp","@timestamp","ts","date"})
        if (p.fields.count(k)) { int64_t t=parse_ts(p.fields[k]); if(t) p.ts=t; break; }
    for (auto& k : {"message","msg","log","text"})
        if (p.fields.count(k)) { p.message=p.fields[k]; break; }
    for (auto& k : {"level","severity","loglevel","lvl"})
        if (p.fields.count(k)) { p.level=p.fields[k]; break; }

    p.as_json = json_map(p.fields);
    return p;
}

// ── Syslog RFC3164: "Jan  1 12:34:56 host proc[pid]: msg" ────────────────────

static ParsedLine parse_syslog(const std::string& raw) {
    ParsedLine p; p.format = "syslog";
    // <PRI>Mon DD HH:MM:SS hostname tag[pid]: message
    static const std::regex RE(
        R"((?:<\d+>)?(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*))");
    std::smatch m;
    if (std::regex_match(raw, m, RE)) {
        std::string ts_str = m[1]; int64_t t = parse_ts(ts_str);
        if (t) p.ts = t;
        p.fields["ts_raw"]  = ts_str;
        p.fields["host"]    = m[2];
        p.fields["process"] = m[3];
        if (m[4].matched) p.fields["pid"] = m[4];
        p.message = p.fields["message"] = m[5];
    } else {
        p.message = raw; p.fields["message"] = raw;
    }
    p.as_json = json_map(p.fields);
    return p;
}

// ── CEF: "CEF:0|Vendor|Product|Ver|ID|Name|Sev|ext=val ext2=val2" ────────────

static ParsedLine parse_cef(const std::string& raw) {
    ParsedLine p; p.format = "cef";
    // Split on first 7 pipes.
    std::vector<std::string> parts;
    std::string cur; int pipes=0;
    for (char c : raw) {
        if (c=='|' && pipes<7) { parts.push_back(cur); cur.clear(); pipes++; }
        else cur += c;
    }
    parts.push_back(cur);
    if (parts.size() >= 8) {
        p.fields["cef_version"]  = parts[0];
        p.fields["device_vendor"]= parts[1];
        p.fields["device_product"]=parts[2];
        p.fields["device_version"]=parts[3];
        p.fields["signature_id"] = parts[4];
        p.fields["name"]         = parts[5];
        p.fields["severity"]     = parts[6];
        p.message = parts[5]; p.level = parts[6];
        // Parse extension key=value pairs.
        std::istringstream ext(parts[7]);
        std::string tok;
        while (ext >> tok) {
            auto eq = tok.find('=');
            if (eq != std::string::npos)
                p.fields[tok.substr(0,eq)] = tok.substr(eq+1);
        }
        if (p.fields.count("rt")) { int64_t t=parse_ts(p.fields["rt"]); if(t) p.ts=t; }
    } else {
        p.message = raw; p.fields["message"] = raw;
    }
    p.as_json = json_map(p.fields);
    return p;
}

// ── public API ────────────────────────────────────────────────────────────────

ParsedLine parse_line(const std::string& raw, const std::string& hint) {
    if (hint == "json")   return parse_json(raw);
    if (hint == "syslog") return parse_syslog(raw);
    if (hint == "cef")    return parse_cef(raw);
    // Auto-detect.
    if (!raw.empty() && raw[0] == '{') return parse_json(raw);
    if (raw.rfind("CEF:", 0) == 0)     return parse_cef(raw);
    if (std::regex_search(raw, std::regex(R"(\w{3}\s+\d+\s+[\d:]+)")))
        return parse_syslog(raw);
    ParsedLine p; p.format="raw"; p.message=raw;
    p.fields["message"]=raw; p.as_json=json_map(p.fields);
    return p;
}

std::optional<std::string> get_field(const ParsedLine& p, const std::string& f) {
    auto it = p.fields.find(f);
    if (it != p.fields.end()) return it->second;
    if (f == "message") return p.message;
    if (f == "level")   return p.level.empty() ? std::nullopt : std::optional<std::string>(p.level);
    return std::nullopt;
}

} // namespace sentinel
