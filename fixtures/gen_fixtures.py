#!/usr/bin/env python3
"""Generate log-sentinel test fixtures: seed.sql + log files covering
JSON, syslog, and CEF formats with both matching and non-matching lines."""
import json, os, sys

BASE_TS = 1_700_000_000   # reference epoch

def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "fixtures"
    os.makedirs(out_dir, exist_ok=True)

    # ── seed.sql ──────────────────────────────────────────────────────────────
    sql = ["BEGIN;",
           "DELETE FROM clusters; DELETE FROM alerts;",
           "DELETE FROM log_lines; DELETE FROM rules; DELETE FROM sources;"]

    sql += [
        # Sources
        "INSERT INTO sources(id,name,format,path) VALUES"
        " (1,'app','json',NULL),"
        " (2,'syslog','syslog',NULL),"
        " (3,'firewall','cef',NULL);",

        # Rules — cover all operators
        "INSERT INTO rules(id,name,source_id,severity,field,operator,value,description) VALUES"
        " (1,'error-level',  1,'critical','level',  'eq',      'error',                    'JSON error level'),"
        " (2,'sql-injection',1,'critical','message','regex',   '(union|select|drop)',      'SQL injection attempt'),"
        " (3,'high-latency', 1,'warning', 'latency','gt',      '500',                      'Response latency > 500ms'),"
        " (4,'ssh-fail',     2,'warning',  NULL,    'regex',   'Failed password',          'SSH auth failure'),"
        " (5,'ssh-root',     2,'critical', NULL,    'contains','root',                     'Root login attempt'),"
        " (6,'cef-high-sev', 3,'critical','severity','gt',     '7',                        'High severity CEF event');",
    ]
    sql.append("COMMIT;")

    with open(os.path.join(out_dir, "seed.sql"), "w") as f:
        f.write("\n".join(sql) + "\n")

    # ── JSON log (app source) ─────────────────────────────────────────────────
    json_lines = [
        # matches rule 1 (error-level) -> critical
        {"timestamp": "2023-11-14T22:13:20Z", "level": "error",
         "message": "database connection failed", "latency": 120},
        # matches rule 2 (sql-injection) -> critical
        {"timestamp": "2023-11-14T22:13:25Z", "level": "warn",
         "message": "query: UNION SELECT * FROM users--", "latency": 80},
        # matches rule 3 (high-latency) -> warning
        {"timestamp": "2023-11-14T22:13:30Z", "level": "info",
         "message": "slow request to /api/export", "latency": 1200},
        # no match — normal request
        {"timestamp": "2023-11-14T22:13:35Z", "level": "info",
         "message": "GET /health 200 OK", "latency": 10},
        # matches rule 1 again (second error — same cluster window)
        {"timestamp": "2023-11-14T22:13:40Z", "level": "error",
         "message": "timeout connecting to cache", "latency": 600},
    ]
    with open(os.path.join(out_dir, "app.log"), "w") as f:
        for l in json_lines: f.write(json.dumps(l) + "\n")

    # ── Syslog log ────────────────────────────────────────────────────────────
    syslog_lines = [
        "Nov 14 22:13:20 webserver sshd[1234]: Failed password for bob from 10.0.0.5 port 22 ssh2",
        "Nov 14 22:13:22 webserver sshd[1234]: Failed password for root from 10.0.0.5 port 22 ssh2",
        "Nov 14 22:13:24 webserver sshd[1235]: Accepted publickey for alice from 192.168.1.10",
        "Nov 14 22:13:26 webserver cron[999]: pam_unix(cron:session): session opened for user root",
    ]
    with open(os.path.join(out_dir, "syslog.log"), "w") as f:
        f.write("\n".join(syslog_lines) + "\n")

    # ── CEF log (firewall source) ─────────────────────────────────────────────
    cef_lines = [
        "CEF:0|Acme|Firewall|1.0|100|Port Scan Detected|9|src=203.0.113.5 dst=10.0.0.1 proto=TCP",
        "CEF:0|Acme|Firewall|1.0|200|Outbound HTTPS|2|src=10.0.0.10 dst=93.184.216.34 proto=TCP",
        "CEF:0|Acme|Firewall|1.0|101|Brute Force|8|src=198.51.100.7 dst=10.0.0.1 proto=TCP",
    ]
    with open(os.path.join(out_dir, "firewall.log"), "w") as f:
        f.write("\n".join(cef_lines) + "\n")

    # Save BASE_TS for the test harness.
    with open(os.path.join(out_dir, "now.txt"), "w") as f:
        f.write(str(BASE_TS))

    print(f"fixtures written to {out_dir}/")

if __name__ == "__main__":
    main()
