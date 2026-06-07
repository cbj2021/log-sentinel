#include "db.hpp"
#include "ingestor.hpp"
#include "graph.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>

using namespace sentinel;

static int usage() {
    std::fprintf(stderr,
        "log-sentinel <command> [options]\n"
        "\n"
        "Commands:\n"
        "  init    --db PATH --schema FILE\n"
        "            Apply schema; optionally seed sources and rules.\n"
        "  ingest  --db PATH --source NAME --file FILE|--stdin\n"
        "            Parse log lines, evaluate rules, write alerts + clusters.\n"
        "            [--json OUT]  also write summary JSON to OUT\n"
        "            [--now EPOCH] override reference timestamp\n"
        "            [--window N]  cluster window in seconds (default 60)\n"
        "  report  --db PATH [--json OUT]\n"
        "            Print alert+cluster summary JSON.\n"
        "  graph   --db PATH --out FILE [--format dot|svg|png]\n"
        "            Render alert timeline graph.\n");
    return 2;
}

static const char* opt(int argc, char** argv, const char* name,
                       const char* def = nullptr) {
    for (int i = 2; i < argc - 1; ++i)
        if (std::strcmp(argv[i], name) == 0) return argv[i + 1];
    return def;
}
static bool flag(int argc, char** argv, const char* name) {
    for (int i = 2; i < argc; ++i)
        if (std::strcmp(argv[i], name) == 0) return true;
    return false;
}

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    std::string cmd = argv[1];

    try {
        if (cmd == "init") {
            const char* dbp = opt(argc, argv, "--db");
            const char* sch = opt(argc, argv, "--schema");
            if (!dbp || !sch) return usage();
            Db db(dbp);
            db.exec_file(sch);
            std::printf("initialized %s\n", dbp);
            return 0;
        }

        if (cmd == "ingest") {
            const char* dbp = opt(argc, argv, "--db");
            const char* sname = opt(argc, argv, "--source");
            if (!dbp || !sname) return usage();

            Db db(dbp);
            auto src = db.source_by_name(sname);
            if (!src) { std::fprintf(stderr,"source '%s' not found in DB\n", sname); return 1; }

            int64_t now = [&]{
                const char* n = opt(argc, argv, "--now");
                return n ? std::strtoll(n,nullptr,10) : (int64_t)std::time(nullptr);
            }();
            int window = [&]{
                const char* w = opt(argc, argv, "--window");
                return w ? std::atoi(w) : 60;
            }();

            IngestStats stats;
            const char* fpath = opt(argc, argv, "--file");
            if (fpath) {
                std::ifstream f(fpath);
                if (!f) { std::fprintf(stderr, "cannot open %s\n", fpath); return 1; }
                stats = ingest(db, f, *src, now, window);
            } else if (flag(argc, argv, "--stdin")) {
                stats = ingest(db, std::cin, *src, now, window);
            } else {
                return usage();
            }

            std::string js = stats_to_json(stats, db);
            const char* jout = opt(argc, argv, "--json");
            if (jout) { std::ofstream o(jout); o << js; }

            std::printf("ingest complete: %d lines, %d alerts, %d clusters\n",
                        stats.lines_read, stats.alerts_fired, stats.clusters_built);
            return 0;
        }

        if (cmd == "report") {
            const char* dbp = opt(argc, argv, "--db");
            if (!dbp) return usage();
            Db db(dbp);
            IngestStats s;
            s.lines_read   = db.line_count();
            s.lines_stored = s.lines_read;
            s.alerts_fired = db.alert_count();
            s.clusters_built = db.cluster_count();
            std::string js = stats_to_json(s, db);
            const char* jout = opt(argc, argv, "--json");
            if (jout) { std::ofstream o(jout); o << js; }
            else std::printf("%s\n", js.c_str());
            return 0;
        }

        if (cmd == "graph") {
            const char* dbp = opt(argc, argv, "--db");
            const char* out = opt(argc, argv, "--out");
            if (!dbp || !out) return usage();
            const char* fmt = opt(argc, argv, "--format", "svg");
            Db db(dbp);
            if (!render_graph(db, out, fmt)) {
                std::fprintf(stderr, "graph render failed\n"); return 1;
            }
            std::printf("graph written to %s (%s)\n", out, fmt);
            return 0;
        }

        return usage();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}
