#include "graph.hpp"
#include "engine.hpp"
#include <graphviz/gvc.h>
#include <graphviz/cgraph.h>
#include <map>
#include <ctime>
#include <string>

namespace sentinel {

static char* cs(const std::string& s) { return const_cast<char*>(s.c_str()); }

static Agnode_t* mknode(Agraph_t* g, const std::string& id,
                        const std::string& label,
                        const std::string& shape,
                        const std::string& fill,
                        const std::string& fontcolor = "#000000") {
    Agnode_t* n = agnode(g, cs(id), 1);
    agsafeset(n, cs("label"),     cs(label),     cs(""));
    agsafeset(n, cs("shape"),     cs(shape),     cs(""));
    agsafeset(n, cs("style"),     cs("filled"),  cs(""));
    agsafeset(n, cs("fillcolor"), cs(fill),      cs(""));
    agsafeset(n, cs("fontcolor"), cs(fontcolor), cs(""));
    agsafeset(n, cs("fontname"),  cs("Helvetica"),cs(""));
    return n;
}

static std::string sev_color(const std::string& sev) {
    if (sev == "critical") return "#ff6b6b";
    if (sev == "warning")  return "#ffd166";
    return "#aed9e0";
}

static std::string epoch_str(int64_t t) {
    if (!t) return "?";
    char buf[32]; time_t tt = (time_t)t;
    struct tm* tm = gmtime(&tt);
    strftime(buf, sizeof(buf), "%H:%M:%S", tm);
    return buf;
}

bool render_graph(Db& db, const std::string& out_path, const std::string& format) {
    GVC_t*    gvc = gvContext();
    Agraph_t* g   = agopen(cs("sentinel"), Agdirected, nullptr);
    agsafeset(g, cs("rankdir"),  cs("LR"),       cs(""));
    agsafeset(g, cs("fontname"), cs("Helvetica"),cs(""));
    agsafeset(g, cs("splines"),  cs("ortho"),    cs(""));

    auto sources  = db.sources();
    auto rules    = db.rules();
    auto alerts   = db.alerts();
    auto clusters = db.clusters();

    // Source nodes.
    std::map<int64_t, Agnode_t*> snodes;
    for (const auto& src : sources) {
        std::string lbl = "source\\n" + src.name + "\\n[" + src.format + "]";
        snodes[src.id] = mknode(g, "src" + std::to_string(src.id),
                                lbl, "cylinder", "#c8e6c9");
    }

    // Rule nodes — count alerts per rule.
    std::map<int64_t, int> rule_alert_count;
    for (const auto& a : alerts) rule_alert_count[a.rule_id]++;

    std::map<int64_t, Agnode_t*> rnodes;
    for (const auto& r : rules) {
        int cnt = rule_alert_count.count(r.id) ? rule_alert_count[r.id] : 0;
        std::string lbl = "rule: " + r.name + "\\nalerts: " + std::to_string(cnt) +
                          "\\n[" + r.severity + "]";
        rnodes[r.id] = mknode(g, "rule" + std::to_string(r.id),
                              lbl, "rectangle", sev_color(r.severity));
        // Edge source -> rule.
        if (r.source_id && snodes.count(*r.source_id))
            agedge(g, snodes[*r.source_id], rnodes[r.id], nullptr, 1);
        else for (auto& [sid, sn] : snodes)
            agedge(g, sn, rnodes[r.id], nullptr, 1);
    }

    // Cluster nodes.
    for (const auto& c : clusters) {
        std::string lbl = "cluster #" + std::to_string(c.id) +
                          "\\n" + std::to_string(c.alert_count) + " alerts" +
                          "\\n" + epoch_str(c.first_at) + " - " + epoch_str(c.last_at) +
                          "\\n[" + c.severity + "]";
        Agnode_t* cn = mknode(g, "clust" + std::to_string(c.id),
                              lbl, "diamond", sev_color(c.severity));
        if (c.rule_id && rnodes.count(*c.rule_id)) {
            Agedge_t* e = agedge(g, rnodes[*c.rule_id], cn, nullptr, 1);
            if (c.severity == "critical") {
                agsafeset(e, cs("color"), cs("red"),   cs(""));
                agsafeset(e, cs("style"), cs("bold"),  cs(""));
            }
        }
    }

    bool ok = gvLayout(gvc, g, "dot") == 0 &&
              gvRenderFilename(gvc, g, cs(format), cs(out_path)) == 0;
    gvFreeLayout(gvc, g);
    agclose(g);
    gvFreeContext(gvc);
    return ok;
}

} // namespace sentinel
