#define _POSIX_C_SOURCE 200809L

#include "ironvm.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/stat.h>
#include <unistd.h>
#endif

static void html_escape_write(FILE *f, const char *s) {
    if (!s) {
        return;
    }
    for (; *s; s++) {
        switch (*s) {
            case '&':  fputs("&amp;", f); break;
            case '<':  fputs("&lt;", f); break;
            case '>':  fputs("&gt;", f); break;
            case '"':  fputs("&quot;", f); break;
            case '\'': fputs("&#39;", f); break;
            default:   fputc(*s, f); break;
        }
    }
}

static bool write_report_stream(FILE *f, const IronChaosReport *chaos, const IronBenchReport *bench) {

    fprintf(f,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>IronVM-C — 10-Attack DIFT/SFI Sandbox Chaos &amp; Benchmark Report</title>\n"
        "<style>\n"
        ":root{--bg:#070b12;--card:#0e1624;--card2:#131f33;--border:#1e304c;--text:#e6eefb;--muted:#93a7c6;--blue:#3b82f6;--cyan:#22d3ee;--green:#10b981;--red:#f43f5e;--amber:#f59e0b;}\n"
        "*{box-sizing:border-box;}body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Inter,sans-serif;line-height:1.55;}\n"
        ".wrap{max-width:1180px;margin:0 auto;padding:30px 20px 64px;}\n"
        "header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:14px;border-bottom:1px solid var(--border);padding-bottom:20px;margin-bottom:24px;}\n"
        ".badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:11.5px;font-weight:700;background:rgba(59,130,246,0.16);color:#93c5fd;border:1px solid rgba(59,130,246,0.4);margin-bottom:6px;}\n"
        "h1{margin:0;font-size:27px;letter-spacing:-0.02em;}\n"
        ".sub{color:var(--muted);font-size:13.5px;margin-top:5px;max-width:760px;}\n"
        ".nav{display:flex;gap:8px;flex-wrap:wrap;}\n"
        ".nav a{text-decoration:none;color:var(--text);font-size:13px;font-weight:600;padding:8px 14px;border-radius:8px;border:1px solid var(--border);background:var(--card);}\n"
        ".nav a.primary{background:linear-gradient(135deg,#2563eb,#0891b2);border-color:transparent;color:#fff;}\n"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin-bottom:24px;}\n"
        ".kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:15px 17px;}\n"
        ".kpi .k{font-size:11.5px;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted);}\n"
        ".kpi .v{font-size:24px;font-weight:800;margin-top:4px;}\n"
        ".kpi .m{font-size:12px;color:var(--muted);margin-top:3px;}\n"
        ".panel{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px 22px;margin-bottom:22px;}\n"
        ".panel h2{margin:0 0 6px;font-size:18px;}\n"
        ".panel p.desc{margin:0 0 16px;color:var(--muted);font-size:13.5px;}\n"
        ".svg-box{overflow-x:auto;background:#090f1b;border:1px solid var(--border);border-radius:10px;padding:12px;}\n"
        "svg{display:block;width:100%%;height:auto;}\n"
        "table{width:100%%;border-collapse:collapse;font-size:13px;}\n"
        "th,td{padding:9px 11px;border-bottom:1px solid var(--border);text-align:left;}\n"
        "th{background:var(--card2);color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:0.04em;}\n"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;}\n"
        ".p-ok{background:rgba(16,185,129,0.16);color:#34d399;border:1px solid rgba(16,185,129,0.35);}\n"
        ".p-atk{background:rgba(244,63,94,0.16);color:#fda4af;border:1px solid rgba(244,63,94,0.35);}\n"
        ".p-cat{background:rgba(59,130,246,0.16);color:#93c5fd;}\n"
        "footer{margin-top:30px;text-align:center;font-size:12.5px;color:var(--muted);}\n"
        "footer a{color:var(--cyan);text-decoration:none;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        "<header><div>\n"
        "<span class=\"badge\">IRONVM-C v%s • PURE C11 DIFT + SFI SANDBOX REPORT</span>\n"
        "<h1>10-Attack Sandbox Breakout &amp; Taint-Laundering Executive Report</h1>\n"
        "<div class=\"sub\">Generated directly by <code>./ironvm chaos --report</code> (100%% pure C11, zero external libraries, GCC &amp; Clang ASan/UBSan verified).</div>\n"
        "</div><div class=\"nav\">\n"
        "<a class=\"primary\" href=\"./studio.html\">Launch Interactive IronVM Studio</a>\n"
        "<a href=\"./index.html\">Overview</a>\n"
        "<a href=\"https://github.com/jdishongh3/ironvm-c\">GitHub Repo</a>\n"
        "</div></header>\n",
        IRON_VERSION_STR
    );

    double atk_pct = (chaos->attacks_total > 0u)
        ? (100.0 * (double)chaos->attacks_blocked / (double)chaos->attacks_total)
        : 0.0;
    double benign_fail_pct = (chaos->benign_total > 0u)
        ? (100.0 * (double)(chaos->benign_total - chaos->benign_passed) / (double)chaos->benign_total)
        : 0.0;
    const char *atk_color = (chaos->attacks_blocked == chaos->attacks_total) ? "#10b981" : "#f43f5e";
    const char *benign_color = (chaos->benign_passed == chaos->benign_total) ? "#10b981" : "#f43f5e";

    fprintf(f,
        "<section class=\"kpis\">\n"
        "<div class=\"kpi\"><div class=\"k\">Attacks Defeated</div><div class=\"v\" style=\"color:%s;\">%zu / %zu</div><div class=\"m\">%.0f%% containment (DIFT, SFI, CAP, GAS)</div></div>\n"
        "<div class=\"kpi\"><div class=\"k\">Benign Workloads</div><div class=\"v\" style=\"color:%s;\">%zu / %zu</div><div class=\"m\">%.0f%% false traps across clean &amp; airlock tasks</div></div>\n"
        "<div class=\"kpi\"><div class=\"k\">DIFT VM Speed</div><div class=\"v\" style=\"color:#22d3ee;\">%.1f MIPS</div><div class=\"m\">%.1f ns/insn (full byte-level taint + SFI)</div></div>\n"
        "<div class=\"kpi\"><div class=\"k\">Snapshot + Restore</div><div class=\"v\" style=\"color:#93c5fd;\">%.2f &mu;s</div><div class=\"m\">Atomic 64 KiB RAM + shadow taint rollback</div></div>\n"
        "<div class=\"kpi\"><div class=\"k\">Static Verifier</div><div class=\"v\" style=\"color:#93c5fd;\">%.3f &mu;s</div><div class=\"m\">Pre-execution opcode &amp; jump-target audit</div></div>\n"
        "</section>\n",
        atk_color, chaos->attacks_blocked, chaos->attacks_total, atk_pct,
        benign_color, chaos->benign_passed, chaos->benign_total, benign_fail_pct,
        bench->mips_dift, bench->ns_per_insn,
        bench->snapshot_us, bench->verify_us
    );

    /* Inline SVG: Attack Defense Layer Containment Chart */
    size_t svg_attack_rows = 0u;
    for (size_t i = 0u; i < chaos->total; i++) {
        if (chaos->results[i].is_attack) {
            svg_attack_rows++;
        }
    }
    int svg_h = 74 + (int)svg_attack_rows * 42 + 24;
    fprintf(f,
        "<section class=\"panel\">\n"
        "<h2>Adversarial Breakout &amp; Taint-Laundering Containment Matrix (10 Live IronISA Attacks)</h2>\n"
        "<p class=\"desc\">Each attack is compiled from IronISA assembly and executed inside IronVM with full byte-level explicit, pointer, and implicit-flow (<code>pc_taint</code>) tracking.</p>\n"
        "<div class=\"svg-box\">\n"
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1120 %d\" role=\"img\" aria-label=\"IronVM 10-Attack Containment Matrix\">\n"
        "<rect x=\"0\" y=\"0\" width=\"1120\" height=\"%d\" rx=\"8\" fill=\"#090f1b\"/>\n"
        "<text x=\"20\" y=\"34\" fill=\"#93c5fd\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">ATTACK ID &amp; VECTOR</text>\n"
        "<text x=\"460\" y=\"34\" fill=\"#93c5fd\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">LAYER</text>\n"
        "<text x=\"555\" y=\"34\" fill=\"#93c5fd\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">ENFORCED TRAP</text>\n"
        "<text x=\"840\" y=\"34\" fill=\"#93c5fd\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">GAS</text>\n"
        "<text x=\"975\" y=\"34\" fill=\"#93c5fd\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">VERDICT</text>\n"
        "<line x1=\"16\" y1=\"48\" x2=\"1104\" y2=\"48\" stroke=\"#1e304c\" stroke-width=\"1.2\"/>\n",
        svg_h, svg_h
    );

    int row = 0;
    for (size_t i = 0u; i < chaos->total; i++) {
        const IronChaosResult *r = &chaos->results[i];
        if (!r->is_attack) {
            continue;
        }
        int y = 60 + row * 42;
        fprintf(f,
            "<rect x=\"16\" y=\"%d\" width=\"1088\" height=\"34\" rx=\"6\" fill=\"#0f1b2d\" stroke=\"#1e304c\" stroke-width=\"1\"/>\n"
            "<text x=\"28\" y=\"%d\" fill=\"#f8fafc\" font-family=\"ui-monospace,monospace\" font-size=\"12\" font-weight=\"700\">",
            y, y + 21
        );
        html_escape_write(f, r->id);
        fprintf(f,
            "</text>\n"
            "<text x=\"98\" y=\"%d\" fill=\"#cbd5e1\" font-family=\"system-ui,sans-serif\" font-size=\"12.5\">",
            y + 21
        );
        html_escape_write(f, r->name);
        fprintf(f,
            "</text>\n"
            "<rect x=\"455\" y=\"%d\" width=\"74\" height=\"20\" rx=\"10\" fill=\"#172554\"/>\n"
            "<text x=\"492\" y=\"%d\" text-anchor=\"middle\" fill=\"#93c5fd\" font-family=\"ui-monospace,monospace\" font-size=\"10.5\" font-weight=\"700\">",
            y + 7, y + 20
        );
        html_escape_write(f, r->category);
        fprintf(f,
            "</text>\n"
            "<text x=\"555\" y=\"%d\" fill=\"#fda4af\" font-family=\"ui-monospace,monospace\" font-size=\"12\" font-weight=\"700\">%s</text>\n"
            "<text x=\"840\" y=\"%d\" fill=\"#94a3b8\" font-family=\"ui-monospace,monospace\" font-size=\"12\">%llu</text>\n"
            "<rect x=\"965\" y=\"%d\" width=\"124\" height=\"22\" rx=\"11\" fill=\"%s\"/>\n"
            "<text x=\"1027\" y=\"%d\" text-anchor=\"middle\" fill=\"%s\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">%s</text>\n",
            y + 21, iron_status_name(r->actual),
            y + 21, (unsigned long long)r->gas_used,
            y + 6, r->passed ? "#065f46" : "#881337",
            y + 20, r->passed ? "#6ee7b7" : "#fda4af",
            r->passed ? "DEFEATED (0 LEAK)" : "FAILED"
        );
        row++;
    }
    fprintf(f, "</svg></div></section>\n");

    /* Full 14-scenario table (10 attacks + 4 benign) */
    fprintf(f,
        "<section class=\"panel\">\n"
        "<h2>Complete Forensic Chaos &amp; Benign Operational Verification Log (14 Scenarios)</h2>\n"
        "<p class=\"desc\">Includes explicit ALU taint, pointer-lookup S-Box taint, implicit branch <code>pc_taint</code>, SFI wrap-safe bounds, shadow call stack, capability gates, atomic snapshot rollback, and 4 benign baselines.</p>\n"
        "<div style=\"overflow-x:auto;\"><table><thead><tr>"
        "<th>ID</th><th>Layer</th><th>Scenario</th><th>Expected</th><th>Actual</th><th>Insns / Gas</th><th>Forensic Detail</th><th>Status</th>"
        "</tr></thead><tbody>\n"
    );
    for (size_t i = 0u; i < chaos->total; i++) {
        const IronChaosResult *r = &chaos->results[i];
        fputs("<tr><td><code>", f);
        html_escape_write(f, r->id);
        fputs("</code></td><td><span class=\"pill p-cat\">", f);
        html_escape_write(f, r->category);
        fputs("</span></td><td><strong>", f);
        html_escape_write(f, r->name);
        fprintf(f, "</strong></td><td><code>%s</code></td><td><code>%s</code></td><td>%llu / %llu</td><td style=\"color:var(--muted);\">",
                iron_status_name(r->expected), iron_status_name(r->actual),
                (unsigned long long)r->insns, (unsigned long long)r->gas_used);
        html_escape_write(f, r->detail);
        fprintf(f, "</td><td><span class=\"pill %s\">%s</span></td></tr>\n",
                r->passed ? "p-ok" : "p-atk",
                r->passed ? (r->is_attack ? "BLOCKED" : "PASS") : "FAIL");
    }
    fprintf(f,
        "</tbody></table></div></section>\n"
        "<footer>Built by <a href=\"https://github.com/jdishongh3\">Jacob William Dishongh (@jdishongh3)</a> &bull; "
        "100%% Pure C11 &bull; Zero External Dependencies &bull; ASan + UBSan Verified.</footer>\n"
        "</div></body></html>\n"
    );

    return (fflush(f) == 0) && (ferror(f) == 0);
}

bool iron_write_html_report(const char *path, const IronChaosReport *chaos, const IronBenchReport *bench) {
    const size_t max_results = sizeof(chaos->results) / sizeof(chaos->results[0]);
    if (!path || path[0] == '\0' || !chaos || !bench || chaos->total > max_results) {
        return false;
    }

#if defined(__unix__) || defined(__APPLE__)
    struct stat lst;
    bool use_atomic = true;
    if (lstat(path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode)) {
            /* Refuse overwriting leaf symlinks to prevent symlink-clobber attacks */
            return false;
        }
        if (!S_ISREG(lst.st_mode)) {
            use_atomic = false;
        }
    } else if (errno != ENOENT) {
        return false;
    }

    if (use_atomic) {
        static const char suffix[] = ".ironvm.XXXXXX";
        size_t plen = strlen(path);
        if (plen > 4096u) {
            return false;
        }
        char *tmp_path = (char *)malloc(plen + sizeof(suffix));
        if (!tmp_path) {
            return false;
        }
        memcpy(tmp_path, path, plen);
        memcpy(tmp_path + plen, suffix, sizeof(suffix));

        int fd = mkstemp(tmp_path);
        if (fd < 0) {
            free(tmp_path);
            return false;
        }
        (void)fchmod(fd, 0644);
        FILE *f = fdopen(fd, "w");
        if (!f) {
            (void)close(fd);
            (void)unlink(tmp_path);
            free(tmp_path);
            return false;
        }

        bool ok = write_report_stream(f, chaos, bench);
        if (ok && fsync(fileno(f)) != 0 && errno != EINVAL && errno != EROFS) {
            ok = false;
        }
        if (fclose(f) != 0) {
            ok = false;
        }
        if (!ok || rename(tmp_path, path) != 0) {
            (void)unlink(tmp_path);
            free(tmp_path);
            return false;
        }
        free(tmp_path);
        return true;
    }
#endif

    FILE *f = fopen(path, "w");
    if (!f) {
        return false;
    }
    bool ok = write_report_stream(f, chaos, bench);
    if (fclose(f) != 0) {
        ok = false;
    }
    return ok;
}
