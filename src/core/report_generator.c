#include "sqlhelm.h"
#include <string.h>

void report_options_default(ReportOptions *options) {
    if (!options) return;
    options->include_raw_output = FALSE;
    options->include_evidence = TRUE;
    options->include_remediation = TRUE;
    options->include_configuration = TRUE;
}

const char *report_format_name(ReportFormat format) {
    switch (format) {
        case REPORT_HTML: return "HTML";
        case REPORT_TXT: return "Plain Text";
        case REPORT_JSON: return "JSON";
        case REPORT_CSV: return "CSV";
    }
    return "Report";
}

const char *report_format_extension(ReportFormat format) {
    switch (format) {
        case REPORT_HTML: return "html";
        case REPORT_TXT: return "txt";
        case REPORT_JSON: return "json";
        case REPORT_CSV: return "csv";
    }
    return "txt";
}

static void html_escape(GString *out, const char *text) {
    if (!text) return;
    for (const char *p = text; *p; p++) {
        switch (*p) {
            case '&': g_string_append(out, "&amp;"); break;
            case '<': g_string_append(out, "&lt;"); break;
            case '>': g_string_append(out, "&gt;"); break;
            case '"': g_string_append(out, "&quot;"); break;
            case '\'': g_string_append(out, "&#39;"); break;
            default: g_string_append_c(out, *p); break;
        }
    }
}

static void csv_field(GString *out, const char *text) {
    g_string_append_c(out, '"');
    if (text) {
        for (const char *p = text; *p; p++) {
            if (*p == '"') g_string_append(out, "\"\"");
            else g_string_append_c(out, *p);
        }
    }
    g_string_append_c(out, '"');
}

static void csv_row(GString *out, const char *section, const char *field, const char *value) {
    csv_field(out, section);
    g_string_append_c(out, ',');
    csv_field(out, field);
    g_string_append_c(out, ',');
    csv_field(out, value ? value : "");
    g_string_append(out, "\r\n");
}

static const char *project_name_or_default(const Project *project) {
    return (project && project->name && *project->name) ? project->name : "No project";
}

/* Sensitive option values must never appear in reports. */
static gboolean snapshot_flag_sensitive(const FlagDef *def) {
    if (!def) return FALSE;
    if (def->type == FLAG_SECRET) return TRUE;
    static const char *ids[] = { "cookie", "data", "header", "headers", "eval", NULL };
    for (int i = 0; ids[i]; i++) {
        if (g_strcmp0(def->id, ids[i]) == 0) return TRUE;
    }
    return FALSE;
}

/* Build human-readable lines for the enabled configuration snapshot. */
static GPtrArray *config_snapshot_lines(const ScanRun *scan) {
    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    if (!scan || !scan->config_node || !JSON_NODE_HOLDS_OBJECT(scan->config_node)) return lines;
    JsonObject *obj = json_node_get_object(scan->config_node);
    GList *members = json_object_get_members(obj);
    for (GList *l = members; l; l = l->next) {
        const char *id = l->data;
        JsonNode *mnode = json_object_get_member(obj, id);
        if (!mnode || !JSON_NODE_HOLDS_OBJECT(mnode)) continue;
        JsonObject *mo = json_node_get_object(mnode);
        gboolean enabled = FALSE;
        const char *value = "";
        if (json_object_has_member(mo, "enabled")) {
            JsonNode *en = json_object_get_member(mo, "enabled");
            if (en && JSON_NODE_HOLDS_VALUE(en) && json_node_get_value_type(en) == G_TYPE_BOOLEAN) enabled = json_node_get_boolean(en);
        }
        if (json_object_has_member(mo, "value")) {
            JsonNode *vn = json_object_get_member(mo, "value");
            if (vn && JSON_NODE_HOLDS_VALUE(vn) && json_node_get_value_type(vn) == G_TYPE_STRING) value = json_node_get_string(vn);
        }
        if (!enabled) continue;
        const FlagDef *def = flag_find_by_id(id);
        if (!def) continue;
        const char *opt = flag_primary_opt(def);
        if (def->is_bool) {
            g_ptr_array_add(lines, g_strdup_printf("%s  # %s", opt, def->description ? def->description : id));
        } else {
            char *shown = NULL;
            if (snapshot_flag_sensitive(def)) shown = g_strdup("********");
            else shown = g_strdup(value);
            g_ptr_array_add(lines, g_strdup_printf("%s=%s  # %s", opt, shown ? shown : "", def->description ? def->description : id));
            g_free(shown);
        }
    }
    g_list_free(members);
    return lines;
}

static char *config_snapshot_text(const ScanRun *scan) {
    GPtrArray *lines = config_snapshot_lines(scan);
    GString *s = g_string_new(NULL);
    for (guint i = 0; i < lines->len; i++) {
        g_string_append(s, (char *)g_ptr_array_index(lines, i));
        g_string_append_c(s, '\n');
    }
    g_ptr_array_free(lines, TRUE);
    if (s->len == 0 && scan && scan->display_command) g_string_append_printf(s, "%s\n", scan->display_command);
    return g_string_free(s, FALSE);
}

static const char *scan_status_label(const ScanRun *scan) {
    return scan && scan->status ? scan->status : "unknown";
}

static const char *scan_risk_label(const ScanRun *scan) {
    if (scan && scan->result && scan->result->risk_level) return scan->result->risk_level;
    return "None";
}

/* ------------------------------------------------------------------------- */
/* TXT                                                                       */
/* ------------------------------------------------------------------------- */

static char *generate_txt(const ScanRun *scan, const Project *project, const ReportOptions *opt) {
    GString *s = g_string_new(NULL);
    char *ts = format_timestamp_iso(realtime_now());
    g_string_append(s, "SQLHelm - Scan Report\n");
    g_string_append(s, "===========================\n\n");
    g_string_append_printf(s, "Generated: %s\n", ts);
    g_free(ts);
    g_string_append_printf(s, "Project: %s\n", project_name_or_default(project));
    if (project && project->description && *project->description) g_string_append_printf(s, "Project description: %s\n", project->description);
    g_string_append_printf(s, "Scope / authorization statement: %s\n",
                           project && project->scope_statement && *project->scope_statement ? project->scope_statement : "(not recorded)");
    g_string_append_printf(s, "Authorization declared in project: %s\n",
                           project && project->authorization_declared ? "yes" : "no");
    g_string_append_printf(s, "Scan authorization statement: %s\n",
                           scan->scope_statement && *scan->scope_statement ? scan->scope_statement : "(not recorded)");
    g_string_append(s, "\nTarget\n------\n");
    g_string_append_printf(s, "Target URL: %s\n", scan->target_url && *scan->target_url ? scan->target_url : "(not recorded)");
    g_string_append_printf(s, "Scan ID: %s\n", scan->id ? scan->id : "");
    g_string_append_printf(s, "Status: %s\n", scan_status_label(scan));
    char *started = format_timestamp_iso(scan->started_at);
    char *ended = scan->ended_at > 0 ? format_timestamp_iso(scan->ended_at) : g_strdup("(not finished)");
    char *dur = format_duration(scan->duration_ms);
    g_string_append_printf(s, "Started: %s\nEnded: %s\nDuration: %s\n", started, ended, dur);
    g_free(started); g_free(ended); g_free(dur);
    if (scan->exit_code_valid) g_string_append_printf(s, "Exit code: %d\n", scan->exit_code);
    if (scan->error_message && *scan->error_message) g_string_append_printf(s, "Error: %s\n", scan->error_message);
    g_string_append_printf(s, "Risk rating: %s\n", scan_risk_label(scan));
    if (scan->result) {
        if (scan->result->http_requests > 0) g_string_append_printf(s, "HTTP requests reported by sqlmap: %d\n", scan->result->http_requests);
        if (scan->result->dbms && *scan->result->dbms) g_string_append_printf(s, "DBMS: %s\n", scan->result->dbms);
        if (scan->result->web_server && *scan->result->web_server) g_string_append_printf(s, "Web server OS: %s\n", scan->result->web_server);
        if (scan->result->banner && *scan->result->banner) g_string_append_printf(s, "Banner: %s\n", scan->result->banner);
        if (scan->result->current_user && *scan->result->current_user) g_string_append_printf(s, "Current DB user: %s\n", scan->result->current_user);
        if (scan->result->current_db && *scan->result->current_db) g_string_append_printf(s, "Current database: %s\n", scan->result->current_db);
        if (scan->result->output_dir && *scan->result->output_dir) g_string_append_printf(s, "Output directory: %s\n", scan->result->output_dir);
    }

    g_string_append(s, "\nFindings\n--------\n");
    if (scan->result && scan->result->findings->len > 0) {
        for (guint i = 0; i < scan->result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(scan->result->findings, i);
            g_string_append_printf(s, "[%s] %s %s\n", f->confirmed ? "CONFIRMED" : "POTENTIAL",
                                   f->location ? f->location : "", f->parameter ? f->parameter : "");
            if (f->technique && *f->technique) g_string_append_printf(s, "  Technique: %s\n", f->technique);
            if (f->title && *f->title) g_string_append_printf(s, "  Title: %s\n", f->title);
            if (f->payload && *f->payload) g_string_append_printf(s, "  Payload: %s\n", f->payload);
            if (f->evidence && *f->evidence) g_string_append_printf(s, "  Evidence: %s\n", f->evidence);
            g_string_append_c(s, '\n');
        }
    } else {
        g_string_append(s, "No SQL injection findings were parsed from this scan.\n");
    }

    if (scan->result && scan->result->failures->len > 0) {
        g_string_append(s, "\nFailed checks and errors\n------------------------\n");
        for (guint i = 0; i < scan->result->failures->len; i++) {
            g_string_append_printf(s, "- %s\n", (char *)g_ptr_array_index(scan->result->failures, i));
        }
    }
    if (scan->result && scan->result->databases->len > 0) {
        g_string_append(s, "\nDatabases\n---------\n");
        for (guint i = 0; i < scan->result->databases->len; i++) {
            g_string_append_printf(s, "- %s\n", (char *)g_ptr_array_index(scan->result->databases, i));
        }
    }
    if (scan->result && scan->result->tables->len > 0) {
        g_string_append(s, "\nEnumerated tables\n-----------------\n");
        for (guint i = 0; i < scan->result->tables->len; i++) {
            TableRef *t = g_ptr_array_index(scan->result->tables, i);
            g_string_append_printf(s, "- %s.%s\n", t->database ? t->database : "", t->table ? t->table : "");
        }
    }
    if (scan->result && scan->result->columns->len > 0) {
        g_string_append(s, "\nEnumerated columns\n------------------\n");
        for (guint i = 0; i < scan->result->columns->len; i++) {
            ColumnRef *c = g_ptr_array_index(scan->result->columns, i);
            g_string_append_printf(s, "- %s.%s.%s (%s)\n", c->database ? c->database : "", c->table ? c->table : "",
                                   c->column ? c->column : "", c->type ? c->type : "");
        }
    }

    if (opt->include_evidence && scan->result && scan->result->evidence->len > 0) {
        g_string_append(s, "\nEvidence\n--------\n");
        for (guint i = 0; i < scan->result->evidence->len; i++) {
            EvidenceItem *e = g_ptr_array_index(scan->result->evidence, i);
            g_string_append_printf(s, "### %s\n%s\n\n", e->label ? e->label : "Evidence", e->content ? e->content : "");
        }
    }
    if (opt->include_remediation) {
        char *rem = results_remediation_text(scan->result, FALSE);
        g_string_append(s, "\nRemediation\n-----------\n");
        g_string_append(s, rem ? rem : "");
        g_free(rem);
    }
    if (opt->include_configuration) {
        g_string_append(s, "\nScan configuration\n------------------\n");
        g_string_append_printf(s, "Command: %s\n", scan->display_command ? scan->display_command : "");
        char *cfg = config_snapshot_text(scan);
        g_string_append(s, cfg);
        g_free(cfg);
    }
    if (opt->include_raw_output) {
        g_string_append(s, "\nRaw sqlmap output\n-----------------\n");
        g_string_append(s, scan->output ? scan->output : "(no output captured)");
        g_string_append_c(s, '\n');
    }
    return g_string_free(s, FALSE);
}

/* ------------------------------------------------------------------------- */
/* HTML                                                                      */
/* ------------------------------------------------------------------------- */

static char *generate_html(const ScanRun *scan, const Project *project, const ReportOptions *opt) {
    GString *s = g_string_new(NULL);
    char *gen_ts = format_timestamp_iso(realtime_now());
    g_string_append(s,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>SQLHelm Report</title>\n<style>\n"
        "body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#101216;color:#e6e9ef;margin:0;padding:32px;line-height:1.5;}\n"
        "main{max-width:980px;margin:0 auto;background:#171b22;border:1px solid #2a313d;border-radius:10px;padding:28px 32px;}\n"
        "h1{color:#4dd8e6;font-size:26px;margin-top:0;} h2{color:#8fd3ff;border-bottom:1px solid #2a313d;padding-bottom:6px;margin-top:32px;font-size:19px;}\n"
        "h3{color:#c7d0dd;font-size:15px;margin-bottom:6px;} table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px;}\n"
        "th,td{border:1px solid #2a313d;padding:8px 10px;text-align:left;vertical-align:top;} th{background:#1d232d;color:#9fb0c6;}\n"
        "code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:#101216;border-radius:6px;}\n"
        "code{padding:2px 5px;color:#ffd479;} pre{padding:14px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;border:1px solid #2a313d;}\n"
        ".badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;}\n"
        ".ok{background:#163a2a;color:#5ee08a;} .warn{background:#3d3218;color:#ffbf47;} .bad{background:#3d1c20;color:#ff6b78;} .info{background:#1c2c40;color:#7fc4ff;}\n"
        ".meta{color:#93a1b5;font-size:13px;} .muted{color:#7b8798;} ul{padding-left:22px;} li{margin-bottom:6px;}\n"
        "footer{margin-top:30px;color:#6f7b8c;font-size:12px;border-top:1px solid #2a313d;padding-top:12px;}\n"
        "</style>\n</head>\n<body>\n<main>\n");

    g_string_append(s, "<h1>SQLHelm &mdash; Scan Report</h1>\n");
    g_string_append(s, "<p class=\"meta\">Generated: ");
    html_escape(s, gen_ts);
    g_string_append(s, "</p>\n");
    g_free(gen_ts);

    /* Project and scope */
    g_string_append(s, "<h2>Project &amp; Scope</h2>\n<table>\n");
    g_string_append(s, "<tr><th>Project</th><td>"); html_escape(s, project_name_or_default(project)); g_string_append(s, "</td></tr>\n");
    if (project && project->description && *project->description) {
        g_string_append(s, "<tr><th>Description</th><td>"); html_escape(s, project->description); g_string_append(s, "</td></tr>\n");
    }
    g_string_append(s, "<tr><th>Scope statement</th><td>");
    html_escape(s, project && project->scope_statement && *project->scope_statement ? project->scope_statement : "(not recorded)");
    g_string_append(s, "</td></tr>\n");
    g_string_append(s, "<tr><th>Authorization declared</th><td>");
    g_string_append(s, project && project->authorization_declared ? "<span class=\"badge ok\">Yes</span>" : "<span class=\"badge warn\">Not recorded</span>");
    g_string_append(s, "</td></tr>\n");
    g_string_append(s, "<tr><th>Scan authorization statement</th><td>");
    html_escape(s, scan->scope_statement && *scan->scope_statement ? scan->scope_statement : "(not recorded)");
    g_string_append(s, "</td></tr>\n</table>\n");

    /* Target and scan metadata */
    g_string_append(s, "<h2>Target &amp; Scan</h2>\n<table>\n");
    g_string_append(s, "<tr><th>Target URL</th><td><code>");
    html_escape(s, scan->target_url && *scan->target_url ? scan->target_url : "(not recorded)");
    g_string_append(s, "</code></td></tr>\n");
    g_string_append(s, "<tr><th>Scan ID</th><td><code>"); html_escape(s, scan->id ? scan->id : ""); g_string_append(s, "</code></td></tr>\n");
    g_string_append(s, "<tr><th>Status</th><td>"); html_escape(s, scan_status_label(scan)); g_string_append(s, "</td></tr>\n");
    char *started = format_timestamp_iso(scan->started_at);
    char *ended = scan->ended_at > 0 ? format_timestamp_iso(scan->ended_at) : g_strdup("(not finished)");
    char *dur = format_duration(scan->duration_ms);
    g_string_append(s, "<tr><th>Started</th><td>"); html_escape(s, started); g_string_append(s, "</td></tr>\n");
    g_string_append(s, "<tr><th>Ended</th><td>"); html_escape(s, ended); g_string_append(s, "</td></tr>\n");
    g_string_append(s, "<tr><th>Duration</th><td>"); html_escape(s, dur); g_string_append(s, "</td></tr>\n");
    g_free(started); g_free(ended); g_free(dur);
    if (scan->exit_code_valid) g_string_append_printf(s, "<tr><th>Exit code</th><td>%d</td></tr>\n", scan->exit_code);
    if (scan->error_message && *scan->error_message) {
        g_string_append(s, "<tr><th>Error</th><td>"); html_escape(s, scan->error_message); g_string_append(s, "</td></tr>\n");
    }
    const char *risk = scan_risk_label(scan);
    const char *risk_class = g_strcmp0(risk, "Critical") == 0 ? "bad" : g_strcmp0(risk, "High") == 0 ? "bad" :
                             g_strcmp0(risk, "Medium") == 0 ? "warn" : g_strcmp0(risk, "Low") == 0 ? "info" : "ok";
    g_string_append(s, "<tr><th>Risk rating</th><td><span class=\"badge ");
    g_string_append(s, risk_class);
    g_string_append(s, "\">");
    html_escape(s, risk);
    g_string_append(s, "</span></td></tr>\n");
    if (scan->result) {
        if (scan->result->dbms && *scan->result->dbms) {
            g_string_append(s, "<tr><th>DBMS</th><td>"); html_escape(s, scan->result->dbms); g_string_append(s, "</td></tr>\n");
        }
        if (scan->result->web_server && *scan->result->web_server) {
            g_string_append(s, "<tr><th>Web server OS</th><td>"); html_escape(s, scan->result->web_server); g_string_append(s, "</td></tr>\n");
        }
        if (scan->result->banner && *scan->result->banner) {
            g_string_append(s, "<tr><th>Banner</th><td>"); html_escape(s, scan->result->banner); g_string_append(s, "</td></tr>\n");
        }
        if (scan->result->current_user && *scan->result->current_user) {
            g_string_append(s, "<tr><th>Current DB user</th><td>"); html_escape(s, scan->result->current_user); g_string_append(s, "</td></tr>\n");
        }
        if (scan->result->current_db && *scan->result->current_db) {
            g_string_append(s, "<tr><th>Current database</th><td>"); html_escape(s, scan->result->current_db); g_string_append(s, "</td></tr>\n");
        }
        if (scan->result->http_requests > 0) {
            g_string_append_printf(s, "<tr><th>HTTP requests reported by sqlmap</th><td>%d</td></tr>\n", scan->result->http_requests);
        }
        if (scan->result->output_dir && *scan->result->output_dir) {
            g_string_append(s, "<tr><th>Output directory</th><td><code>"); html_escape(s, scan->result->output_dir); g_string_append(s, "</code></td></tr>\n");
        }
    }
    g_string_append(s, "</table>\n");

    /* Findings */
    g_string_append(s, "<h2>Findings</h2>\n");
    if (scan->result && scan->result->findings->len > 0) {
        g_string_append(s, "<table>\n<tr><th>Status</th><th>Parameter</th><th>Technique</th><th>Title</th><th>Payload</th><th>Evidence</th></tr>\n");
        for (guint i = 0; i < scan->result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(scan->result->findings, i);
            g_string_append(s, "<tr><td>");
            g_string_append(s, f->confirmed ? "<span class=\"badge bad\">CONFIRMED</span>" : "<span class=\"badge warn\">POTENTIAL</span>");
            g_string_append(s, "</td><td><code>");
            if (f->location && *f->location) { html_escape(s, f->location); g_string_append_c(s, ' '); }
            html_escape(s, f->parameter ? f->parameter : "");
            g_string_append(s, "</code></td><td>"); html_escape(s, f->technique ? f->technique : ""); g_string_append(s, "</td><td>");
            html_escape(s, f->title ? f->title : ""); g_string_append(s, "</td><td><code>");
            html_escape(s, f->payload ? f->payload : ""); g_string_append(s, "</code></td><td>");
            html_escape(s, f->evidence ? f->evidence : ""); g_string_append(s, "</td></tr>\n");
        }
        g_string_append(s, "</table>\n");
    } else {
        g_string_append(s, "<p class=\"muted\">No SQL injection findings were parsed from this scan.</p>\n");
    }

    if (scan->result && scan->result->failures->len > 0) {
        g_string_append(s, "<h2>Failed Checks &amp; Errors</h2>\n<ul>\n");
        for (guint i = 0; i < scan->result->failures->len; i++) {
            g_string_append(s, "<li>"); html_escape(s, g_ptr_array_index(scan->result->failures, i)); g_string_append(s, "</li>\n");
        }
        g_string_append(s, "</ul>\n");
    }
    if (scan->result && (scan->result->databases->len > 0 || scan->result->tables->len > 0 || scan->result->columns->len > 0)) {
        g_string_append(s, "<h2>Enumerated Metadata</h2>\n");
        if (scan->result->databases->len > 0) {
            g_string_append(s, "<h3>Databases</h3><ul>\n");
            for (guint i = 0; i < scan->result->databases->len; i++) {
                g_string_append(s, "<li><code>"); html_escape(s, g_ptr_array_index(scan->result->databases, i)); g_string_append(s, "</code></li>\n");
            }
            g_string_append(s, "</ul>\n");
        }
        if (scan->result->tables->len > 0) {
            g_string_append(s, "<h3>Tables</h3><ul>\n");
            for (guint i = 0; i < scan->result->tables->len; i++) {
                TableRef *t = g_ptr_array_index(scan->result->tables, i);
                g_string_append(s, "<li><code>");
                html_escape(s, t->database ? t->database : "");
                g_string_append(s, ".");
                html_escape(s, t->table ? t->table : "");
                g_string_append(s, "</code></li>\n");
            }
            g_string_append(s, "</ul>\n");
        }
        if (scan->result->columns->len > 0) {
            g_string_append(s, "<h3>Columns</h3><ul>\n");
            for (guint i = 0; i < scan->result->columns->len; i++) {
                ColumnRef *c = g_ptr_array_index(scan->result->columns, i);
                g_string_append(s, "<li><code>");
                html_escape(s, c->database ? c->database : "");
                g_string_append(s, ".");
                html_escape(s, c->table ? c->table : "");
                g_string_append(s, ".");
                html_escape(s, c->column ? c->column : "");
                g_string_append(s, "</code> ");
                html_escape(s, c->type ? c->type : "");
                g_string_append(s, "</li>\n");
            }
            g_string_append(s, "</ul>\n");
        }
    }

    if (opt->include_evidence && scan->result && scan->result->evidence->len > 0) {
        g_string_append(s, "<h2>Evidence</h2>\n");
        for (guint i = 0; i < scan->result->evidence->len; i++) {
            EvidenceItem *e = g_ptr_array_index(scan->result->evidence, i);
            g_string_append(s, "<h3>"); html_escape(s, e->label ? e->label : "Evidence"); g_string_append(s, "</h3>\n<pre>");
            html_escape(s, e->content ? e->content : "");
            g_string_append(s, "</pre>\n");
        }
    }
    if (opt->include_remediation) {
        char *rem = results_remediation_text(scan->result, TRUE);
        g_string_append(s, "<h2>Remediation</h2>\n");
        g_string_append(s, rem ? rem : "");
        g_free(rem);
    }
    if (opt->include_configuration) {
        g_string_append(s, "<h2>Scan Configuration</h2>\n<p><strong>Command:</strong></p>\n<pre>");
        html_escape(s, scan->display_command ? scan->display_command : "");
        g_string_append(s, "</pre>\n");
        char *cfg = config_snapshot_text(scan);
        if (cfg && *cfg) {
            g_string_append(s, "<p><strong>Enabled options:</strong></p>\n<pre>");
            html_escape(s, cfg);
            g_string_append(s, "</pre>\n");
        }
        g_free(cfg);
    }
    if (opt->include_raw_output) {
        g_string_append(s, "<h2>Raw sqlmap Output</h2>\n<pre>");
        html_escape(s, scan->output ? scan->output : "(no output captured)");
        g_string_append(s, "</pre>\n");
    }
    g_string_append(s, "<footer>Generated locally by SQLHelm " SQLHELM_VERSION ". No telemetry or external resources are used in this report.</footer>\n</main>\n</body>\n</html>\n");
    return g_string_free(s, FALSE);
}

/* ------------------------------------------------------------------------- */
/* JSON                                                                      */
/* ------------------------------------------------------------------------- */

static void json_add_finding_objects(JsonBuilder *b, const ScanResult *r) {
    for (guint i = 0; r && r->findings && i < r->findings->len; i++) {
        InjectionFinding *f = g_ptr_array_index(r->findings, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "parameter"); json_builder_add_string_value(b, f->parameter ? f->parameter : "");
        json_builder_set_member_name(b, "location"); json_builder_add_string_value(b, f->location ? f->location : "");
        json_builder_set_member_name(b, "technique"); json_builder_add_string_value(b, f->technique ? f->technique : "");
        json_builder_set_member_name(b, "title"); json_builder_add_string_value(b, f->title ? f->title : "");
        json_builder_set_member_name(b, "payload"); json_builder_add_string_value(b, f->payload ? f->payload : "");
        json_builder_set_member_name(b, "confirmed"); json_builder_add_boolean_value(b, f->confirmed);
        json_builder_set_member_name(b, "evidence"); json_builder_add_string_value(b, f->evidence ? f->evidence : "");
        json_builder_end_object(b);
    }
}

static void json_add_evidence_objects(JsonBuilder *b, const ScanResult *r) {
    for (guint i = 0; r && r->evidence && i < r->evidence->len; i++) {
        EvidenceItem *e = g_ptr_array_index(r->evidence, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "label"); json_builder_add_string_value(b, e->label ? e->label : "");
        json_builder_set_member_name(b, "content"); json_builder_add_string_value(b, e->content ? e->content : "");
        json_builder_end_object(b);
    }
}

static char *generate_json(const ScanRun *scan, const Project *project, const ReportOptions *opt) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "generator");
    json_builder_add_string_value(b, SQLHELM_APP_NAME " " SQLHELM_VERSION);
    json_builder_set_member_name(b, "generated_at");
    char *ts = format_timestamp_iso(realtime_now());
    json_builder_add_string_value(b, ts);
    g_free(ts);

    json_builder_set_member_name(b, "project");
    if (project) {
        /* Only expose project details; omit targets/params so credentials and request bodies never leak into reports. */
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "id"); json_builder_add_string_value(b, project->id ? project->id : "");
        json_builder_set_member_name(b, "name"); json_builder_add_string_value(b, project->name ? project->name : "");
        json_builder_set_member_name(b, "description"); json_builder_add_string_value(b, project->description ? project->description : "");
        json_builder_set_member_name(b, "scope_statement"); json_builder_add_string_value(b, project->scope_statement ? project->scope_statement : "");
        json_builder_set_member_name(b, "authorization_declared"); json_builder_add_boolean_value(b, project->authorization_declared);
        json_builder_end_object(b);
    } else {
        json_builder_add_null_value(b);
    }

    json_builder_set_member_name(b, "scan");
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "id"); json_builder_add_string_value(b, scan->id ? scan->id : "");
    json_builder_set_member_name(b, "project_id"); json_builder_add_string_value(b, scan->project_id ? scan->project_id : "");
    json_builder_set_member_name(b, "target_url"); json_builder_add_string_value(b, scan->target_url ? scan->target_url : "");
    json_builder_set_member_name(b, "command"); json_builder_add_string_value(b, scan->display_command ? scan->display_command : "");
    json_builder_set_member_name(b, "argv");
    json_builder_begin_array(b);
    GPtrArray *masked_argv = command_argv_masked_array(scan->argv);
    for (guint i = 0; masked_argv && i < masked_argv->len; i++) {
        const char *a = g_ptr_array_index(masked_argv, i);
        if (a) json_builder_add_string_value(b, a);
    }
    if (masked_argv) g_ptr_array_free(masked_argv, TRUE);
    json_builder_end_array(b);
    json_builder_set_member_name(b, "started_at"); json_builder_add_int_value(b, scan->started_at);
    json_builder_set_member_name(b, "ended_at"); json_builder_add_int_value(b, scan->ended_at);
    json_builder_set_member_name(b, "duration_ms"); json_builder_add_int_value(b, (gint64)scan->duration_ms);
    json_builder_set_member_name(b, "status"); json_builder_add_string_value(b, scan->status ? scan->status : "unknown");
    json_builder_set_member_name(b, "exit_code"); json_builder_add_int_value(b, scan->exit_code);
    json_builder_set_member_name(b, "exit_code_valid"); json_builder_add_boolean_value(b, scan->exit_code_valid);
    json_builder_set_member_name(b, "output_dir"); json_builder_add_string_value(b, scan->output_dir ? scan->output_dir : "");
    json_builder_set_member_name(b, "scope_statement"); json_builder_add_string_value(b, scan->scope_statement ? scan->scope_statement : "");
    json_builder_set_member_name(b, "error_message"); json_builder_add_string_value(b, scan->error_message ? scan->error_message : "");
    json_builder_set_member_name(b, "risk_rating"); json_builder_add_string_value(b, scan_risk_label(scan));
    json_builder_set_member_name(b, "result");
    if (scan->result) {
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "dbms"); json_builder_add_string_value(b, scan->result->dbms ? scan->result->dbms : "");
        json_builder_set_member_name(b, "web_server"); json_builder_add_string_value(b, scan->result->web_server ? scan->result->web_server : "");
        json_builder_set_member_name(b, "current_db"); json_builder_add_string_value(b, scan->result->current_db ? scan->result->current_db : "");
        json_builder_set_member_name(b, "current_user"); json_builder_add_string_value(b, scan->result->current_user ? scan->result->current_user : "");
        json_builder_set_member_name(b, "banner"); json_builder_add_string_value(b, scan->result->banner ? scan->result->banner : "");
        json_builder_set_member_name(b, "output_dir"); json_builder_add_string_value(b, scan->result->output_dir ? scan->result->output_dir : "");
        json_builder_set_member_name(b, "risk_level"); json_builder_add_string_value(b, scan->result->risk_level ? scan->result->risk_level : "None");
        json_builder_set_member_name(b, "http_requests"); json_builder_add_int_value(b, scan->result->http_requests);
        json_builder_set_member_name(b, "findings");
        json_builder_begin_array(b);
        for (guint i = 0; i < scan->result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(scan->result->findings, i);
            json_builder_begin_object(b);
            json_builder_set_member_name(b, "parameter"); json_builder_add_string_value(b, f->parameter ? f->parameter : "");
            json_builder_set_member_name(b, "location"); json_builder_add_string_value(b, f->location ? f->location : "");
            json_builder_set_member_name(b, "technique"); json_builder_add_string_value(b, f->technique ? f->technique : "");
            json_builder_set_member_name(b, "title"); json_builder_add_string_value(b, f->title ? f->title : "");
            json_builder_set_member_name(b, "payload"); json_builder_add_string_value(b, f->payload ? f->payload : "");
            json_builder_set_member_name(b, "confirmed"); json_builder_add_boolean_value(b, f->confirmed);
            json_builder_set_member_name(b, "evidence"); json_builder_add_string_value(b, f->evidence ? f->evidence : "");
            json_builder_end_object(b);
        }
        json_builder_end_array(b);
        const struct { const char *name; GPtrArray *arr; } arrs[] = {
            { "databases", scan->result->databases },
            { "failures", scan->result->failures },
            { "info_lines", scan->result->info_lines },
        };
        for (gsize k = 0; k < G_N_ELEMENTS(arrs); k++) {
            json_builder_set_member_name(b, arrs[k].name);
            json_builder_begin_array(b);
            for (guint i = 0; arrs[k].arr && i < arrs[k].arr->len; i++) {
                json_builder_add_string_value(b, (char *)g_ptr_array_index(arrs[k].arr, i));
            }
            json_builder_end_array(b);
        }
        json_builder_set_member_name(b, "tables");
        json_builder_begin_array(b);
        for (guint i = 0; i < scan->result->tables->len; i++) {
            TableRef *t = g_ptr_array_index(scan->result->tables, i);
            json_builder_begin_object(b);
            json_builder_set_member_name(b, "database"); json_builder_add_string_value(b, t->database ? t->database : "");
            json_builder_set_member_name(b, "table"); json_builder_add_string_value(b, t->table ? t->table : "");
            json_builder_end_object(b);
        }
        json_builder_end_array(b);
        json_builder_set_member_name(b, "columns");
        json_builder_begin_array(b);
        for (guint i = 0; i < scan->result->columns->len; i++) {
            ColumnRef *c = g_ptr_array_index(scan->result->columns, i);
            json_builder_begin_object(b);
            json_builder_set_member_name(b, "database"); json_builder_add_string_value(b, c->database ? c->database : "");
            json_builder_set_member_name(b, "table"); json_builder_add_string_value(b, c->table ? c->table : "");
            json_builder_set_member_name(b, "column"); json_builder_add_string_value(b, c->column ? c->column : "");
            json_builder_set_member_name(b, "type"); json_builder_add_string_value(b, c->type ? c->type : "");
            json_builder_end_object(b);
        }
        json_builder_end_array(b);
        if (opt->include_evidence) {
            json_builder_set_member_name(b, "evidence");
            json_builder_begin_array(b);
            for (guint i = 0; i < scan->result->evidence->len; i++) {
                EvidenceItem *e = g_ptr_array_index(scan->result->evidence, i);
                json_builder_begin_object(b);
                json_builder_set_member_name(b, "label"); json_builder_add_string_value(b, e->label ? e->label : "");
                json_builder_set_member_name(b, "content"); json_builder_add_string_value(b, e->content ? e->content : "");
                json_builder_end_object(b);
            }
            json_builder_end_array(b);
        }
        if (opt->include_remediation) {
            char *rem = results_remediation_text(scan->result, FALSE);
            json_builder_set_member_name(b, "remediation");
            json_builder_add_string_value(b, rem ? rem : "");
            g_free(rem);
        }
        json_builder_end_object(b);
    } else {
        json_builder_add_null_value(b);
    }
    json_builder_end_object(b); /* scan */

    /* Top-level report members for consumers that do not inspect the nested scan object. */
    json_builder_set_member_name(b, "findings");
    json_builder_begin_array(b);
    json_add_finding_objects(b, scan->result);
    json_builder_end_array(b);

    json_builder_set_member_name(b, "evidence");
    json_builder_begin_array(b);
    if (opt->include_evidence) json_add_evidence_objects(b, scan->result);
    json_builder_end_array(b);

    if (opt->include_remediation) {
        char *rem = results_remediation_text(scan->result, FALSE);
        json_builder_set_member_name(b, "remediation");
        json_builder_add_string_value(b, rem ? rem : "");
        g_free(rem);
    }
    if (opt->include_configuration) {
        json_builder_set_member_name(b, "configuration");
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "command");
        json_builder_add_string_value(b, scan->display_command ? scan->display_command : "");
        json_builder_set_member_name(b, "flags");
        json_builder_begin_array(b);
        GPtrArray *cfg_lines = config_snapshot_lines(scan);
        for (guint i = 0; i < cfg_lines->len; i++) {
            json_builder_add_string_value(b, (char *)g_ptr_array_index(cfg_lines, i));
        }
        g_ptr_array_free(cfg_lines, TRUE);
        json_builder_end_array(b);
        json_builder_end_object(b);
    }
    if (opt->include_raw_output) {
        json_builder_set_member_name(b, "raw_output");
        json_builder_add_string_value(b, scan->output ? scan->output : "");
    }
    json_builder_end_object(b); /* root */

    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_pretty(gen, TRUE);
    json_generator_set_root(gen, root);
    char *data = json_generator_to_data(gen, NULL);
    g_object_unref(gen);
    json_node_free(root);
    return data;
}

/* ------------------------------------------------------------------------- */
/* CSV                                                                       */
/* ------------------------------------------------------------------------- */

static char *generate_csv(const ScanRun *scan, const Project *project, const ReportOptions *opt) {
    GString *s = g_string_new(NULL);
    csv_row(s, "Section", "Field", "Value");
    csv_row(s, "Project", "Name", project_name_or_default(project));
    if (project) {
        csv_row(s, "Project", "Description", project->description ? project->description : "");
        csv_row(s, "Project", "Scope statement", project->scope_statement ? project->scope_statement : "");
        csv_row(s, "Project", "Authorization declared", project->authorization_declared ? "yes" : "no");
    }
    csv_row(s, "Scope", "Scan authorization statement", scan->scope_statement ? scan->scope_statement : "");
    csv_row(s, "Target", "URL", scan->target_url ? scan->target_url : "");
    csv_row(s, "Scan", "ID", scan->id ? scan->id : "");
    csv_row(s, "Scan", "Status", scan_status_label(scan));
    char *ts = format_timestamp_iso(scan->started_at);
    csv_row(s, "Scan", "Started", ts);
    g_free(ts);
    ts = scan->ended_at > 0 ? format_timestamp_iso(scan->ended_at) : g_strdup("");
    csv_row(s, "Scan", "Ended", ts);
    g_free(ts);
    ts = format_duration(scan->duration_ms);
    csv_row(s, "Scan", "Duration", ts);
    g_free(ts);
    if (scan->exit_code_valid) {
        char *code = g_strdup_printf("%d", scan->exit_code);
        csv_row(s, "Scan", "Exit code", code);
        g_free(code);
    }
    csv_row(s, "Scan", "Risk rating", scan_risk_label(scan));
    if (scan->error_message && *scan->error_message) csv_row(s, "Scan", "Error", scan->error_message);
    if (scan->result) {
        csv_row(s, "Target", "DBMS", scan->result->dbms ? scan->result->dbms : "");
        csv_row(s, "Target", "Web server OS", scan->result->web_server ? scan->result->web_server : "");
        csv_row(s, "Target", "Banner", scan->result->banner ? scan->result->banner : "");
        csv_row(s, "Target", "Current DB user", scan->result->current_user ? scan->result->current_user : "");
        csv_row(s, "Target", "Current database", scan->result->current_db ? scan->result->current_db : "");
        csv_row(s, "Scan", "Output directory", scan->result->output_dir ? scan->result->output_dir : "");
        if (scan->result->http_requests > 0) {
            char *reqs = g_strdup_printf("%d", scan->result->http_requests);
            csv_row(s, "Scan", "HTTP requests", reqs);
            g_free(reqs);
        }
        for (guint i = 0; i < scan->result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(scan->result->findings, i);
            GString *val = g_string_new(NULL);
            g_string_append_printf(val, "%s %s", f->location ? f->location : "", f->parameter ? f->parameter : "");
            if (f->technique && *f->technique) g_string_append_printf(val, " | %s", f->technique);
            if (f->title && *f->title) g_string_append_printf(val, " | %s", f->title);
            if (f->payload && *f->payload) g_string_append_printf(val, " | Payload: %s", f->payload);
            if (f->evidence && *f->evidence) g_string_append_printf(val, " | %s", f->evidence);
            csv_row(s, "Finding", f->confirmed ? "Confirmed" : "Potential", val->str);
            g_string_free(val, TRUE);
        }
        for (guint i = 0; i < scan->result->databases->len; i++) {
            csv_row(s, "Database", "Available", (char *)g_ptr_array_index(scan->result->databases, i));
        }
        for (guint i = 0; i < scan->result->tables->len; i++) {
            TableRef *t = g_ptr_array_index(scan->result->tables, i);
            char *val = g_strdup_printf("%s.%s", t->database ? t->database : "", t->table ? t->table : "");
            csv_row(s, "Table", "Enumerated", val);
            g_free(val);
        }
        for (guint i = 0; i < scan->result->columns->len; i++) {
            ColumnRef *c = g_ptr_array_index(scan->result->columns, i);
            char *val = g_strdup_printf("%s.%s.%s (%s)", c->database ? c->database : "", c->table ? c->table : "",
                                         c->column ? c->column : "", c->type ? c->type : "");
            csv_row(s, "Column", "Enumerated", val);
            g_free(val);
        }
        for (guint i = 0; i < scan->result->failures->len; i++) {
            csv_row(s, "Failed check", "Message", (char *)g_ptr_array_index(scan->result->failures, i));
        }
        if (opt->include_evidence) {
            for (guint i = 0; i < scan->result->evidence->len; i++) {
                EvidenceItem *e = g_ptr_array_index(scan->result->evidence, i);
                csv_row(s, "Evidence", e->label ? e->label : "", e->content ? e->content : "");
            }
        }
    }
    if (opt->include_remediation) {
        char *rem = results_remediation_text(scan->result, FALSE);
        csv_row(s, "Remediation", "Recommendations", rem ? rem : "");
        g_free(rem);
    }
    if (opt->include_configuration) {
        csv_row(s, "Configuration", "Command", scan->display_command ? scan->display_command : "");
        char *cfg = config_snapshot_text(scan);
        csv_row(s, "Configuration", "Enabled options", cfg ? cfg : "");
        g_free(cfg);
    }
    if (opt->include_raw_output) {
        csv_row(s, "Raw output", "sqlmap stdout/stderr", scan->output ? scan->output : "");
    }
    return g_string_free(s, FALSE);
}

char *report_generate(const ScanRun *scan, const Project *project, ReportFormat format, const ReportOptions *options) {
    if (!scan) return g_strdup("");
    ReportOptions defaults;
    report_options_default(&defaults);
    const ReportOptions *opt = options ? options : &defaults;
    switch (format) {
        case REPORT_HTML: return generate_html(scan, project, opt);
        case REPORT_JSON: return generate_json(scan, project, opt);
        case REPORT_CSV: return generate_csv(scan, project, opt);
        case REPORT_TXT:
        default: return generate_txt(scan, project, opt);
    }
}
