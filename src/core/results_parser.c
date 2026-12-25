#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

/* ------------------------------------------------------------------------- */
/* Constructors / destructors                                                */
/* ------------------------------------------------------------------------- */

static InjectionFinding *finding_new(void) {
    return g_new0(InjectionFinding, 1);
}

void injection_finding_free(InjectionFinding *finding) {
    if (!finding) return;
    g_free(finding->parameter);
    g_free(finding->location);
    g_free(finding->technique);
    g_free(finding->title);
    g_free(finding->payload);
    g_free(finding->evidence);
    g_free(finding);
}

void evidence_item_free(EvidenceItem *item) {
    if (!item) return;
    g_free(item->label);
    g_free(item->content);
    g_free(item);
}

static void table_ref_free(TableRef *t) {
    if (!t) return;
    g_free(t->database);
    g_free(t->table);
    g_free(t);
}

static void column_ref_free(ColumnRef *c) {
    if (!c) return;
    g_free(c->database);
    g_free(c->table);
    g_free(c->column);
    g_free(c->type);
    g_free(c);
}

void scan_result_free(ScanResult *result) {
    if (!result) return;
    g_free(result->target_url);
    g_free(result->dbms);
    g_free(result->web_server);
    g_free(result->current_db);
    g_free(result->current_user);
    g_free(result->banner);
    g_free(result->output_dir);
    g_free(result->risk_level);
    if (result->findings) g_ptr_array_free(result->findings, TRUE);
    if (result->info_lines) g_ptr_array_free(result->info_lines, TRUE);
    if (result->failures) g_ptr_array_free(result->failures, TRUE);
    if (result->databases) g_ptr_array_free(result->databases, TRUE);
    if (result->tables) g_ptr_array_free(result->tables, TRUE);
    if (result->columns) g_ptr_array_free(result->columns, TRUE);
    if (result->evidence) g_ptr_array_free(result->evidence, TRUE);
    g_free(result);
}

static ScanResult *scan_result_new(void) {
    ScanResult *r = g_new0(ScanResult, 1);
    r->findings = g_ptr_array_new_with_free_func((GDestroyNotify)injection_finding_free);
    r->info_lines = g_ptr_array_new_with_free_func(g_free);
    r->failures = g_ptr_array_new_with_free_func(g_free);
    r->databases = g_ptr_array_new_with_free_func(g_free);
    r->tables = g_ptr_array_new_with_free_func((GDestroyNotify)table_ref_free);
    r->columns = g_ptr_array_new_with_free_func((GDestroyNotify)column_ref_free);
    r->evidence = g_ptr_array_new_with_free_func((GDestroyNotify)evidence_item_free);
    return r;
}

static void result_add_info(ScanResult *r, const char *text) {
    if (!text || !*text) return;
    if (r->info_lines->len >= 600) return;
    g_ptr_array_add(r->info_lines, g_strdup(text));
}

static void result_add_failure(ScanResult *r, const char *text) {
    if (!text || !*text) return;
    if (r->failures->len >= 300) return;
    g_ptr_array_add(r->failures, g_strdup(text));
}

static void result_add_evidence(ScanResult *r, const char *label, const char *content) {
    if (!content || !*content) return;
    EvidenceItem *e = g_new0(EvidenceItem, 1);
    e->label = g_strdup(label);
    e->content = g_strdup(content);
    g_ptr_array_add(r->evidence, e);
}

/* ------------------------------------------------------------------------- */
/* Parsing helpers                                                           */
/* ------------------------------------------------------------------------- */

/* Strip leading "[HH:MM:SS] [LEVEL] " (or "[HH:MM:SS] [LEVEL] ...") prefix. */
static const char *strip_log_prefix(const char *line) {
    if (!line || line[0] != '[') return line;
    const char *p = strchr(line, ']');
    if (!p) return line;
    p++;
    while (*p == ' ') p++;
    if (*p == '[') {
        const char *q = strchr(p, ']');
        if (q) {
            p = q + 1;
            while (*p == ' ') p++;
            return p;
        }
    }
    return line;
}

static const char *log_level_of(const char *line) {
    if (!line || line[0] != '[') return NULL;
    const char *p = strchr(line, ']');
    if (!p) return NULL;
    p++;
    while (*p == ' ') p++;
    if (*p != '[') return NULL;
    const char *q = strchr(p, ']');
    if (!q) return NULL;
    return p + 1; /* points at LEVEL] ... */
}

static gboolean level_is(const char *level_ptr, const char *want) {
    if (!level_ptr) return FALSE;
    size_t n = strlen(want);
    return g_ascii_strncasecmp(level_ptr, want, n) == 0 && level_ptr[n] == ']';
}

static char *strip_quotes(const char *s) {
    char *t = g_strstrip(g_strdup(s ? s : ""));
    size_t n = strlen(t);
    if (n >= 2 && ((t[0] == '\'' && t[n - 1] == '\'') || (t[0] == '"' && t[n - 1] == '"'))) {
        memmove(t, t + 1, n - 2);
        t[n - 2] = '\0';
    }
    return t;
}

static gboolean extract_key_value(const char *line, const char *key, char **out) {
    size_t klen = strlen(key);
    if (g_ascii_strncasecmp(line, key, klen) != 0) return FALSE;
    const char *p = line + klen;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return FALSE;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) return FALSE;
    char *val = strip_quotes(p);
    if (!*val) {
        g_free(val);
        return FALSE;
    }
    if (out) *out = val; else g_free(val);
    return TRUE;
}

static GPtrArray *split_table_row(const char *line) {
    GPtrArray *cells = g_ptr_array_new_with_free_func(g_free);
    if (!line || line[0] != '|') return cells;
    char **raw = g_strsplit(line, "|", -1);
    int count = g_strv_length(raw);
    /* Skip leading empty (before first '|') and trailing empty (after last '|'). */
    int start = (count > 0 && raw[0][0] == '\0') ? 1 : 0;
    int end = count;
    if (end > start && raw[end - 1][0] == '\0') end--;
    for (int i = start; i < end; i++) {
        g_ptr_array_add(cells, g_strstrip(g_strdup(raw[i])));
    }
    g_strfreev(raw);
    return cells;
}

/* ------------------------------------------------------------------------- */
/* Main parser                                                               */
/* ------------------------------------------------------------------------- */

typedef struct {
    char *parameter;
    char *location;
    char *title;
} PotentialFinding;

static void potential_free(PotentialFinding *p) {
    if (!p) return;
    g_free(p->parameter);
    g_free(p->location);
    g_free(p->title);
    g_free(p);
}

static void add_finding(ScanResult *r, const char *param, const char *loc, const char *technique,
                        const char *title, const char *payload, gboolean confirmed, const char *evidence) {
    InjectionFinding *f = finding_new();
    f->parameter = g_strdup(param ? param : "");
    f->location = g_strdup(loc && *loc ? loc : "UNKNOWN");
    f->technique = g_strdup(technique ? technique : "");
    f->title = g_strdup(title ? title : "");
    f->payload = g_strdup(payload ? payload : "");
    f->confirmed = confirmed;
    f->evidence = g_strdup(evidence ? evidence : "");
    g_ptr_array_add(r->findings, f);
}

static gboolean has_confirmed_match(ScanResult *r, const char *param, const char *title) {
    for (guint i = 0; i < r->findings->len; i++) {
        InjectionFinding *f = g_ptr_array_index(r->findings, i);
        if (f->confirmed && g_strcmp0(f->parameter, param) == 0 && g_strcmp0(f->title, title) == 0) return TRUE;
    }
    return FALSE;
}

static gboolean table_exists(ScanResult *r, const char *db, const char *table) {
    for (guint i = 0; i < r->tables->len; i++) {
        TableRef *t = g_ptr_array_index(r->tables, i);
        if (g_strcmp0(t->database, db) == 0 && g_strcmp0(t->table, table) == 0) return TRUE;
    }
    return FALSE;
}

static gboolean column_exists(ScanResult *r, const char *db, const char *table, const char *col) {
    for (guint i = 0; i < r->columns->len; i++) {
        ColumnRef *c = g_ptr_array_index(r->columns, i);
        if (g_strcmp0(c->database, db) == 0 && g_strcmp0(c->table, table) == 0 && g_strcmp0(c->column, col) == 0) return TRUE;
    }
    return FALSE;
}

typedef enum {
    SECTION_NONE = 0,
    SECTION_TABLES,
    SECTION_COLUMNS,
    SECTION_DUMP
} TableSection;

ScanResult *results_parse(const char *output, const char *configured_output_dir) {
    ScanResult *r = scan_result_new();
    if (configured_output_dir && *configured_output_dir) r->output_dir = g_strdup(configured_output_dir);
    if (!output || !*output) {
        r->risk_level = results_risk_level(r);
        return r;
    }
    char *clean = strip_ansi(output);
    char **lines = g_strsplit(clean, "\n", -1);

    GPtrArray *potentials = g_ptr_array_new_with_free_func((GDestroyNotify)potential_free);

    /* Summary injection block state. */
    gboolean in_summary = FALSE;
    gboolean summary_open_dash = FALSE;
    gboolean summary_any = FALSE;
    GString *summary_raw = g_string_new(NULL);
    gboolean have_pending = FALSE;
    char *p_param = NULL, *p_loc = NULL, *p_tech = NULL, *p_title = NULL, *p_payload = NULL;

    /* Enumeration state. */
    gboolean in_dbs = FALSE;
    char *cur_db = NULL;
    char *cur_table = NULL;
    TableSection section = SECTION_NONE;
    GString *section_buf = g_string_new(NULL);
    GString *section_rows = g_string_new(NULL); /* dump rows */
    gboolean section_had_rows = FALSE;

    for (int i = 0; lines[i]; i++) {
        char *raw_line = lines[i];
        char *line = g_strstrip(g_strdup(raw_line));
        if (!*line) {
            /* Blank line terminates a dump table section. */
            if (section == SECTION_DUMP) {
                if (section_had_rows) {
                    char *label = g_strdup_printf("Dumped data: %s.%s",
                                                  cur_db ? cur_db : "?", cur_table ? cur_table : "?");
                    result_add_evidence(r, label, section_rows->str);
                    g_free(label);
                }
                section = SECTION_NONE;
                g_string_truncate(section_rows, 0);
                section_had_rows = FALSE;
            }
            if (in_dbs) in_dbs = FALSE;
            g_free(line);
            continue;
        }

        /* ---- Injection summary block ---- */
        if (strstr(line, "sqlmap identified the following injection point(s)")) {
            in_summary = TRUE;
            summary_open_dash = FALSE;
            summary_any = TRUE;
            g_string_append_printf(summary_raw, "%s\n", line);
            /* Parse HTTP request count from the same line if present. */
            const char *tot = strstr(line, "total of ");
            if (tot) {
                int n = atoi(tot + 9);
                if (n > 0) r->http_requests = n;
            }
            g_free(line);
            continue;
        }
        if (in_summary) {
            if (g_strcmp0(line, "---") == 0) {
                if (!summary_open_dash) {
                    summary_open_dash = TRUE;
                    g_string_append_printf(summary_raw, "%s\n", line);
                    g_free(line);
                    continue;
                }
                /* Closing delimiter: finalize pending finding and block. */
                if (have_pending) {
                    char *ev = g_strdup_printf("Confirmed in sqlmap's injection summary.\nType: %s\nTitle: %s\nPayload: %s",
                                               p_tech ? p_tech : "", p_title ? p_title : "", p_payload ? p_payload : "");
                    add_finding(r, p_param, p_loc, p_tech, p_title, p_payload, TRUE, ev);
                    g_free(ev);
                    have_pending = FALSE;
                    g_clear_pointer(&p_param, g_free);
                    g_clear_pointer(&p_loc, g_free);
                    g_clear_pointer(&p_tech, g_free);
                    g_clear_pointer(&p_title, g_free);
                    g_clear_pointer(&p_payload, g_free);
                }
                in_summary = FALSE;
                summary_open_dash = FALSE;
                g_free(line);
                continue;
            }
            if (!summary_open_dash) {
                /* Unexpected line before opening delimiter: leave summary mode. */
                in_summary = FALSE;
            } else {
                g_string_append_printf(summary_raw, "%s\n", line);
                if (g_str_has_prefix(line, "Parameter:")) {
                    if (have_pending) {
                        char *ev = g_strdup_printf("Confirmed in sqlmap's injection summary.\nType: %s\nTitle: %s\nPayload: %s",
                                                   p_tech ? p_tech : "", p_title ? p_title : "", p_payload ? p_payload : "");
                        add_finding(r, p_param, p_loc, p_tech, p_title, p_payload, TRUE, ev);
                        g_free(ev);
                        g_clear_pointer(&p_param, g_free);
                        g_clear_pointer(&p_loc, g_free);
                        g_clear_pointer(&p_tech, g_free);
                        g_clear_pointer(&p_title, g_free);
                        g_clear_pointer(&p_payload, g_free);
                    }
                    const char *rest = line + strlen("Parameter:");
                    while (*rest == ' ') rest++;
                    char *open = strrchr(rest, '(');
                    char *close = strrchr(rest, ')');
                    if (open && close && close > open) {
                        p_param = g_strstrip(g_strndup(rest, (gsize)(open - rest)));
                        p_loc = g_strstrip(g_strndup(open + 1, (gsize)(close - open - 1)));
                    } else {
                        p_param = g_strdup(rest);
                        p_loc = g_strdup("");
                    }
                    p_tech = g_strdup("");
                    p_title = g_strdup("");
                    p_payload = g_strdup("");
                    have_pending = TRUE;
                } else if (g_str_has_prefix(line, "Type:")) {
                    if (have_pending && ((p_title && *p_title) || (p_payload && *p_payload))) {
                        char *ev = g_strdup_printf("Confirmed in sqlmap's injection summary.\nType: %s\nTitle: %s\nPayload: %s",
                                                   p_tech ? p_tech : "", p_title ? p_title : "", p_payload ? p_payload : "");
                        add_finding(r, p_param, p_loc, p_tech, p_title, p_payload, TRUE, ev);
                        g_free(ev);
                        g_clear_pointer(&p_tech, g_free);
                        g_clear_pointer(&p_title, g_free);
                        g_clear_pointer(&p_payload, g_free);
                        p_tech = g_strdup("");
                        p_title = g_strdup("");
                        p_payload = g_strdup("");
                    }
                    g_free(p_tech);
                    p_tech = g_strstrip(g_strdup(line + 5));
                } else if (g_str_has_prefix(line, "Title:")) {
                    g_free(p_title);
                    p_title = g_strstrip(g_strdup(line + 6));
                } else if (g_str_has_prefix(line, "Payload:")) {
                    g_free(p_payload);
                    p_payload = g_strstrip(g_strdup(line + 8));
                }
                g_free(line);
                continue;
            }
        }

        /* ---- DBMS / target metadata lines (no timestamp prefix) ---- */
        const char *level = log_level_of(line);
        const char *message = strip_log_prefix(line);
        char *val = NULL;

        if (!level && extract_key_value(line, "back-end DBMS", &val)) {
            g_free(r->dbms);
            r->dbms = val;
            result_add_info(r, line);
        } else if (!level && extract_key_value(line, "web server operating system", &val)) {
            g_free(r->web_server);
            r->web_server = val;
            result_add_info(r, line);
        } else if (!level && (extract_key_value(line, "web application technology", &val))) {
            result_add_info(r, line);
            g_free(val);
        } else if (!level && extract_key_value(line, "banner", &val)) {
            g_free(r->banner);
            r->banner = val;
        } else if (!level && extract_key_value(line, "current user", &val)) {
            g_free(r->current_user);
            r->current_user = val;
        } else if (!level && extract_key_value(line, "current database", &val)) {
            g_free(r->current_db);
            r->current_db = val;
        } else if (!level && extract_key_value(line, "hostname", &val)) {
            char *info = g_strdup_printf("DBMS hostname: %s", val);
            result_add_info(r, info);
            g_free(info);
            g_free(val);
        } else if (!level && extract_key_value(line, "current user is DBA", &val)) {
            char *info = g_strdup_printf("Current user is DBA: %s", val);
            result_add_info(r, info);
            g_free(info);
            g_free(val);
        }

        /* available databases */
        if (g_str_has_prefix(message, "available databases [") && (!level || level_is(level, "INFO"))) {
            in_dbs = TRUE;
            result_add_info(r, message);
            g_free(line);
            continue;
        }
        if (in_dbs) {
            if (g_str_has_prefix(message, "[*]")) {
                const char *name = message + 3;
                while (*name == ' ') name++;
                if (*name) {
                    gboolean dup = FALSE;
                    for (guint d = 0; d < r->databases->len; d++) {
                        if (g_strcmp0(g_ptr_array_index(r->databases, d), name) == 0) dup = TRUE;
                    }
                    if (!dup) g_ptr_array_add(r->databases, g_strdup(name));
                }
                g_free(line);
                continue;
            }
            in_dbs = FALSE;
        }

        /* ---- Enumeration table headers ---- */
        if (!level && g_str_has_prefix(line, "Database:")) {
            if (section == SECTION_DUMP && section_had_rows) {
                char *label = g_strdup_printf("Dumped data: %s.%s", cur_db ? cur_db : "?", cur_table ? cur_table : "?");
                result_add_evidence(r, label, section_rows->str);
                g_free(label);
            }
            g_string_truncate(section_rows, 0);
            section_had_rows = FALSE;
            section = SECTION_NONE;
            g_free(cur_db);
            cur_db = g_strstrip(g_strdup(line + 9));
            g_clear_pointer(&cur_table, g_free);
            g_free(line);
            continue;
        }
        if (!level && g_str_has_prefix(line, "Table:")) {
            if (section == SECTION_DUMP && section_had_rows) {
                char *label = g_strdup_printf("Dumped data: %s.%s", cur_db ? cur_db : "?", cur_table ? cur_table : "?");
                result_add_evidence(r, label, section_rows->str);
                g_free(label);
            }
            g_string_truncate(section_rows, 0);
            section_had_rows = FALSE;
            section = SECTION_NONE;
            g_free(cur_table);
            cur_table = g_strstrip(g_strdup(line + 6));
            g_free(line);
            continue;
        }
        if (!level && line[0] == '[') {
            if (strstr(line, "table]") || strstr(line, "tables]")) {
                section = SECTION_TABLES;
                g_string_truncate(section_buf, 0);
                g_free(line);
                continue;
            }
            if (strstr(line, "column]") || strstr(line, "columns]")) {
                section = SECTION_COLUMNS;
                g_string_truncate(section_buf, 0);
                g_free(line);
                continue;
            }
            if (strstr(line, "entr")) {
                section = SECTION_DUMP;
                g_string_truncate(section_rows, 0);
                g_string_truncate(section_buf, 0);
                section_had_rows = FALSE;
                g_free(line);
                continue;
            }
        }

        /* Rows of an enumeration table. */
        if (section != SECTION_NONE && line[0] == '|') {
            g_string_append_printf(section_buf, "%s\n", line);
            GPtrArray *cells = split_table_row(line);
            if (section == SECTION_TABLES && cells->len >= 1) {
                const char *tbl = g_ptr_array_index(cells, 0);
                if (*tbl) {
                    const char *db = cur_db ? cur_db : "";
                    if (!table_exists(r, db, tbl)) {
                        TableRef *t = g_new0(TableRef, 1);
                        t->database = g_strdup(db);
                        t->table = g_strdup(tbl);
                        g_ptr_array_add(r->tables, t);
                    }
                }
            } else if (section == SECTION_COLUMNS && cells->len >= 1) {
                const char *col = g_ptr_array_index(cells, 0);
                const char *type = cells->len >= 2 ? g_ptr_array_index(cells, 1) : "";
                if (*col && g_ascii_strcasecmp(col, "Column") != 0) {
                    const char *db = cur_db ? cur_db : "";
                    const char *tbl = cur_table ? cur_table : "";
                    if (!column_exists(r, db, tbl, col)) {
                        ColumnRef *c = g_new0(ColumnRef, 1);
                        c->database = g_strdup(db);
                        c->table = g_strdup(tbl);
                        c->column = g_strdup(col);
                        c->type = g_strdup(type);
                        g_ptr_array_add(r->columns, c);
                    }
                }
            } else if (section == SECTION_DUMP) {
                g_string_append_printf(section_rows, "%s\n", line);
                section_had_rows = TRUE;
            }
            g_ptr_array_free(cells, TRUE);
            g_free(line);
            continue;
        }
        if (section != SECTION_NONE && line[0] == '+') {
            g_string_append_printf(section_buf, "%s\n", line);
            g_free(line);
            continue;
        }
        if (section != SECTION_NONE && line[0] != '|' && line[0] != '+') {
            /* End of table block. */
            if (section == SECTION_DUMP && section_had_rows) {
                char *label = g_strdup_printf("Dumped data: %s.%s", cur_db ? cur_db : "?", cur_table ? cur_table : "?");
                result_add_evidence(r, label, section_rows->str);
                g_free(label);
            }
            if (section == SECTION_DUMP) {
                g_string_truncate(section_rows, 0);
                section_had_rows = FALSE;
            }
            section = SECTION_NONE;
            /* fall through to process current line normally */
        }

        /* ---- Timestamped log lines ---- */
        if (level) {
            if (level_is(level, "INFO") || level_is(level, "WARNING")) {
                if (g_str_has_prefix(message, "testing '") || g_str_has_prefix(message, "testing if ") ||
                    g_str_has_prefix(message, "checking if ")) {
                    /* Keep concise informational lines, but drop repetitive test noise. */
                    if (level_is(level, "WARNING")) result_add_info(r, message);
                } else {
                    result_add_info(r, message);
                }
            }
            if (level_is(level, "CRITICAL") || level_is(level, "ERROR")) {
                result_add_failure(r, message);
            }
            if (strstr(message, "does not seem to be injectable") || strstr(message, "might not be injectable")) {
                result_add_failure(r, message);
            }
            if (level_is(level, "CRITICAL") && strstr(message, "all tested parameters")) {
                /* already added as failure; keep as info too for context */
                result_add_info(r, message);
            }
            if (level_is(level, "INFO")) {
                /* "fetched data logged to text files under '...'" */
                const char *logged = strstr(message, "fetched data logged to text files under ");
                if (logged) {
                    char *val2 = strip_quotes(logged + strlen("fetched data logged to text files under "));
                    if (*val2) {
                        g_free(r->output_dir);
                        r->output_dir = val2;
                    } else {
                        g_free(val2);
                    }
                }
                /* "fetching tables for database: 'test'" */
                const char *ft = strstr(message, "fetching tables for database:");
                if (ft) {
                    char *db = strip_quotes(ft + strlen("fetching tables for database:"));
                    g_free(cur_db);
                    cur_db = db;
                }
                const char *fc = strstr(message, "fetching columns for table '");
                if (fc) {
                    const char *start = fc + strlen("fetching columns for table '");
                    const char *end = strchr(start, '\'');
                    if (end) {
                        g_free(cur_table);
                        cur_table = g_strndup(start, (gsize)(end - start));
                        const char *indb = strstr(end, "in database '");
                        if (indb) {
                            const char *ds = indb + strlen("in database '");
                            const char *de = strchr(ds, '\'');
                            if (de) {
                                g_free(cur_db);
                                cur_db = g_strndup(ds, (gsize)(de - ds));
                            }
                        }
                    }
                }
                const char *fe = strstr(message, "fetching entries for table '");
                if (fe) {
                    const char *start = fe + strlen("fetching entries for table '");
                    const char *end = strchr(start, '\'');
                    if (end) {
                        g_free(cur_table);
                        cur_table = g_strndup(start, (gsize)(end - start));
                        const char *indb = strstr(end, "in database '");
                        if (indb) {
                            const char *ds = indb + strlen("in database '");
                            const char *de = strchr(ds, '\'');
                            if (de) {
                                g_free(cur_db);
                                cur_db = g_strndup(ds, (gsize)(de - ds));
                            }
                        }
                    }
                }
                /* "fetching current user" / "fetching banner" / "fetching current database" */
                if (strstr(message, "fetching banner") || strstr(message, "fetching current user") ||
                    strstr(message, "fetching current database") || strstr(message, "fetching database names")) {
                    result_add_info(r, message);
                }
            }

            /* Potential injection findings reported before a final summary. */
            if (level_is(level, "INFO")) {
                const char *pat = "parameter '";
                const char *pp = strstr(message, pat);
                if (pp && strstr(pp, "injectable")) {
                    const char *name_start = pp + strlen(pat);
                    const char *name_end = strchr(name_start, '\'');
                    if (name_end) {
                        /* Location prefix is the token before "parameter". */
                        char *param = g_strndup(name_start, (gsize)(name_end - name_start));
                        char *loc = g_strdup("");
                        size_t prefix_len = (size_t)(pp - message);
                        char *prefix = g_strndup(message, prefix_len);
                        char *pt = g_strstrip(prefix);
                        if (*pt) {
                            /* Prefix should be something like "GET" or "POST" or "Cookie". */
                            gboolean alpha = TRUE;
                            for (char *q = pt; *q; q++) {
                                if (!g_ascii_isalpha(*q)) {
                                    alpha = FALSE;
                                    break;
                                }
                            }
                            if (alpha) {
                                g_free(loc);
                                loc = g_ascii_strup(pt, -1);
                            }
                        }
                        g_free(prefix);
                        const char *after = name_end + 1;
                        while (*after == ' ') after++;
                        if (g_str_has_prefix(after, "appears to be '")) after += strlen("appears to be '");
                        else if (g_str_has_prefix(after, "is '")) after += strlen("is '");
                        const char *title_end = strchr(after, '\'');
                        if (title_end && strstr(title_end, "injectable")) {
                            char *title = g_strndup(after, (gsize)(title_end - after));
                            if (g_strcmp0(title, "injectable") != 0) {
                                PotentialFinding *pf = g_new0(PotentialFinding, 1);
                                pf->parameter = param;
                                pf->location = loc;
                                pf->title = title;
                                g_ptr_array_add(potentials, pf);
                                param = NULL;
                                loc = NULL;
                            } else {
                                g_free(title);
                            }
                        }
                        g_free(param);
                        g_free(loc);
                    }
                }
            }
            g_free(line);
            continue;
        }

        /* Non-timestamped lines like "sqlmap identified ..." handled; keep metadata. */
        g_free(line);
    }

    /* Finalize any trailing summary/finding state. */
    if (in_summary && have_pending) {
        char *ev = g_strdup_printf("Confirmed in sqlmap's injection summary.\nType: %s\nTitle: %s\nPayload: %s",
                                   p_tech ? p_tech : "", p_title ? p_title : "", p_payload ? p_payload : "");
        add_finding(r, p_param, p_loc, p_tech, p_title, p_payload, TRUE, ev);
        g_free(ev);
    }
    if (section == SECTION_DUMP && section_had_rows) {
        char *label = g_strdup_printf("Dumped data: %s.%s", cur_db ? cur_db : "?", cur_table ? cur_table : "?");
        result_add_evidence(r, label, section_rows->str);
        g_free(label);
    }
    if (summary_any && summary_raw->len > 0) {
        result_add_evidence(r, "sqlmap injection summary", summary_raw->str);
    }

    /* Add potentials that were not confirmed in the final summary. */
    gboolean any_summary = FALSE;
    for (guint i = 0; i < r->findings->len; i++) {
        if (((InjectionFinding *)g_ptr_array_index(r->findings, i))->confirmed) any_summary = TRUE;
    }
    for (guint i = 0; i < potentials->len; i++) {
        PotentialFinding *pf = g_ptr_array_index(potentials, i);
        if (has_confirmed_match(r, pf->parameter, pf->title)) continue;
        if (any_summary) continue; /* summary present and omitted it: treat as unconfirmed, not a finding */
        char *ev = g_strdup_printf("sqlmap reported this parameter as injectable during testing, but no final injection summary block was captured. "
                                   "Treat as potential until verified.");
        add_finding(r, pf->parameter, pf->location, "", pf->title, "", FALSE, ev);
        g_free(ev);
    }

    /* Metadata evidence assembled from actual parsed values. */
    GString *meta = g_string_new(NULL);
    if (r->dbms) g_string_append_printf(meta, "back-end DBMS: %s\n", r->dbms);
    if (r->web_server) g_string_append_printf(meta, "web server operating system: %s\n", r->web_server);
    if (r->banner) g_string_append_printf(meta, "banner: %s\n", r->banner);
    if (r->current_user) g_string_append_printf(meta, "current user: %s\n", r->current_user);
    if (r->current_db) g_string_append_printf(meta, "current database: %s\n", r->current_db);
    if (meta->len > 0) result_add_evidence(r, "DBMS metadata", meta->str);
    g_string_free(meta, TRUE);

    if (r->databases->len > 0) {
        GString *s = g_string_new(NULL);
        for (guint i = 0; i < r->databases->len; i++) g_string_append_printf(s, "%s\n", (char *)g_ptr_array_index(r->databases, i));
        result_add_evidence(r, "Available databases", s->str);
        g_string_free(s, TRUE);
    }
    if (r->tables->len > 0) {
        GString *s = g_string_new(NULL);
        for (guint i = 0; i < r->tables->len; i++) {
            TableRef *t = g_ptr_array_index(r->tables, i);
            g_string_append_printf(s, "%s%s%s\n", t->database && *t->database ? t->database : "(unknown database)",
                                   t->database && *t->database ? "." : "", t->table);
        }
        result_add_evidence(r, "Enumerated tables", s->str);
        g_string_free(s, TRUE);
    }
    if (r->columns->len > 0) {
        GString *s = g_string_new(NULL);
        for (guint i = 0; i < r->columns->len; i++) {
            ColumnRef *c = g_ptr_array_index(r->columns, i);
            g_string_append_printf(s, "%s.%s.%s %s\n", c->database && *c->database ? c->database : "?",
                                   c->table && *c->table ? c->table : "?", c->column, c->type ? c->type : "");
        }
        result_add_evidence(r, "Enumerated columns", s->str);
        g_string_free(s, TRUE);
    }

    if (r->output_dir && configured_output_dir && *configured_output_dir &&
        g_strcmp0(r->output_dir, configured_output_dir) != 0) {
        /* sqlmap reported its own output directory; keep it as evidence and retain configured dir. */
        char *ev = g_strdup_printf("sqlmap output directory: %s\nSQLHelm configured output directory: %s\n",
                                   r->output_dir, configured_output_dir);
        result_add_evidence(r, "Output locations", ev);
        g_free(ev);
        g_free(r->output_dir);
        r->output_dir = g_strdup(configured_output_dir);
    }

    r->risk_level = results_risk_level(r);

    g_free(cur_db);
    g_free(cur_table);
    g_string_free(summary_raw, TRUE);
    g_string_free(section_buf, TRUE);
    g_string_free(section_rows, TRUE);
    g_free(p_param);
    g_free(p_loc);
    g_free(p_tech);
    g_free(p_title);
    g_free(p_payload);
    g_ptr_array_free(potentials, TRUE);
    g_strfreev(lines);
    g_free(clean);
    return r;
}

/* ------------------------------------------------------------------------- */
/* Risk and remediation                                                      */
/* ------------------------------------------------------------------------- */

char *results_risk_level(const ScanResult *result) {
    if (!result) return g_strdup("None");
    int confirmed = 0;
    gboolean data_extracted = FALSE;
    for (guint i = 0; i < result->findings->len; i++) {
        InjectionFinding *f = g_ptr_array_index(result->findings, i);
        if (f->confirmed) confirmed++;
    }
    if (result->tables && result->tables->len > 0) data_extracted = TRUE;
    if (result->columns && result->columns->len > 0) data_extracted = TRUE;
    for (guint i = 0; result->evidence && i < result->evidence->len; i++) {
        EvidenceItem *e = g_ptr_array_index(result->evidence, i);
        if (e->label && g_str_has_prefix(e->label, "Dumped data")) data_extracted = TRUE;
    }
    if (confirmed > 0 && data_extracted) return g_strdup("Critical");
    if (confirmed > 0) return g_strdup("High");
    if (result->findings && result->findings->len > 0) return g_strdup("Medium");
    if (result->failures && result->failures->len > 0) return g_strdup("Low");
    return g_strdup("None");
}

static void append_html_escaped(GString *out, const char *text) {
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

char *results_remediation_text(const ScanResult *result, gboolean html) {
    GString *out = g_string_new(NULL);
    int confirmed = 0;
    if (result) {
        for (guint i = 0; i < result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(result->findings, i);
            if (f->confirmed) confirmed++;
        }
    }
    if (html) g_string_append(out, "<ul>\n");
    if (confirmed > 0) {
        GString *params = g_string_new(NULL);
        for (guint i = 0; i < result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(result->findings, i);
            if (!f->confirmed) continue;
            if (params->len) g_string_append(params, ", ");
            if (html) append_html_escaped(params, f->location);
            else g_string_append(params, f->location ? f->location : "");
            g_string_append_c(params, ' ');
            if (html) append_html_escaped(params, f->parameter);
            else g_string_append(params, f->parameter ? f->parameter : "");
        }
        if (html) {
            g_string_append(out, "<li><strong>Fix the confirmed SQL injection");
            if (params->len) {
                g_string_append(out, " (");
                g_string_append(out, params->str);
                g_string_append(out, ")");
            }
            g_string_append(out, ":</strong> replace string-concatenated queries with parameterized queries / prepared statements, "
                                 "and validate input types and allowlists server-side.</li>\n");
        } else {
            g_string_append_printf(out, "- Fix the confirmed SQL injection");
            if (params->len) g_string_append_printf(out, " (%s)", params->str);
            g_string_append(out, ": replace string-concatenated queries with parameterized queries / prepared statements, "
                                 "and validate input types and allowlists server-side.\n");
        }
        g_string_free(params, TRUE);
    } else {
        if (html) {
            g_string_append(out, "<li><strong>No confirmed SQL injection was identified in this run.</strong> "
                                 "Review any warnings or failed checks, confirm the test coverage (parameters, level, risk, authentication state) "
                                 "and retest after changes.</li>\n");
        } else {
            g_string_append(out, "- No confirmed SQL injection was identified in this run. Review any warnings or failed checks, "
                                 "confirm the test coverage (parameters, level, risk, authentication state) and retest after changes.\n");
        }
    }
    static const char *items[] = {
        "Enforce least privilege for the database account used by the application (no DBA, FILE, or excessive grants).",
        "Disable detailed database error messages in production responses; log them server-side instead.",
        "Keep the DBMS, web server, and application dependencies patched and supported.",
        "Use a web application firewall as defence in depth, not as a replacement for fixing the vulnerable queries.",
        NULL
    };
    for (int i = 0; items[i]; i++) {
        if (html) g_string_append_printf(out, "<li>%s</li>\n", items[i]);
        else g_string_append_printf(out, "- %s\n", items[i]);
    }
    if (result && confirmed > 0) {
        gboolean extracted = (result->tables && result->tables->len > 0) ||
                             (result->columns && result->columns->len > 0);
        for (guint i = 0; !extracted && result->evidence && i < result->evidence->len; i++) {
            EvidenceItem *e = g_ptr_array_index(result->evidence, i);
            if (e->label && g_str_has_prefix(e->label, "Dumped data")) extracted = TRUE;
        }
        if (extracted) {
            if (html) {
                g_string_append(out, "<li><strong>Data exposure:</strong> this run retrieved data from the database. "
                                     "Assess the affected records, review database and application logs for prior exploitation, "
                                     "and follow your incident-response and breach-notification obligations.</li>\n");
            } else {
                g_string_append(out, "- Data exposure: this run retrieved data from the database. Assess the affected records, "
                                     "review database and application logs for prior exploitation, and follow your incident-response "
                                     "and breach-notification obligations.\n");
            }
        }
    }
    if (html) g_string_append(out, "</ul>\n");
    return g_string_free(out, FALSE);
}
