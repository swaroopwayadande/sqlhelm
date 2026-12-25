#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

void sqlmap_info_free(SqlmapInfo *info) {
    if (!info) return;
    g_free(info->configured_path);
    g_free(info->executable_path);
    g_free(info->version);
    g_free(info->tamper_dir);
    g_free(info->python_version);
    if (info->launch_prefix) g_ptr_array_free(info->launch_prefix, TRUE);
    g_free(info->error);
    g_free(info);
}

static gboolean path_is_python_script(const char *path) {
    return path && (g_str_has_suffix(path, ".py") || g_str_has_suffix(path, ".PY"));
}

static char *resolve_executable_path(const char *configured) {
    char *expanded = path_expand_user(configured && *configured ? configured : "sqlmap");
    if (strchr(expanded, G_DIR_SEPARATOR) || strchr(expanded, '/')) {
        if (file_exists(expanded)) return expanded;
        g_free(expanded);
        return NULL;
    }
    char *found = g_find_program_in_path(expanded);
    if (!found && g_strcmp0(expanded, "sqlmap") == 0) {
        /* Common fallback locations for the official script. */
        static const char *fallbacks[] = { "/usr/bin/sqlmap", "/usr/local/bin/sqlmap", NULL };
        for (int i = 0; fallbacks[i]; i++) {
            if (file_exists(fallbacks[i])) {
                found = g_strdup(fallbacks[i]);
                break;
            }
        }
    }
    g_free(expanded);
    return found;
}

static char *resolve_real_script_path(const char *executable) {
    if (!executable) return NULL;
    char *current = g_canonicalize_filename(executable, NULL);
    for (int depth = 0; depth < 8; depth++) {
        GError *err = NULL;
        char *target = g_file_read_link(current, &err);
        if (!target) {
            g_clear_error(&err);
            break;
        }
        char *next = NULL;
        if (g_path_is_absolute(target)) {
            next = g_canonicalize_filename(target, NULL);
        } else {
            char *dir = g_path_get_dirname(current);
            next = g_canonicalize_filename(target, dir);
            g_free(dir);
        }
        g_free(target);
        g_free(current);
        current = next;
    }
    return current;
}

SqlmapInfo *sqlmap_info_detect(const char *configured_path) {
    SqlmapInfo *info = g_new0(SqlmapInfo, 1);
    info->configured_path = g_strdup(configured_path && *configured_path ? configured_path : "sqlmap");
    info->launch_prefix = g_ptr_array_new_with_free_func(g_free);
    char *exe = resolve_executable_path(info->configured_path);
    if (!exe) {
        info->installed = FALSE;
        info->error = g_strdup_printf("sqlmap executable '%s' was not found. Install sqlmap or set its path in Settings.",
                                      info->configured_path);
        return info;
    }
    info->executable_path = resolve_real_script_path(exe);

    char *python = NULL;
    if (path_is_python_script(exe)) {
        python = g_find_program_in_path("python3");
        if (!python) python = g_find_program_in_path("python");
        if (!python) {
            info->installed = FALSE;
            info->error = g_strdup("sqlmap is a Python script, but python3 was not found in PATH.");
            g_free(exe);
            return info;
        }
        g_ptr_array_add(info->launch_prefix, g_strdup(python));
        g_ptr_array_add(info->launch_prefix, g_strdup(exe));
    } else {
        g_ptr_array_add(info->launch_prefix, g_strdup(exe));
    }

    GError *err = NULL;
    char *argv0 = g_strdup(g_ptr_array_index(info->launch_prefix, 0));
    GPtrArray *argv = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < info->launch_prefix->len; i++) g_ptr_array_add(argv, g_strdup(g_ptr_array_index(info->launch_prefix, i)));
    g_ptr_array_add(argv, g_strdup("--version"));
    g_ptr_array_add(argv, NULL);
    GSubprocess *proc = g_subprocess_newv((const gchar *const *)argv->pdata,
                                          G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
    g_ptr_array_free(argv, TRUE);
    if (!proc) {
        info->installed = FALSE;
        info->error = g_strdup_printf("Could not run sqlmap: %s", err ? err->message : "unknown error");
        g_clear_error(&err);
        g_free(argv0);
        g_free(python);
        g_free(exe);
        return info;
    }
    gchar *out = NULL, *errout = NULL;
    if (!g_subprocess_communicate_utf8(proc, NULL, NULL, &out, &errout, &err)) {
        info->installed = FALSE;
        info->error = g_strdup_printf("Could not read sqlmap version: %s", err ? err->message : "unknown error");
        g_clear_error(&err);
    } else {
        char *clean = strip_ansi(out && *out ? out : errout);
        char *trimmed = g_strstrip(g_strdup(clean));
        if (*trimmed) {
            /* First line is the version string, e.g. 1.10.4#stable */
            char *nl = strpbrk(trimmed, "\r\n");
            if (nl) *nl = '\0';
            info->version = g_strdup(trimmed);
        }
        g_free(trimmed);
        g_free(clean);
        gboolean exited_ok = g_subprocess_get_if_exited(proc) && g_subprocess_get_exit_status(proc) == 0;
        info->installed = info->version != NULL && *info->version != '\0';
        if (!info->installed && exited_ok) {
            info->error = g_strdup("sqlmap --version did not print a version string");
        } else if (!info->installed) {
            info->error = g_strdup_printf("sqlmap --version exited with status %d",
                                          g_subprocess_get_if_exited(proc) ? g_subprocess_get_exit_status(proc) : -1);
        }
    }
    g_free(out);
    g_free(errout);
    g_object_unref(proc);

    if (info->installed) {
        /* Locate tamper directory next to the real sqlmap script/binary. */
        char *dir = g_path_get_dirname(info->executable_path ? info->executable_path : exe);
        char *candidate = g_build_filename(dir, "tamper", NULL);
        if (g_file_test(candidate, G_FILE_TEST_IS_DIR)) {
            info->tamper_dir = candidate;
        } else {
            g_free(candidate);
            info->tamper_dir = NULL;
        }
        g_free(dir);
        if (python) {
            GSubprocess *py = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE,
                                               &err, python, "--version", NULL);
            if (py) {
                gchar *po = NULL, *pe = NULL;
                if (g_subprocess_communicate_utf8(py, NULL, NULL, &po, &pe, NULL)) {
                    char *s = strip_ansi(po && *po ? po : pe);
                    info->python_version = g_strstrip(g_strdup(s));
                    g_free(s);
                }
                g_free(po);
                g_free(pe);
                g_object_unref(py);
            }
            g_clear_error(&err);
        }
    }
    g_free(python);
    g_free(exe);
    return info;
}

static void parse_version_numbers(const char *version, int nums[4]) {
    for (int i = 0; i < 4; i++) nums[i] = 0;
    if (!version) return;
    const char *p = version;
    while (*p && !g_ascii_isdigit(*p)) p++;
    for (int i = 0; i < 4 && *p; i++) {
        if (!g_ascii_isdigit(*p)) break;
        long v = 0;
        while (g_ascii_isdigit(*p)) {
            v = v * 10 + (*p - '0');
            p++;
        }
        nums[i] = (int)v;
        if (*p == '.') p++;
        else break;
    }
}

gboolean sqlmap_version_is_older(const char *installed, const char *latest) {
    if (!installed || !latest) return FALSE;
    int a[4], b[4];
    parse_version_numbers(installed, a);
    parse_version_numbers(latest, b);
    for (int i = 0; i < 4; i++) {
        if (a[i] < b[i]) return TRUE;
        if (a[i] > b[i]) return FALSE;
    }
    return FALSE;
}

void tamper_scripts_free(GPtrArray *scripts) {
    if (!scripts) return;
    g_ptr_array_free(scripts, TRUE);
}

static void tamper_script_free(TamperScript *s) {
    if (!s) return;
    g_free(s->name);
    g_free(s->description);
    g_free(s->path);
    g_free(s);
}

static char *docstring_from_tamper_file(const char *path) {
    char *content = file_read_all(path, NULL, NULL);
    if (!content) return NULL;
    char *def = strstr(content, "def tamper");
    if (!def) def = content;
    char *q1 = strchr(def, '"');
    char *q1s = strchr(def, '\'');
    if (q1s && (!q1 || q1s < q1)) {
        /* Single-quoted docstring */
        char *end = strchr(q1s + 1, '\'');
        if (end && end[1] == '\'' && end[2] == '\'') {
            char *raw = g_strndup(q1s + 1, (gsize)(end - q1s - 1));
            char *clean = g_strstrip(g_strdup(raw));
            g_free(raw);
            g_free(content);
            return clean;
        }
    }
    if (q1) {
        char *end = strstr(q1 + 3, "\"\"\"");
        if (end) {
            char *raw = g_strndup(q1 + 3, (gsize)(end - q1 - 3));
            char **lines = g_strsplit(raw, "\n", -1);
            GString *out = g_string_new(NULL);
            for (int i = 0; lines[i]; i++) {
                char *t = g_strstrip(g_strdup(lines[i]));
                if (!*t) {
                    g_free(t);
                    continue;
                }
                if (out->len) g_string_append_c(out, ' ');
                g_string_append(out, t);
                g_free(t);
            }
            g_strfreev(lines);
            g_free(raw);
            g_free(content);
            char *res = g_string_free(out, FALSE);
            char *stripped = g_strstrip(res);
            return stripped;
        }
    }
    g_free(content);
    return NULL;
}

static gint tamper_cmp(gconstpointer a, gconstpointer b) {
    const TamperScript *sa = *(TamperScript * const *)a;
    const TamperScript *sb = *(TamperScript * const *)b;
    return g_ascii_strcasecmp(sa->name, sb->name);
}

GPtrArray *tamper_manager_scan(const SqlmapInfo *info, GError **error) {
    GPtrArray *scripts = g_ptr_array_new_with_free_func((GDestroyNotify)tamper_script_free);
    if (!info || !info->installed) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "sqlmap is not available");
        return scripts;
    }
    /* Prefer the filesystem next to sqlmap (fast, no interpreter startup). */
    if (info->tamper_dir && g_file_test(info->tamper_dir, G_FILE_TEST_IS_DIR)) {
        GDir *dir = g_dir_open(info->tamper_dir, 0, NULL);
        if (dir) {
            const char *entry;
            while ((entry = g_dir_read_name(dir)) != NULL) {
                if (!g_str_has_suffix(entry, ".py") || g_strcmp0(entry, "__init__.py") == 0) continue;
                char *path = g_build_filename(info->tamper_dir, entry, NULL);
                char *name = g_strndup(entry, strlen(entry) - 3);
                TamperScript *ts = g_new0(TamperScript, 1);
                ts->name = name;
                ts->path = path;
                ts->description = docstring_from_tamper_file(path);
                if (!ts->description) ts->description = g_strdup("Tamper script (no docstring available)");
                g_ptr_array_add(scripts, ts);
            }
            g_dir_close(dir);
        }
    }
    if (scripts->len == 0) {
        /* Fallback: ask sqlmap itself for the list. */
        GPtrArray *argv = g_ptr_array_new_with_free_func(g_free);
        for (guint i = 0; i < info->launch_prefix->len; i++) g_ptr_array_add(argv, g_strdup(g_ptr_array_index(info->launch_prefix, i)));
        g_ptr_array_add(argv, g_strdup("--list-tampers"));
        g_ptr_array_add(argv, NULL);
        GError *err = NULL;
        GSubprocess *proc = g_subprocess_newv((const gchar *const *)argv->pdata,
                                              G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
        g_ptr_array_free(argv, TRUE);
        if (!proc) {
            g_propagate_error(error, err);
            return scripts;
        }
        gchar *out = NULL, *errout = NULL;
        if (g_subprocess_communicate_utf8(proc, NULL, NULL, &out, &errout, &err)) {
            char *clean = strip_ansi(out ? out : "");
            char **lines = g_strsplit(clean, "\n", -1);
            for (int i = 0; lines[i]; i++) {
                char *line = g_strstrip(g_strdup(lines[i]));
                if (line[0] == '*' && line[1] == ' ') {
                    char *rest = line + 2;
                    char *sep = strstr(rest, " - ");
                    char *filename = sep ? g_strndup(rest, (gsize)(sep - rest)) : g_strdup(rest);
                    char *fname_trim = g_strstrip(filename);
                    if (g_str_has_suffix(fname_trim, ".py")) {
                        TamperScript *ts = g_new0(TamperScript, 1);
                        ts->name = g_strndup(fname_trim, strlen(fname_trim) - 3);
                        ts->description = g_strdup(sep ? g_strstrip(sep + 3) : "");
                        if (info->tamper_dir) ts->path = g_build_filename(info->tamper_dir, fname_trim, NULL);
                        g_ptr_array_add(scripts, ts);
                    }
                    g_free(filename);
                }
                g_free(line);
            }
            g_strfreev(lines);
            g_free(clean);
        } else {
            g_propagate_error(error, err);
        }
        g_free(out);
        g_free(errout);
        g_object_unref(proc);
    }
    /* Sort alphabetically by name. */
    g_ptr_array_sort(scripts, tamper_cmp);
    return scripts;
}

gboolean tamper_manager_exists(const GPtrArray *scripts, const char *name) {
    if (!scripts || !name) return FALSE;
    for (guint i = 0; i < scripts->len; i++) {
        TamperScript *s = g_ptr_array_index(scripts, i);
        if (g_ascii_strcasecmp(s->name, name) == 0) return TRUE;
    }
    return FALSE;
}

gboolean tamper_name_is_known_prefix_dbms(const char *name, char **dbms_out) {
    if (dbms_out) *dbms_out = NULL;
    if (!name || !*name) return FALSE;
    static const struct { const char *prefix; const char *dbms; } map[] = {
        { "mssql", "Microsoft SQL Server" },
        { "mysql", "MySQL" },
        { "pgsql", "PostgreSQL" },
        { "postgres", "PostgreSQL" },
        { "oracle", "Oracle" },
        { "sqlite", "SQLite" },
        { "modsecurity", "WAF bypass (ModSecurity)" },
        { "waf", "WAF bypass" },
        { "space2", "Generic (space replacement)" },
        { "charencode", "Generic (encoding)" },
        { "charunicodeencode", "Generic (encoding)" },
        { "randomcase", "Generic (case randomisation)" },
        { "versioned", "Generic (versioned comments)" },
        { "apostrophemask", "Generic (quote masking)" },
        { "apostrophenullencode", "Generic (quote encoding)" },
        { "base64encode", "Generic (encoding)" },
        { "between", "Generic (comparison replacement)" },
        { "bluecoat", "WAF bypass (Blue Coat)" },
        { "equaltolike", "Generic (operator replacement)" },
        { "greatest", "Generic (operator replacement)" },
        { "halfversionedmorekeywords", "Generic (versioned comments)" },
        { "htmlencode", "Generic (encoding)" },
        { "ifnull2ifisnull", "Generic (function replacement)" },
        { "informationschemacomment", "Generic (comment injection)" },
        { "least", "Generic (operator replacement)" },
        { "lowercase", "Generic (case)" },
        { "multiplespaces", "Generic (whitespace)" },
        { "nonrecursivereplacement", "Generic (keyword replacement)" },
        { "overlongutf8more", "Generic (encoding)" },
        { "overlongutf8", "Generic (encoding)" },
        { "percentage", "Generic (whitespace)" },
        { "plus2concat", "Generic (operator replacement)" },
        { "plus2fnconcat", "Generic (operator replacement)" },
        { "randomcomments", "Generic (comment injection)" },
        { "securesphere", "WAF bypass (SecureSphere)" },
        { "sp_password", "Microsoft SQL Server (log hiding)" },
        { "space2comment", "Generic (space replacement)" },
        { "space2dash", "Generic (space replacement)" },
        { "space2hash", "Generic (space replacement)" },
        { "space2morecomment", "Generic (space replacement)" },
        { "space2morehash", "Generic (space replacement)" },
        { "space2mssqlblank", "Microsoft SQL Server (whitespace)" },
        { "space2mssqlhash", "Microsoft SQL Server (whitespace)" },
        { "space2mysqlblank", "MySQL (whitespace)" },
        { "space2mysqldash", "MySQL (whitespace)" },
        { "space2plus", "Generic (space replacement)" },
        { "space2randomblank", "Generic (whitespace)" },
        { "symboliclogical", "Generic (operator replacement)" },
        { "unionalltounion", "Generic (UNION replacement)" },
        { "unmagicquotes", "Generic (quote bypass)" },
        { "uppercase", "Generic (case)" },
        { "varnish", "WAF bypass (Varnish)" },
        { "xforwardedfor", "Header manipulation" },
        { NULL, NULL }
    };
    for (int i = 0; map[i].prefix; i++) {
        if (g_str_has_prefix(name, map[i].prefix)) {
            if (dbms_out) *dbms_out = g_strdup(map[i].dbms);
            return TRUE;
        }
    }
    return FALSE;
}
