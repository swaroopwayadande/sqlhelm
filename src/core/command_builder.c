#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>

static void add_error(GPtrArray *errors, const char *fmt, ...) G_GNUC_PRINTF(2, 3);
static void add_error(GPtrArray *errors, const char *fmt, ...) {
    if (!errors) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    g_ptr_array_add(errors, msg);
}

static void add_warning(GPtrArray *warnings, const char *fmt, ...) G_GNUC_PRINTF(2, 3);
static void add_warning(GPtrArray *warnings, const char *fmt, ...) {
    if (!warnings) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    g_ptr_array_add(warnings, msg);
}

static gboolean list_contains_csv(const char *list, const char *needle) {
    if (!list || !needle) return FALSE;
    char **parts = g_strsplit(list, ",", -1);
    gboolean found = FALSE;
    for (int i = 0; parts[i]; i++) {
        char *t = g_strstrip(parts[i]);
        if (g_ascii_strcasecmp(t, needle) == 0) {
            found = TRUE;
            break;
        }
    }
    g_strfreev(parts);
    return found;
}

static gboolean allowed_contains(const char *allowed, const char *value, gboolean case_insensitive) {
    if (!allowed || !value) return FALSE;
    char **parts = g_strsplit(allowed, ",", -1);
    gboolean found = FALSE;
    for (int i = 0; parts[i]; i++) {
        char *t = g_strstrip(parts[i]);
        if ((case_insensitive && g_ascii_strcasecmp(t, value) == 0) ||
            (!case_insensitive && g_strcmp0(t, value) == 0)) {
            found = TRUE;
            break;
        }
    }
    g_strfreev(parts);
    return found;
}

char *command_quote_arg(const char *arg) {
    if (!arg) return g_strdup("''");
#ifdef G_OS_WIN32
    if (*arg && !strpbrk(arg, " \t\n\v\"'")) return g_strdup(arg);
    GString *out = g_string_new("\"");
    size_t backslashes = 0;
    for (const char *p = arg; *p; p++) {
        if (*p == '\\') {
            backslashes++;
        } else if (*p == '"') {
            for (size_t i = 0; i < backslashes * 2 + 1; i++) g_string_append_c(out, '\\');
            g_string_append_c(out, '"');
            backslashes = 0;
        } else {
            for (size_t i = 0; i < backslashes; i++) g_string_append_c(out, '\\');
            backslashes = 0;
            g_string_append_c(out, *p);
        }
    }
    for (size_t i = 0; i < backslashes * 2; i++) g_string_append_c(out, '\\');
    g_string_append_c(out, '"');
    return g_string_free(out, FALSE);
#else
    /* Keep trivially safe words unquoted for readability; quote everything else. */
    if (*arg && strspn(arg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") == strlen(arg)) {
        return g_strdup(arg);
    }
    return g_shell_quote(arg);
#endif
}

char *command_quote_display(const GPtrArray *argv) {
    GString *out = g_string_new(NULL);
    if (!argv) return g_string_free(out, FALSE);
    for (guint i = 0; i < argv->len; i++) {
        const char *arg = g_ptr_array_index(argv, i);
        if (!arg) continue;
        if (i > 0) g_string_append_c(out, ' ');
        char *q = command_quote_arg(arg);
        g_string_append(out, q);
        g_free(q);
    }
    return g_string_free(out, FALSE);
}

static gboolean option_is_secret(const char *opt) {
    static const char *secret_opts[] = { "--auth-cred", "--proxy-cred", "--dbms-cred", "--cookie", NULL };
    for (int i = 0; secret_opts[i]; i++) {
        if (g_strcmp0(opt, secret_opts[i]) == 0) return TRUE;
    }
    return FALSE;
}

static char *mask_header_line(const char *line) {
    const char *colon = strchr(line, ':');
    if (!colon) return g_strdup("********");
    char *name = g_strstrip(g_strndup(line, (gsize)(colon - line)));
    char *lower = g_ascii_strdown(name, -1);
    gboolean sensitive = strstr(lower, "authorization") || strstr(lower, "cookie") ||
                         strstr(lower, "token") || strstr(lower, "api-key") || strstr(lower, "apikey") ||
                         strstr(lower, "secret") || strstr(lower, "key") || strstr(lower, "session");
    g_free(lower);
    if (!sensitive) {
        g_free(name);
        return g_strdup(line);
    }
    char *out = g_strdup_printf("%s: ********", name);
    g_free(name);
    return out;
}

static char *mask_form_data(const char *data) {
    if (!data) return g_strdup("");
    char **segments = g_strsplit(data, "&", -1);
    GString *out = g_string_new(NULL);
    for (int i = 0; segments[i]; i++) {
        if (out->len) g_string_append_c(out, '&');
        char *eq = strchr(segments[i], '=');
        if (eq) {
            char *name = g_strndup(segments[i], (gsize)(eq - segments[i]));
            char *decoded_name = encoding_url_decode(name, TRUE, NULL);
            if (validators_is_sensitive_name(decoded_name)) {
                g_string_append_printf(out, "%s=********", name);
            } else {
                g_string_append(out, segments[i]);
            }
            g_free(decoded_name);
            g_free(name);
        } else {
            g_string_append(out, segments[i]);
        }
    }
    g_strfreev(segments);
    return g_string_free(out, FALSE);
}

GPtrArray *command_argv_masked_array(const GPtrArray *argv) {
    GPtrArray *masked = g_ptr_array_new_with_free_func(g_free);
    if (argv) {
        for (guint i = 0; i < argv->len; i++) {
            const char *arg = g_ptr_array_index(argv, i);
            if (!arg) break;
            if (g_str_has_prefix(arg, "--header=")) {
                char *h = mask_header_line(arg + strlen("--header="));
                char *full = g_strconcat("--header=", h, NULL);
                g_ptr_array_add(masked, full);
                g_free(h);
                continue;
            }
            if (g_str_has_prefix(arg, "--headers=")) {
                const char *val = arg + strlen("--headers=");
                char **lines = g_strsplit(val, "\n", -1);
                GString *joined = g_string_new(NULL);
                for (int k = 0; lines[k]; k++) {
                    char *h = mask_header_line(lines[k]);
                    if (k > 0) g_string_append_c(joined, '\n');
                    g_string_append(joined, h);
                    g_free(h);
                }
                g_strfreev(lines);
                g_ptr_array_add(masked, g_strconcat("--headers=", joined->str, NULL));
                g_string_free(joined, TRUE);
                continue;
            }
            if (g_str_has_prefix(arg, "--data=")) {
                char *masked_data = mask_form_data(arg + strlen("--data="));
                g_ptr_array_add(masked, g_strconcat("--data=", masked_data, NULL));
                g_free(masked_data);
                continue;
            }
            if (g_str_has_prefix(arg, "--")) {
                const char *eq = strchr(arg, '=');
                if (eq) {
                    char *opt = g_strndup(arg, (gsize)(eq - arg));
                    if (option_is_secret(opt)) {
                        g_ptr_array_add(masked, g_strdup_printf("%s=********", opt));
                    } else {
                        g_ptr_array_add(masked, g_strdup(arg));
                    }
                    g_free(opt);
                    continue;
                }
            }
            if (option_is_secret(arg)) {
                g_ptr_array_add(masked, g_strdup(arg));
                if (i + 1 < argv->len && g_ptr_array_index(argv, i + 1)) {
                    g_ptr_array_add(masked, g_strdup("********"));
                    i++;
                }
                continue;
            }
            if (g_strcmp0(arg, "-H") == 0 || g_strcmp0(arg, "--header") == 0) {
                g_ptr_array_add(masked, g_strdup(arg));
                if (i + 1 < argv->len && g_ptr_array_index(argv, i + 1)) {
                    g_ptr_array_add(masked, mask_header_line(g_ptr_array_index(argv, i + 1)));
                    i++;
                }
                continue;
            }
            if (g_strcmp0(arg, "--data") == 0) {
                g_ptr_array_add(masked, g_strdup(arg));
                if (i + 1 < argv->len && g_ptr_array_index(argv, i + 1)) {
                    g_ptr_array_add(masked, mask_form_data(g_ptr_array_index(argv, i + 1)));
                    i++;
                }
                continue;
            }
            g_ptr_array_add(masked, g_strdup(arg));
        }
    }
    return masked;
}

char *command_argv_display_masked(const GPtrArray *argv) {
    GPtrArray *masked = command_argv_masked_array(argv);
    char *display = command_quote_display(masked);
    g_ptr_array_free(masked, TRUE);
    return display;
}

char *command_quote_argv(const char *const *argv) {
    GPtrArray *arr = g_ptr_array_new();
    for (int i = 0; argv && argv[i]; i++) g_ptr_array_add(arr, (gpointer)argv[i]);
    char *out = command_argv_display_masked(arr);
    g_ptr_array_free(arr, TRUE);
    return out;
}

static gboolean validate_target_file(const char *id, const char *path, const ScopeManager *scope,
                                     GPtrArray *errors, char **target_out) {
    char *expanded = path_expand_user(path);
    GError *err = NULL;
    if (g_strcmp0(id, "requestfile") == 0 || g_strcmp0(id, "safe-req") == 0 || g_strcmp0(id, "second-req") == 0) {
        char *content = file_read_all(expanded, NULL, &err);
        if (!content) {
            add_error(errors, "Cannot read request file '%s': %s", expanded, err ? err->message : "read error");
            g_clear_error(&err);
            g_free(expanded);
            return FALSE;
        }
        HttpRequest *req = request_parse(content, &err);
        g_free(content);
        gboolean ok = FALSE;
        if (!req) {
            add_error(errors, "Invalid HTTP request file '%s': %s", expanded, err ? err->message : "parse error");
            g_clear_error(&err);
        } else {
            GError *serr = NULL;
            if (!scope_validate_url(scope, req->absolute_url, &serr)) {
                add_error(errors, "Scope Guard rejected request file '%s': %s", expanded, serr ? serr->message : "outside scope");
                g_clear_error(&serr);
            } else {
                ok = TRUE;
                if (g_strcmp0(id, "requestfile") == 0 && target_out && !*target_out) {
                    *target_out = g_strdup(req->absolute_url);
                }
            }
            http_request_free(req);
        }
        g_free(expanded);
        return ok;
    }
    char *content = file_read_all(expanded, NULL, &err);
    if (!content) {
        add_error(errors, "Cannot read target file '%s': %s", expanded, err ? err->message : "read error");
        g_clear_error(&err);
        g_free(expanded);
        return FALSE;
    }
    gboolean ok = TRUE;
    if (g_strcmp0(id, "bulkfile") == 0) {
        char **lines = g_strsplit(content, "\n", -1);
        int found = 0;
        for (int i = 0; lines[i]; i++) {
            char *line = g_strstrip(g_strdup(lines[i]));
            if (!*line || *line == '#') {
                g_free(line);
                continue;
            }
            GError *serr = NULL;
            if (!scope_validate_url(scope, line, &serr)) {
                add_error(errors, "Scope Guard rejected bulk target '%s': %s", line, serr ? serr->message : "outside scope");
                g_clear_error(&serr);
                ok = FALSE;
            } else {
                found++;
                if (target_out && !*target_out) *target_out = g_strdup(line);
            }
            g_free(line);
        }
        g_strfreev(lines);
        if (found == 0) {
            add_error(errors, "Bulk file '%s' contains no valid URLs", expanded);
            ok = FALSE;
        }
    } else {
        GRegex *re = g_regex_new("https?://[^\\s\"'<>\\\\]+", G_REGEX_CASELESS, 0, NULL);
        GMatchInfo *mi = NULL;
        g_regex_match(re, content, 0, &mi);
        int found = 0;
        while (g_match_info_matches(mi)) {
            char *raw = g_match_info_fetch(mi, 0);
            char *url = g_strdup(raw);
            size_t len = strlen(url);
            while (len > 0 && strchr(").,;]}", url[len - 1])) url[--len] = '\0';
            GError *serr = NULL;
            if (!scope_validate_url(scope, url, &serr)) {
                add_error(errors, "Scope Guard rejected URL '%s' found in %s: %s", url, expanded,
                          serr ? serr->message : "outside scope");
                g_clear_error(&serr);
                ok = FALSE;
            } else {
                found++;
                if (target_out && !*target_out) *target_out = g_strdup(url);
            }
            g_free(raw);
            g_free(url);
            g_match_info_next(mi, NULL);
        }
        g_match_info_free(mi);
        g_regex_unref(re);
        if (found == 0) {
            add_error(errors, "No absolute http(s) URL could be extracted from '%s' for Scope Guard validation", expanded);
            ok = FALSE;
        }
    }
    g_free(content);
    g_free(expanded);
    return ok;
}

static gboolean validate_secondary_url(const ScopeManager *scope, const char *flag_id, const char *url,
                                       GPtrArray *errors) {
    GError *err = NULL;
    if (!scope_validate_url(scope, url, &err)) {
        add_error(errors, "Scope Guard rejected --%s URL '%s': %s", flag_id, url, err ? err->message : "outside scope");
        g_clear_error(&err);
        return FALSE;
    }
    return TRUE;
}

gboolean command_scope_validate_flags(const FlagStore *store, const ScopeManager *scope, GPtrArray *errors, char **target_out) {
    if (target_out) *target_out = NULL;
    if (!store) return FALSE;
    guint before = errors ? errors->len : 0;
    char *primary = NULL;

    if (flag_is_enabled(store, "url")) {
        const char *url = flag_get_value(store, "url");
        GError *err = NULL;
        if (!scope_validate_url(scope, url, &err)) {
            add_error(errors, "Scope Guard: %s", err ? err->message : "target URL rejected");
            g_clear_error(&err);
        } else {
            primary = g_strdup(url);
        }
    }
    if (flag_is_enabled(store, "requestfile")) {
        validate_target_file("requestfile", flag_get_value(store, "requestfile"), scope, errors, &primary);
    }
    if (flag_is_enabled(store, "bulkfile")) {
        validate_target_file("bulkfile", flag_get_value(store, "bulkfile"), scope, errors, &primary);
    }
    if (flag_is_enabled(store, "logfile")) {
        validate_target_file("logfile", flag_get_value(store, "logfile"), scope, errors, &primary);
    }
    if (flag_is_enabled(store, "configfile")) {
        validate_target_file("configfile", flag_get_value(store, "configfile"), scope, errors, &primary);
    }
    if (flag_is_enabled(store, "googledork")) {
        add_error(errors, "Scope Guard: Google dork mode (-g) is disabled because resulting target hosts cannot be pre-authorized.");
    }
    if (flag_is_enabled(store, "direct")) {
        const char *conn = flag_get_value(store, "direct");
        char *host = NULL;
        if (conn && strstr(conn, "://")) {
            ParsedUrl *u = url_parse(conn);
            if (u && u->host) host = g_strdup(u->host);
            parsed_url_free(u);
        } else if (conn) {
            GRegex *re = g_regex_new("(?i)(?:host|hostname|server)\\s*=\\s*([^,\\s;]+)", 0, 0, NULL);
            GMatchInfo *mi = NULL;
            g_regex_match(re, conn, 0, &mi);
            if (g_match_info_matches(mi)) host = g_match_info_fetch(mi, 1);
            g_match_info_free(mi);
            g_regex_unref(re);
        }
        if (!host) {
            add_error(errors, "Scope Guard: cannot determine the database host from the direct connection string (-d).");
        } else {
            char *norm = url_normalize_host_entry(host);
            if (!norm || !scope_manager_host_allowed(scope, norm) ||
                (validators_is_ip_literal(norm) && validators_is_special_ip(norm))) {
                add_error(errors, "Scope Guard: direct connection host '%s' is not authorized in the allowlist.", host);
            } else if (!primary) {
                primary = g_strdup_printf("direct://%s", norm);
            }
            g_free(norm);
            g_free(host);
        }
    }
    if (flag_is_enabled(store, "safe-url")) {
        validate_secondary_url(scope, "safe-url", flag_get_value(store, "safe-url"), errors);
    }
    if (flag_is_enabled(store, "csrf-url")) {
        validate_secondary_url(scope, "csrf-url", flag_get_value(store, "csrf-url"), errors);
    }
    if (flag_is_enabled(store, "second-url")) {
        validate_secondary_url(scope, "second-url", flag_get_value(store, "second-url"), errors);
    }
    if (flag_is_enabled(store, "safe-req")) {
        validate_target_file("safe-req", flag_get_value(store, "safe-req"), scope, errors, NULL);
    }
    if (flag_is_enabled(store, "second-req")) {
        validate_target_file("second-req", flag_get_value(store, "second-req"), scope, errors, NULL);
    }
    if (flag_is_enabled(store, "dns-domain")) {
        const char *domain = flag_get_value(store, "dns-domain");
        while (domain && *domain == '.') domain++;
        if (!domain || !*domain || !validators_is_hostname(domain) || !scope_manager_host_allowed(scope, domain)) {
            add_error(errors, "Scope Guard: DNS exfiltration domain '%s' must be a valid host in the authorized allowlist.",
                      domain ? domain : "");
        }
    }

    gboolean standalone = flag_is_enabled(store, "update") || flag_is_enabled(store, "purge") ||
                          flag_is_enabled(store, "dependencies") || flag_is_enabled(store, "list-tampers");
    if (!primary && !standalone) {
        add_error(errors, "No authorized target specified. Provide a target URL (-u), an HTTP request file (-r), or another target source.");
    }
    if (target_out) *target_out = primary;
    else g_free(primary);
    return (errors ? errors->len : 0) == before;
}

static gboolean value_is_interactive_flag(const char *id) {
    return g_strcmp0(id, "wizard") == 0 || g_strcmp0(id, "shell") == 0 || g_strcmp0(id, "os-shell") == 0 ||
           g_strcmp0(id, "sql-shell") == 0 || g_strcmp0(id, "os-pwn") == 0 || g_strcmp0(id, "os-smbrelay") == 0 ||
           g_strcmp0(id, "os-bof") == 0;
}

ScanPlan *command_plan_build(const FlagStore *store, const ScopeManager *scope, gboolean safe_mode,
                             const GPtrArray *launch_prefix) {
    ScanPlan *plan = g_new0(ScanPlan, 1);
    plan->argv = g_ptr_array_new_with_free_func(g_free);
    plan->errors = g_ptr_array_new_with_free_func(g_free);
    plan->warnings = g_ptr_array_new_with_free_func(g_free);
    if (!store) {
        add_error(plan->errors, "Flag store is not initialized");
        plan->display = g_strdup("");
        return plan;
    }
    if (launch_prefix && launch_prefix->len > 0) {
        for (guint i = 0; i < launch_prefix->len; i++) {
            g_ptr_array_add(plan->argv, g_strdup(g_ptr_array_index(launch_prefix, i)));
        }
    } else {
        g_ptr_array_add(plan->argv, g_strdup("sqlmap"));
    }

    /* Per-flag value validation and requirement/conflict checks. */
    for (guint i = 0; i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        const FlagDef *def = v->def;
        if (!v->enabled) continue;
        const char *val = v->value ? v->value : "";
        if (def->takes_arg) {
            char *trimmed_val = g_strstrip(g_strdup(val));
            if (!*trimmed_val) {
                add_error(plan->errors, "Option %s requires a value (%s).", flag_primary_opt(def), def->value_name ? def->value_name : "value");
            } else {
                switch (def->type) {
                    case FLAG_INT: {
                        if (!validators_is_number(val, FALSE)) {
                            add_error(plan->errors, "%s expects an integer, got '%s'.", flag_primary_opt(def), val);
                        } else {
                            long long n = g_ascii_strtoll(val, NULL, 10);
                            if (n < def->int_min || n > def->int_max) {
                                add_error(plan->errors, "%s must be between %d and %d (got %lld).",
                                          flag_primary_opt(def), def->int_min, def->int_max, n);
                            }
                        }
                        break;
                    }
                    case FLAG_ENUM: {
                        if (def->allow_custom) {
                            if (g_strcmp0(def->id, "method") == 0) {
                                gboolean ok = TRUE;
                                for (const char *p = val; *p; p++) {
                                    if (!g_ascii_isalpha(*p)) {
                                        ok = FALSE;
                                        break;
                                    }
                                }
                                if (!ok) add_error(plan->errors, "%s expects a valid HTTP method token (got '%s').", flag_primary_opt(def), val);
                            }
                        } else if (def->allowed && !allowed_contains(def->allowed, val, TRUE)) {
                            add_error(plan->errors, "%s has invalid value '%s'. Allowed: %s.", flag_primary_opt(def), val, def->allowed);
                        }
                        break;
                    }
                    case FLAG_MULTI_ENUM: {
                        if (g_strcmp0(def->id, "technique") == 0) {
                            /* sqlmap accepts the letters concatenated (e.g. "BEUSTQ"), optionally comma separated. */
                            gboolean any = FALSE;
                            gboolean ok = TRUE;
                            char bad = 0;
                            for (const char *p = val; *p; p++) {
                                if (*p == ',' || g_ascii_isspace(*p)) continue;
                                any = TRUE;
                                if (!allowed_contains(def->allowed, (char[]){ *p, '\0' }, TRUE)) {
                                    ok = FALSE;
                                    bad = *p;
                                    break;
                                }
                            }
                            if (!ok) add_error(plan->errors, "%s has invalid technique '%c'. Allowed techniques: %s.", flag_primary_opt(def), bad, def->allowed);
                            else if (!any) add_error(plan->errors, "%s requires at least one technique from %s.", flag_primary_opt(def), def->allowed);
                            break;
                        }
                        char **tokens = g_strsplit(val, ",", -1);
                        gboolean any = FALSE;
                        for (int k = 0; tokens[k]; k++) {
                            char *t = g_strstrip(tokens[k]);
                            if (!*t) continue;
                            any = TRUE;
                            if (def->allowed && !allowed_contains(def->allowed, t, TRUE)) {
                                add_error(plan->errors, "%s has invalid choice '%s'. Allowed: %s.", flag_primary_opt(def), t, def->allowed);
                            }
                        }
                        if (!any) add_error(plan->errors, "%s requires at least one choice.", flag_primary_opt(def));
                        g_strfreev(tokens);
                        break;
                    }
                    case FLAG_MULTI_TEXT: {
                        if (g_strcmp0(def->id, "header") == 0 || g_strcmp0(def->id, "headers") == 0) {
                            char **lines = g_strsplit(val, "\n", -1);
                            for (int k = 0; lines[k]; k++) {
                                char *line = g_strstrip(lines[k]);
                                if (*line && !strchr(line, ':')) {
                                    add_error(plan->errors, "%s line '%s' must use the 'Name: value' format.", flag_primary_opt(def), line);
                                }
                            }
                            g_strfreev(lines);
                        } else if (g_strcmp0(def->id, "tamper") == 0) {
                            char **tokens = g_strsplit(val, ",", -1);
                            for (int k = 0; tokens[k]; k++) {
                                char *t = g_strstrip(tokens[k]);
                                if (!*t) add_error(plan->errors, "--tamper contains an empty script name.");
                                for (const char *p = t; *p; p++) {
                                    if (!(g_ascii_isalnum(*p) || *p == '_' || *p == '-')) {
                                        add_error(plan->errors, "Invalid tamper script name '%s'.", t);
                                        break;
                                    }
                                }
                            }
                            g_strfreev(tokens);
                        }
                        break;
                    }
                    case FLAG_STRING:
                    case FLAG_SECRET:
                    case FLAG_FILE:
                    case FLAG_DIR:
                        if (g_strcmp0(def->id, "delay") == 0 || g_strcmp0(def->id, "timeout") == 0 || g_strcmp0(def->id, "time-limit") == 0) {
                            if (!validators_is_number(val, TRUE) || g_ascii_strtod(val, NULL) < 0 ||
                                (g_strcmp0(def->id, "delay") != 0 && g_ascii_strtod(val, NULL) <= 0)) {
                                add_error(plan->errors, "%s expects a positive number (got '%s').", flag_primary_opt(def), val);
                            }
                        } else if (g_strcmp0(def->id, "proxy") == 0) {
                            if (!g_str_has_prefix(val, "http://") && !g_str_has_prefix(val, "https://") &&
                                !g_str_has_prefix(val, "socks4://") && !g_str_has_prefix(val, "socks5://") &&
                                !g_str_has_prefix(val, "socks5h://")) {
                                add_error(plan->errors, "--proxy must include a scheme (http://, https://, socks4://, socks5://).");
                            }
                        } else if (g_strcmp0(def->id, "union-cols") == 0) {
                            if (!g_regex_match_simple("^[0-9]+(-[0-9]+)?$", val, 0, 0)) {
                                add_error(plan->errors, "--union-cols expects a number or range such as 1-10 (got '%s').", val);
                            }
                        }
                        break;
                    default:
                        break;
                }
            }
            g_free(trimmed_val);
        }
        if (def->requires) {
            char **req = g_strsplit(def->requires, ",", -1);
            for (int k = 0; req[k]; k++) {
                char *rid = g_strstrip(req[k]);
                if (*rid && !flag_is_enabled(store, rid)) {
                    add_error(plan->errors, "Option %s requires --%s.", flag_primary_opt(def), rid);
                }
            }
            g_strfreev(req);
        }
        if (def->conflicts) {
            char **con = g_strsplit(def->conflicts, ",", -1);
            for (int k = 0; con[k]; k++) {
                char *cid = g_strstrip(con[k]);
                if (!*cid || !flag_is_enabled(store, cid)) continue;
                const FlagDef *other = flag_find_by_id(cid);
                gboolean other_lists = other && other->conflicts && list_contains_csv(other->conflicts, def->id);
                if (other_lists && g_strcmp0(def->id, cid) > 0) continue;
                add_error(plan->errors, "Options %s and --%s conflict and cannot be used together.", flag_primary_opt(def), cid);
            }
            g_strfreev(con);
        }
    }

    /* Target presence and Scope Guard. */
    char *target = NULL;
    command_scope_validate_flags(store, scope, plan->errors, &target);
    plan->target_url = target;

    /* Safe Mode enforcement. */
    if (safe_mode) {
        for (guint i = 0; i < store->values->len; i++) {
            FlagValue *v = g_ptr_array_index(store->values, i);
            if (v->enabled && v->def->dangerous) {
                add_error(plan->errors, "Safe Mode blocks risky option %s (%s). Disable Safe Mode in Settings and confirm explicitly to use it.",
                          flag_primary_opt(v->def), v->def->description);
            }
        }
        if (!flag_is_enabled(store, "batch")) add_error(plan->errors, "Safe Mode requires --batch so sqlmap never waits for interactive input.");
        if (flag_is_enabled(store, "level") && atoi(flag_get_value(store, "level")) > 2) {
            add_error(plan->errors, "Safe Mode limits --level to 2 (selected %s).", flag_get_value(store, "level"));
        }
        if (flag_is_enabled(store, "risk") && atoi(flag_get_value(store, "risk")) > 1) {
            add_error(plan->errors, "Safe Mode limits --risk to 1 (selected %s).", flag_get_value(store, "risk"));
        }
        if (flag_is_enabled(store, "threads") && atoi(flag_get_value(store, "threads")) > 2) {
            add_error(plan->errors, "Safe Mode limits --threads to 2 (selected %s).", flag_get_value(store, "threads"));
        }
        if (flag_is_enabled(store, "crawl") && atoi(flag_get_value(store, "crawl")) > 2) {
            add_error(plan->errors, "Safe Mode limits --crawl to 2 (selected %s).", flag_get_value(store, "crawl"));
        }
    }

    /* Warnings. */
    if (!flag_is_enabled(store, "batch")) {
        add_warning(plan->warnings, "Unattended runs should enable --batch; stdin is closed for GUI scans, so interactive prompts cannot be answered.");
    }
    if (flag_is_enabled(store, "risk") && atoi(flag_get_value(store, "risk")) >= 2) {
        add_warning(plan->warnings, "Risk level %s enables more intrusive tests (e.g. heavy time-based or OR-based payloads).", flag_get_value(store, "risk"));
    }
    if (flag_is_enabled(store, "level") && atoi(flag_get_value(store, "level")) >= 3) {
        add_warning(plan->warnings, "Level %s tests many additional injection points and can take significantly longer.", flag_get_value(store, "level"));
    }
    if (flag_is_enabled(store, "threads") && atoi(flag_get_value(store, "threads")) > 4) {
        add_warning(plan->warnings, "More than 4 threads can overload fragile targets or trigger rate limiting.");
    }
    if (!safe_mode) {
        GPtrArray *dangerous = flag_store_dangerous_enabled(store);
        if (dangerous->len > 0) {
            GString *names = g_string_new(NULL);
            for (guint i = 0; i < dangerous->len; i++) {
                const FlagDef *d = g_ptr_array_index(dangerous, i);
                if (names->len) g_string_append(names, ", ");
                g_string_append(names, flag_primary_opt(d));
            }
            add_warning(plan->warnings, "Potentially destructive or privileged options enabled: %s. Explicit confirmation is required before execution.", names->str);
            g_string_free(names, TRUE);
        }
        g_ptr_array_free(dangerous, TRUE);
    }
    for (guint i = 0; i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        if (v->enabled && value_is_interactive_flag(v->def->id)) {
            add_warning(plan->warnings, "Interactive option %s will not receive keyboard input because scan stdin is closed.", flag_primary_opt(v->def));
        }
    }
    if (flag_is_enabled(store, "data") && flag_is_enabled(store, "method") &&
        g_ascii_strcasecmp(flag_get_value(store, "method"), "GET") == 0) {
        add_warning(plan->warnings, "--data is combined with --method=GET; sqlmap may send a body with GET or ignore the method override.");
    }
    if (flag_is_enabled(store, "dump-all")) {
        add_warning(plan->warnings, "--dump-all can retrieve very large amounts of data and take a long time.");
    }

    /* Build argument vector in registry order. */
    for (guint i = 0; i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        const FlagDef *def = v->def;
        if (!v->enabled) continue;
        const char *opt = flag_primary_opt(def);
        if (def->is_bool) {
            g_ptr_array_add(plan->argv, g_strdup(opt));
            continue;
        }
        const char *raw = v->value ? v->value : "";
        char *expanded = (def->type == FLAG_FILE || def->type == FLAG_DIR) ? path_expand_user(raw) : g_strdup(raw);
        if (def->repeatable) {
            char **lines = g_strsplit(expanded, "\n", -1);
            for (int k = 0; lines[k]; k++) {
                char *line = g_strstrip(lines[k]);
                if (!*line) continue;
                g_ptr_array_add(plan->argv, g_strdup(opt));
                g_ptr_array_add(plan->argv, g_strdup(line));
            }
            g_strfreev(lines);
        } else if (opt[0] == '-' && opt[1] == '-') {
            char *arg = g_strdup_printf("%s=%s", opt, expanded);
            g_ptr_array_add(plan->argv, arg);
        } else {
            g_ptr_array_add(plan->argv, g_strdup(opt));
            g_ptr_array_add(plan->argv, g_strdup(expanded));
        }
        g_free(expanded);
    }
    g_ptr_array_add(plan->argv, NULL);
    plan->display = command_argv_display_masked(plan->argv);
    return plan;
}

void scan_plan_free(ScanPlan *plan) {
    if (!plan) return;
    if (plan->argv) g_ptr_array_free(plan->argv, TRUE);
    if (plan->errors) g_ptr_array_free(plan->errors, TRUE);
    if (plan->warnings) g_ptr_array_free(plan->warnings, TRUE);
    g_free(plan->display);
    g_free(plan->target_url);
    g_free(plan);
}
