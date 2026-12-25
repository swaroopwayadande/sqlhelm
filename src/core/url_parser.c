#include "sqlhelm.h"
#include <string.h>

static void query_param_free(QueryParam *p) {
    if (!p) return;
    g_free(p->name_raw);
    g_free(p->value_raw);
    g_free(p->name_decoded);
    g_free(p->value_decoded);
    g_free(p->value_nested_decoded);
    g_free(p->value_base64_decoded);
    g_free(p);
}

void url_query_params_free(GPtrArray *params) {
    if (!params) return;
    g_ptr_array_free(params, TRUE);
}

static QueryParam *query_param_parse(const char *segment, int max_depth) {
    QueryParam *p = g_new0(QueryParam, 1);
    const char *eq = strchr(segment, '=');
    if (eq) {
        p->name_raw = g_strndup(segment, (gsize)(eq - segment));
        p->value_raw = g_strdup(eq + 1);
        p->has_equals = TRUE;
    } else {
        p->name_raw = g_strdup(segment);
        p->value_raw = g_strdup("");
        p->has_equals = FALSE;
    }
    gboolean name_changed = FALSE, value_changed = FALSE;
    char *n1 = encoding_url_decode(p->name_raw, TRUE, &name_changed);
    char *v1 = encoding_url_decode(p->value_raw, TRUE, &value_changed);
    p->name_decoded = encoding_html_decode(n1);
    p->value_decoded = encoding_html_decode(v1);
    p->name_changed = name_changed || g_strcmp0(p->name_raw, p->name_decoded) != 0;
    p->value_changed = value_changed || g_strcmp0(p->value_raw, p->value_decoded) != 0;
    g_free(n1);
    g_free(v1);

    int depth = 0;
    gboolean nested_changed = FALSE;
    char *nested = encoding_nested_url_decode(p->value_raw, max_depth, &depth, &nested_changed);
    char *nested_html = encoding_html_decode(nested);
    p->nested_depth = depth;
    if (nested_changed && g_strcmp0(nested_html, p->value_decoded) != 0) {
        p->value_nested_decoded = g_strdup(nested_html);
    }
    g_free(nested);
    g_free(nested_html);

    p->is_empty = (p->value_raw[0] == '\0');
    char *b64 = encoding_try_base64_text(p->value_decoded);
    if (!b64) b64 = encoding_try_base64_text(p->value_raw);
    if (b64 && g_strcmp0(b64, p->value_decoded) != 0 && g_strcmp0(b64, p->value_raw) != 0) {
        p->value_base64_decoded = b64;
    } else {
        g_free(b64);
    }
    return p;
}

static GPtrArray *parse_query_internal(const char *query, int max_depth) {
    GPtrArray *params = g_ptr_array_new_with_free_func((GDestroyNotify)query_param_free);
    if (!query || !*query) return params;
    if (*query == '?') query++;
    char **segments = g_strsplit(query, "&", -1);
    for (int i = 0; segments[i]; i++) {
        if (segments[i][0] == '\0') continue;
        g_ptr_array_add(params, query_param_parse(segments[i], max_depth));
    }
    g_strfreev(segments);
    for (guint i = 0; i < params->len; i++) {
        QueryParam *a = g_ptr_array_index(params, i);
        if (!a->name_decoded || !*a->name_decoded) continue;
        int count = 0;
        for (guint j = 0; j < params->len; j++) {
            QueryParam *b = g_ptr_array_index(params, j);
            if (g_strcmp0(a->name_decoded, b->name_decoded) == 0) count++;
        }
        if (count > 1) a->is_duplicate = TRUE;
    }
    return params;
}

gboolean url_parse_query(const char *query, int max_depth, GPtrArray **params_out, GError **error) {
    (void)error;
    if (!params_out) return FALSE;
    *params_out = parse_query_internal(query, max_depth);
    return TRUE;
}

ParsedUrl *url_parse_with_depth(const char *url, int max_depth) {
    if (!url) return NULL;
    if (max_depth < 0) max_depth = 0;
    ParsedUrl *u = g_new0(ParsedUrl, 1);
    u->original = g_strdup(url);
    u->params = g_ptr_array_new_with_free_func((GDestroyNotify)query_param_free);

    char *work = g_strstrip(g_strdup(url));
    char *frag = strchr(work, '#');
    if (frag) {
        *frag = '\0';
        u->fragment = g_strdup(frag + 1);
    }

    char *rest = work;
    /* Scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":" */
    char *colon = strchr(work, ':');
    if (colon) {
        gboolean before_delim = TRUE;
        for (char *q = work; q < colon; q++) {
            if (*q == '/' || *q == '?') {
                before_delim = FALSE;
                break;
            }
        }
        if (before_delim && colon > work && g_ascii_isalpha(work[0])) {
            gboolean scheme_ok = TRUE;
            for (char *q = work + 1; q < colon; q++) {
                if (!(g_ascii_isalnum(*q) || *q == '+' || *q == '-' || *q == '.')) {
                    scheme_ok = FALSE;
                    break;
                }
            }
            if (scheme_ok) {
                u->scheme = g_strndup(work, (gsize)(colon - work));
                rest = colon + 1;
            }
        }
    }

    if (rest[0] == '/' && rest[1] == '/') {
        u->has_authority = TRUE;
        rest += 2;
        char *auth_end = rest;
        while (*auth_end && *auth_end != '/' && *auth_end != '?') auth_end++;
        char *authority = g_strndup(rest, (gsize)(auth_end - rest));
        char *at = strrchr(authority, '@');
        char *hostport = authority;
        if (at) {
            *at = '\0';
            u->userinfo = g_strdup(authority);
            hostport = at + 1;
        }
        if (hostport[0] == '[') {
            char *close = strchr(hostport, ']');
            if (close) {
                u->host = g_strndup(hostport + 1, (gsize)(close - hostport - 1));
                if (close[1] == ':' && close[2]) u->port = g_strdup(close + 2);
            } else {
                u->host = g_strdup(hostport);
            }
        } else {
            char *last_colon = strrchr(hostport, ':');
            if (last_colon) {
                gboolean digits = TRUE;
                for (char *q = last_colon + 1; *q; q++) {
                    if (!g_ascii_isdigit(*q)) {
                        digits = FALSE;
                        break;
                    }
                }
                if (digits) {
                    u->host = g_strndup(hostport, (gsize)(last_colon - hostport));
                    if (last_colon[1]) u->port = g_strdup(last_colon + 1);
                } else {
                    u->host = g_strdup(hostport);
                }
            } else {
                u->host = g_strdup(hostport);
            }
        }
        g_free(authority);
        rest = auth_end;
    }

    char *qmark = strchr(rest, '?');
    if (qmark) {
        u->path = g_strndup(rest, (gsize)(qmark - rest));
        u->query = g_strdup(qmark + 1);
    } else {
        u->path = g_strdup(rest);
    }
    g_free(work);

    u->decoded_path = encoding_html_decode(encoding_url_decode(u->path ? u->path : "", FALSE, NULL));
    if (u->query) {
        u->decoded_query = encoding_html_decode(encoding_url_decode(u->query, FALSE, NULL));
        GPtrArray *params = parse_query_internal(u->query, max_depth);
        g_ptr_array_free(u->params, TRUE);
        u->params = params;
    }
    if (u->fragment) {
        u->decoded_fragment = encoding_html_decode(encoding_url_decode(u->fragment, FALSE, NULL));
    }
    int depth = 0;
    char *nested = encoding_nested_url_decode(url, max_depth, &depth, NULL);
    u->decoded_nested_url = encoding_html_decode(nested);
    g_free(nested);
    return u;
}

ParsedUrl *url_parse(const char *url) {
    return url_parse_with_depth(url, 3);
}

void parsed_url_free(ParsedUrl *u) {
    if (!u) return;
    g_free(u->original);
    g_free(u->scheme);
    g_free(u->userinfo);
    g_free(u->host);
    g_free(u->port);
    g_free(u->path);
    g_free(u->query);
    g_free(u->fragment);
    g_free(u->decoded_path);
    g_free(u->decoded_query);
    g_free(u->decoded_fragment);
    g_free(u->decoded_nested_url);
    url_query_params_free(u->params);
    g_free(u);
}

char *parsed_url_build(const ParsedUrl *u, gboolean encoded) {
    if (!u) return g_strdup("");
    if (encoded) return g_strdup(u->original ? u->original : "");
    GString *out = g_string_new(NULL);
    if (u->scheme) {
        g_string_append(out, u->scheme);
        g_string_append(out, ":");
    }
    if (u->has_authority) {
        g_string_append(out, "//");
        if (u->userinfo) {
            g_string_append(out, u->userinfo);
            g_string_append_c(out, '@');
        }
        if (u->host && strchr(u->host, ':')) {
            g_string_append_printf(out, "[%s]", u->host);
        } else if (u->host) {
            g_string_append(out, u->host);
        }
        if (u->port) {
            g_string_append_c(out, ':');
            g_string_append(out, u->port);
        }
    }
    g_string_append(out, u->decoded_path ? u->decoded_path : (u->path ? u->path : ""));
    if (u->query) {
        g_string_append_c(out, '?');
        g_string_append(out, u->decoded_query ? u->decoded_query : u->query);
    }
    if (u->fragment) {
        g_string_append_c(out, '#');
        g_string_append(out, u->decoded_fragment ? u->decoded_fragment : u->fragment);
    }
    return g_string_free(out, FALSE);
}

char *parsed_url_decoded_string(const ParsedUrl *u) {
    return parsed_url_build(u, FALSE);
}

char *url_resolve_reference(const char *base, const char *ref) {
    if (!ref || !*ref) return g_strdup(base ? base : "");
    if (!base || !*base) return g_strdup(ref);
    xmlChar *res = xmlBuildURI((const xmlChar *)ref, (const xmlChar *)base);
    if (!res) return g_strdup(ref);
    char *out = g_strdup((const char *)res);
    xmlFree(res);
    return out;
}

gboolean url_validate_http(const char *url, char **scheme_out, char **host_out, int *port_out, GError **error) {
    if (scheme_out) *scheme_out = NULL;
    if (host_out) *host_out = NULL;
    if (port_out) *port_out = 0;
    if (!url || !*url) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "URL is empty");
        return FALSE;
    }
    ParsedUrl *u = url_parse(url);
    gboolean ok = FALSE;
    if (!u || !u->scheme) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "URL must be absolute and include http:// or https:// and a host");
    } else if (g_ascii_strcasecmp(u->scheme, "http") != 0 && g_ascii_strcasecmp(u->scheme, "https") != 0) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "Unsupported URL scheme '%s' (only http and https are allowed)", u->scheme);
    } else if (!u->host || !*u->host) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "URL must be absolute and include http:// or https:// and a host");
    } else if (!validators_is_hostname(u->host)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid host name '%s'", u->host);
    } else {
        int port = 0;
        if (u->port && *u->port) {
            char *end = NULL;
            long p = strtol(u->port, &end, 10);
            if (!end || *end || p < 1 || p > 65535) {
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid port '%s'", u->port);
                parsed_url_free(u);
                return FALSE;
            }
            port = (int)p;
        }
        if (scheme_out) *scheme_out = g_ascii_strdown(u->scheme, -1);
        if (host_out) *host_out = g_ascii_strdown(u->host, -1);
        if (port_out) *port_out = port;
        ok = TRUE;
    }
    parsed_url_free(u);
    return ok;
}

char *url_normalize_host_entry(const char *entry) {
    if (!entry) return NULL;
    char *trimmed = g_strstrip(g_strdup(entry));
    if (!*trimmed) {
        g_free(trimmed);
        return NULL;
    }
    char *result = NULL;
    if (g_str_has_prefix(trimmed, "*.")) {
        char *rest = trimmed + 2;
        if (*rest && !strchr(rest, '/') && !strchr(rest, ':') && !strchr(rest, ' ') && validators_is_hostname(rest)) {
            result = g_ascii_strdown(rest, -1);
            if (g_str_has_suffix(result, ".")) result[strlen(result) - 1] = '\0';
            char *tmp = g_strconcat("*.", result, NULL);
            g_free(result);
            result = tmp;
        }
        g_free(trimmed);
        return result;
    }
    if (strstr(trimmed, "://")) {
        ParsedUrl *u = url_parse(trimmed);
        if (u && u->host && *u->host && validators_is_hostname(u->host)) {
            result = g_ascii_strdown(u->host, -1);
            if (g_str_has_suffix(result, ".")) result[strlen(result) - 1] = '\0';
        }
        parsed_url_free(u);
        g_free(trimmed);
        return result;
    }
    char *host = g_strdup(trimmed);
    char *slash = strchr(host, '/');
    if (slash) *slash = '\0';
    size_t len = strlen(host);
    if (len >= 2 && host[0] == '[') {
        char *close = strchr(host, ']');
        if (close) {
            char *inner = g_strndup(host + 1, (gsize)(close - host - 1));
            g_free(host);
            host = inner;
        }
    } else {
        char *last_colon = strrchr(host, ':');
        if (last_colon) {
            gboolean digits = last_colon[1] != '\0';
            for (char *q = last_colon + 1; *q; q++) {
                if (!g_ascii_isdigit(*q)) {
                    digits = FALSE;
                    break;
                }
            }
            if (digits) *last_colon = '\0';
        }
    }
    if (g_str_has_suffix(host, ".")) host[strlen(host) - 1] = '\0';
    if (*host && validators_is_hostname(host)) {
        result = g_ascii_strdown(host, -1);
    }
    g_free(host);
    g_free(trimmed);
    return result;
}
