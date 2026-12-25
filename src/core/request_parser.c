#include "sqlhelm.h"
#include <string.h>

static void http_header_free(HttpHeader *h) {
    if (!h) return;
    g_free(h->name);
    g_free(h->value);
    g_free(h);
}

void http_request_free(HttpRequest *req) {
    if (!req) return;
    g_free(req->raw);
    g_free(req->method);
    g_free(req->target);
    g_free(req->version);
    g_free(req->host);
    if (req->headers) g_ptr_array_free(req->headers, TRUE);
    g_free(req->body);
    g_free(req->absolute_url);
    parsed_url_free(req->url);
    g_free(req);
}

const char *http_request_header(const HttpRequest *req, const char *name) {
    if (!req || !req->headers || !name) return NULL;
    for (guint i = 0; i < req->headers->len; i++) {
        HttpHeader *h = g_ptr_array_index(req->headers, i);
        if (g_ascii_strcasecmp(h->name, name) == 0) return h->value;
    }
    return NULL;
}

void http_request_remove_header(HttpRequest *req, const char *name) {
    if (!req || !req->headers || !name) return;
    for (guint i = 0; i < req->headers->len;) {
        HttpHeader *h = g_ptr_array_index(req->headers, i);
        if (g_ascii_strcasecmp(h->name, name) == 0) {
            g_ptr_array_remove_index(req->headers, i);
        } else {
            i++;
        }
    }
}

void http_request_set_header(HttpRequest *req, const char *name, const char *value) {
    if (!req || !name) return;
    if (!req->headers) req->headers = g_ptr_array_new_with_free_func((GDestroyNotify)http_header_free);
    for (guint i = 0; i < req->headers->len; i++) {
        HttpHeader *h = g_ptr_array_index(req->headers, i);
        if (g_ascii_strcasecmp(h->name, name) == 0) {
            g_free(h->value);
            h->value = g_strdup(value ? value : "");
            return;
        }
    }
    HttpHeader *h = g_new0(HttpHeader, 1);
    h->name = g_strdup(name);
    h->value = g_strdup(value ? value : "");
    g_ptr_array_add(req->headers, h);
}

gboolean request_is_probably_raw(const char *text) {
    if (!text) return FALSE;
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') text++;
    if (!*text) return FALSE;
    if (g_ascii_strncasecmp(text, "http://", 7) == 0 || g_ascii_strncasecmp(text, "https://", 8) == 0) {
        return FALSE;
    }
    char *line_end = strpbrk(text, "\r\n");
    char *first = line_end ? g_strndup(text, (gsize)(line_end - text)) : g_strdup(text);
    char *trimmed = g_strstrip(first);
    char **parts = g_strsplit_set(trimmed, " \t", -1);
    int nonempty = 0;
    gboolean has_method = FALSE, has_version = FALSE;
    for (int i = 0; parts[i]; i++) {
        if (!parts[i][0]) continue;
        if (nonempty == 0) {
            has_method = TRUE;
            for (char *p = parts[i]; *p; p++) {
                if (!g_ascii_isalpha(*p)) {
                    has_method = FALSE;
                    break;
                }
            }
        } else if (g_ascii_strncasecmp(parts[i], "HTTP/", 5) == 0) {
            has_version = TRUE;
        }
        nonempty++;
    }
    gboolean ok = nonempty == 3 && has_method && has_version;
    g_strfreev(parts);
    g_free(first);
    return ok;
}

static char *normalize_newlines(const char *raw) {
    GString *out = g_string_sized_new(strlen(raw) + 8);
    for (size_t i = 0; raw[i]; i++) {
        if (raw[i] == '\r') {
            if (raw[i + 1] == '\n') i++;
            g_string_append_c(out, '\n');
        } else {
            g_string_append_c(out, raw[i]);
        }
    }
    return g_string_free(out, FALSE);
}

static char *absolute_url_for_request(const char *target, const char *host, GPtrArray *headers) {
    if (!target) return NULL;
    if (g_ascii_strncasecmp(target, "http://", 7) == 0 || g_ascii_strncasecmp(target, "https://", 8) == 0) {
        return g_strdup(target);
    }
    if (!host || !*host) return g_strdup(target);
    const char *scheme = "http";
    for (guint i = 0; headers && i < headers->len; i++) {
        HttpHeader *h = g_ptr_array_index(headers, i);
        if (g_ascii_strcasecmp(h->name, "X-Forwarded-Proto") == 0 && g_ascii_strcasecmp(h->value, "https") == 0) {
            scheme = "https";
        }
        if (g_ascii_strcasecmp(h->name, "X-Forwarded-Ssl") == 0 && g_ascii_strcasecmp(h->value, "on") == 0) {
            scheme = "https";
        }
    }
    GString *url = g_string_new(NULL);
    if (g_ascii_strncasecmp(target, "https://", 8) == 0 || g_ascii_strncasecmp(target, "http://", 7) == 0) {
        g_string_append(url, target);
    } else {
        g_string_append_printf(url, "%s://%s", scheme, host);
        if (target[0] != '/') g_string_append_c(url, '/');
        g_string_append(url, target);
    }
    return g_string_free(url, FALSE);
}

HttpRequest *request_parse(const char *raw, GError **error) {
    if (!raw || !*raw) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty HTTP request");
        return NULL;
    }
    char *norm = normalize_newlines(raw);
    char *p = norm;
    char *line_end = strchr(p, '\n');
    char *first = line_end ? g_strndup(p, (gsize)(line_end - p)) : g_strdup(p);
    char *trimmed = g_strstrip(g_strdup(first));
    char **parts = g_strsplit_set(trimmed, " \t", -1);
    GPtrArray *tokens = g_ptr_array_new();
    for (int i = 0; parts[i]; i++) {
        if (parts[i][0]) g_ptr_array_add(tokens, parts[i]);
    }
    if (tokens->len != 3) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "Invalid HTTP request line (expected: METHOD target HTTP/version)");
        g_ptr_array_free(tokens, TRUE);
        g_strfreev(parts);
        g_free(trimmed);
        g_free(first);
        g_free(norm);
        return NULL;
    }
    const char *method = g_ptr_array_index(tokens, 0);
    const char *target = g_ptr_array_index(tokens, 1);
    const char *version = g_ptr_array_index(tokens, 2);
    gboolean method_ok = *method != '\0';
    for (const char *q = method; *q; q++) {
        if (!g_ascii_isalpha(*q)) {
            method_ok = FALSE;
            break;
        }
    }
    if (!method_ok || g_ascii_strncasecmp(version, "HTTP/", 5) != 0) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid HTTP method or version");
        g_ptr_array_free(tokens, TRUE);
        g_strfreev(parts);
        g_free(trimmed);
        g_free(first);
        g_free(norm);
        return NULL;
    }
    HttpRequest *req = g_new0(HttpRequest, 1);
    req->raw = g_strdup(raw);
    req->method = g_ascii_strup(method, -1);
    req->target = g_strdup(target);
    req->version = g_strdup(version);
    req->headers = g_ptr_array_new_with_free_func((GDestroyNotify)http_header_free);
    req->is_request = TRUE;
    g_ptr_array_free(tokens, TRUE);
    g_strfreev(parts);
    g_free(trimmed);
    g_free(first);

    p = line_end ? line_end + 1 : p + strlen(p);
    gboolean in_body = FALSE;
    char *body_start = NULL;
    while (*p) {
        char *next = strchr(p, '\n');
        char *line = next ? g_strndup(p, (gsize)(next - p)) : g_strdup(p);
        if (!in_body && line[0] == '\0') {
            in_body = TRUE;
            body_start = next ? next + 1 : p + strlen(p);
            g_free(line);
            break;
        }
        if (in_body) {
            g_free(line);
            break;
        }
        if ((line[0] == ' ' || line[0] == '\t') && req->headers->len > 0) {
            HttpHeader *prev = g_ptr_array_index(req->headers, req->headers->len - 1);
            char *cont = g_strstrip(g_strdup(line));
            char *joined = g_strconcat(prev->value, " ", cont, NULL);
            g_free(prev->value);
            prev->value = joined;
            g_free(cont);
        } else {
            char *colon = strchr(line, ':');
            if (colon) {
                *colon = '\0';
                char *name = g_strstrip(g_strdup(line));
                char *value = g_strstrip(g_strdup(colon + 1));
                if (*name) {
                    HttpHeader *h = g_new0(HttpHeader, 1);
                    h->name = name;
                    h->value = value;
                    g_ptr_array_add(req->headers, h);
                } else {
                    g_free(name);
                    g_free(value);
                }
            }
        }
        g_free(line);
        if (!next) break;
        p = next + 1;
    }
    if (in_body && body_start) {
        req->body = g_strdup(body_start);
    } else {
        req->body = g_strdup("");
    }
    g_free(norm);

    const char *host = http_request_header(req, "Host");
    req->host = host ? g_strdup(host) : NULL;
    req->absolute_url = absolute_url_for_request(req->target, req->host, req->headers);
    if (req->absolute_url) req->url = url_parse(req->absolute_url);
    return req;
}

HttpRequest *request_from_url(const char *url) {
    if (!url) return NULL;
    HttpRequest *req = g_new0(HttpRequest, 1);
    req->method = g_strdup("GET");
    req->version = g_strdup("HTTP/1.1");
    req->headers = g_ptr_array_new_with_free_func((GDestroyNotify)http_header_free);
    req->body = g_strdup("");
    req->absolute_url = g_strdup(url);
    req->url = url_parse(url);
    req->is_request = FALSE;
    if (req->url && req->url->host) {
        char *host = NULL;
        if (req->url->port) host = g_strdup_printf("%s:%s", req->url->host, req->url->port);
        else host = g_strdup(req->url->host);
        req->host = g_strdup(host);
        http_request_set_header(req, "Host", host);
        g_free(host);
        GString *target = g_string_new(NULL);
        g_string_append(target, req->url->path && *req->url->path ? req->url->path : "/");
        if (req->url->query) {
            g_string_append_c(target, '?');
            g_string_append(target, req->url->query);
        }
        req->target = g_string_free(target, FALSE);
    } else {
        req->target = g_strdup(url);
    }
    req->raw = request_rebuild(req);
    return req;
}

char *request_rebuild(const HttpRequest *req) {
    if (!req) return g_strdup("");
    GString *out = g_string_new(NULL);
    g_string_append_printf(out, "%s %s %s\r\n",
                           req->method ? req->method : "GET",
                           req->target ? req->target : "/",
                           req->version ? req->version : "HTTP/1.1");
    for (guint i = 0; req->headers && i < req->headers->len; i++) {
        HttpHeader *h = g_ptr_array_index(req->headers, i);
        g_string_append_printf(out, "%s: %s\r\n", h->name, h->value);
    }
    g_string_append(out, "\r\n");
    if (req->body) g_string_append(out, req->body);
    return g_string_free(out, FALSE);
}

DiscoveredParam *discovered_param_new(const char *name, const char *value, const char *location,
                                      const char *source, gboolean selected, gboolean custom) {
    DiscoveredParam *p = g_new0(DiscoveredParam, 1);
    p->name = g_strdup(name ? name : "");
    p->value = g_strdup(value ? value : "");
    p->location = g_strdup(location ? location : "GET");
    p->data_type = g_strdup(validators_guess_type(value));
    p->source = g_strdup(source ? source : "");
    p->selected = selected;
    p->custom = custom;
    return p;
}

DiscoveredParam *discovered_param_copy(const DiscoveredParam *p) {
    if (!p) return NULL;
    DiscoveredParam *c = discovered_param_new(p->name, p->value, p->location, p->source, p->selected, p->custom);
    g_free(c->data_type);
    c->data_type = g_strdup(p->data_type);
    return c;
}

void discovered_param_free(DiscoveredParam *p) {
    if (!p) return;
    g_free(p->name);
    g_free(p->value);
    g_free(p->location);
    g_free(p->data_type);
    g_free(p->source);
    g_free(p);
}

gboolean request_extract_form_body_params(const char *body, GPtrArray *out, const char *source) {
    if (!body || !*body) return TRUE;
    char *trimmed = g_strstrip(g_strdup(body));
    if (!strchr(trimmed, '=')) {
        g_free(trimmed);
        return FALSE;
    }
    gboolean any = FALSE;
    char **segments = g_strsplit(trimmed, "&", -1);
    for (int i = 0; segments[i]; i++) {
        if (!segments[i][0]) continue;
        char *eq = strchr(segments[i], '=');
        char *name_raw = eq ? g_strndup(segments[i], (gsize)(eq - segments[i])) : g_strdup(segments[i]);
        char *value_raw = eq ? g_strdup(eq + 1) : g_strdup("");
        char *name = encoding_html_decode(encoding_url_decode(name_raw, TRUE, NULL));
        char *value = encoding_html_decode(encoding_url_decode(value_raw, TRUE, NULL));
        if (*name) {
            g_ptr_array_add(out, discovered_param_new(name, value, "POST", source ? source : "POST body", TRUE, FALSE));
            any = TRUE;
        }
        g_free(name);
        g_free(value);
        g_free(name_raw);
        g_free(value_raw);
    }
    g_strfreev(segments);
    g_free(trimmed);
    return any;
}

static gboolean header_is_skipped_for_params(const char *name) {
    static const char *skip[] = {
        "Host", "Content-Length", "Content-Type", "Connection", "Accept-Encoding", "Accept",
        "Accept-Language", "Cache-Control", "Pragma", "Upgrade-Insecure-Requests", "TE",
        "Transfer-Encoding", "Cookie", "If-Modified-Since", "If-None-Match", "DNT", NULL
    };
    for (int i = 0; skip[i]; i++) {
        if (g_ascii_strcasecmp(name, skip[i]) == 0) return TRUE;
    }
    if (g_ascii_strncasecmp(name, "Sec-", 4) == 0) return TRUE;
    return FALSE;
}

gboolean request_extract_parameters(HttpRequest *req, GPtrArray *out, GError **error) {
    (void)error;
    if (!req || !out) return FALSE;
    if (!req->url && req->absolute_url) req->url = url_parse(req->absolute_url);
    ParsedUrl *u = req->url;
    if (u && u->params) {
        for (guint i = 0; i < u->params->len; i++) {
            QueryParam *qp = g_ptr_array_index(u->params, i);
            const char *name = qp->name_decoded && *qp->name_decoded ? qp->name_decoded : qp->name_raw;
            if (!name || !*name) continue;
            g_ptr_array_add(out, discovered_param_new(name, qp->value_decoded, "GET", "URL query", TRUE, FALSE));
        }
    }
    if (req->body && *req->body) {
        const char *ctype = http_request_header(req, "Content-Type");
        gboolean is_json = ctype && strstr(ctype, "json") != NULL;
        gboolean is_xml = ctype && (strstr(ctype, "xml") != NULL);
        gboolean parsed = FALSE;
        if (!is_json && !is_xml) {
            parsed = request_extract_form_body_params(req->body, out, "POST body");
        }
        if (!parsed) {
            DiscoveredParam *p = discovered_param_new("body", req->body, "POST", "Request body (raw)", FALSE, FALSE);
            g_ptr_array_add(out, p);
        }
    }
    const char *cookie = http_request_header(req, "Cookie");
    if (cookie && *cookie) {
        char **pairs = g_strsplit(cookie, ";", -1);
        for (int i = 0; pairs[i]; i++) {
            char *part = g_strstrip(g_strdup(pairs[i]));
            if (!*part) {
                g_free(part);
                continue;
            }
            char *eq = strchr(part, '=');
            char *name = eq ? g_strndup(part, (gsize)(eq - part)) : g_strdup(part);
            char *value_raw = eq ? g_strdup(eq + 1) : g_strdup("");
            char *name_t = g_strstrip(name);
            char *value = encoding_html_decode(encoding_url_decode(value_raw, FALSE, NULL));
            if (*name_t) {
                g_ptr_array_add(out, discovered_param_new(name_t, value, "Cookie", "Cookie header", TRUE, FALSE));
            }
            g_free(name);
            g_free(value);
            g_free(value_raw);
            g_free(part);
        }
        g_strfreev(pairs);
    }
    for (guint i = 0; req->headers && i < req->headers->len; i++) {
        HttpHeader *h = g_ptr_array_index(req->headers, i);
        if (header_is_skipped_for_params(h->name)) continue;
        char *source = g_strdup_printf("HTTP header: %s", h->name);
        g_ptr_array_add(out, discovered_param_new(h->name, h->value, "Header", source, FALSE, FALSE));
        g_free(source);
    }
    if (u && u->path) {
        char *decoded_path = u->decoded_path ? g_strdup(u->decoded_path) : g_strdup(u->path);
        char **segs = g_strsplit(decoded_path, "/", -1);
        int idx = 0;
        for (int i = 0; segs[i]; i++) {
            if (!segs[i][0]) continue;
            char *seg = g_strdup(segs[i]);
            char *semi = strchr(seg, ';');
            char *path_part = seg;
            if (semi) {
                *semi = '\0';
                char *matrix = semi + 1;
                char **mpairs = g_strsplit(matrix, ";", -1);
                for (int k = 0; mpairs[k]; k++) {
                    char *eq = strchr(mpairs[k], '=');
                    if (!eq) continue;
                    char *mn = g_strndup(mpairs[k], (gsize)(eq - mpairs[k]));
                    if (*mn) {
                        g_ptr_array_add(out, discovered_param_new(mn, eq + 1, "URI", "URL path matrix parameter", TRUE, FALSE));
                    }
                    g_free(mn);
                }
                g_strfreev(mpairs);
            }
            if (*path_part && validators_is_number(path_part, FALSE)) {
                char *name = g_strdup_printf("path[%d]", idx);
                g_ptr_array_add(out, discovered_param_new(name, path_part, "URI", "URL path segment", FALSE, FALSE));
                g_free(name);
            }
            idx++;
            g_free(seg);
        }
        g_strfreev(segs);
        g_free(decoded_path);
    }
    return TRUE;
}

char *params_preview_request(const HttpRequest *base, const char *target_url, GPtrArray *params) {
    HttpRequest *tmp = NULL;
    const HttpRequest *req = base;
    if (!req) {
        tmp = request_from_url(target_url ? target_url : "");
        req = tmp;
    }
    char *raw = request_rebuild(req);
    GString *out = g_string_new(raw);
    g_free(raw);
    GString *testable = g_string_new(NULL);
    GString *headers = g_string_new(NULL);
    GString *cookies = g_string_new(NULL);
    gboolean has_post = FALSE;
    for (guint i = 0; params && i < params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(params, i);
        if (!p->selected) continue;
        if (g_strcmp0(p->location, "GET") == 0) {
            if (testable->len) g_string_append_c(testable, ',');
            g_string_append(testable, p->name);
        } else if (g_strcmp0(p->location, "POST") == 0) {
            has_post = TRUE;
            if (testable->len) g_string_append_c(testable, ',');
            g_string_append(testable, p->name);
        } else if (g_strcmp0(p->location, "Cookie") == 0) {
            if (testable->len) g_string_append_c(testable, ',');
            g_string_append(testable, p->name);
            if (cookies->len) g_string_append(cookies, "; ");
            g_string_append_printf(cookies, "%s=%s", p->name, p->value);
        } else if (g_strcmp0(p->location, "Header") == 0) {
            if (headers->len) g_string_append_c(headers, '\n');
            g_string_append_printf(headers, "%s: %s*", p->name, p->value);
        }
    }
    g_string_append(out, "\n\n# ---- SQLHelm parameter selection ----\n");
    g_string_append_printf(out, "# Selected testable parameters (-p): %s\n", testable->len ? testable->str : "(none)");
    if (headers->len) g_string_append_printf(out, "# Header injection markers (--headers):\n# %s\n", headers->str);
    if (has_post) g_string_append(out, "# Note: POST parameters are filtered with -p; the request body above is unchanged.\n");
    g_string_append(out, "# Deselecting a parameter only excludes it from testing; the raw request is never modified here.\n");
    g_string_free(testable, TRUE);
    g_string_free(headers, TRUE);
    g_string_free(cookies, TRUE);
    if (tmp) http_request_free(tmp);
    return g_string_free(out, FALSE);
}
