#include "sqlhelm.h"
#include <string.h>

static gsize curl_initialized = 0;

static void ensure_curl(void) {
    if (g_once_init_enter(&curl_initialized)) {
        curl_global_init(CURL_GLOBAL_DEFAULT);
        g_once_init_leave(&curl_initialized, 1);
    }
}

typedef struct {
    GString *body;
    GString *headers;
    gboolean overflow;
} CurlBuffers;

static size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlBuffers *buf = userdata;
    size_t total = size * nmemb;
    if (buf->body->len + total > SQLHELM_MAX_FETCH_BYTES) {
        buf->overflow = TRUE;
        return 0;
    }
    g_string_append_len(buf->body, ptr, (gssize)total);
    return total;
}

static size_t curl_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlBuffers *buf = userdata;
    size_t total = size * nmemb;
    if (buf->headers->len < 256 * 1024) g_string_append_len(buf->headers, ptr, (gssize)total);
    return total;
}

static char *extract_location_header(const char *headers) {
    char **lines = g_strsplit(headers ? headers : "", "\n", -1);
    char *location = NULL;
    for (int i = 0; lines[i]; i++) {
        char *line = g_strstrip(g_strdup(lines[i]));
        if (g_ascii_strncasecmp(line, "Location:", 9) == 0) {
            char *v = g_strstrip(g_strdup(line + 9));
            g_free(location);
            location = v;
        }
        g_free(line);
    }
    g_strfreev(lines);
    return location;
}

static char *synthetic_request_headers(const char *url) {
    ParsedUrl *u = url_parse(url);
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "GET %s%s%s HTTP/1.1\r\n",
                           (u && u->path && *u->path) ? u->path : "/",
                           (u && u->query) ? "?" : "",
                           (u && u->query) ? u->query : "");
    if (u && u->host) {
        g_string_append_printf(s, "Host: %s%s%s\r\n", u->host, u->port ? ":" : "", u->port ? u->port : "");
    }
    g_string_append(s, "User-Agent: SQLHelm/" SQLHELM_VERSION " (authorized form discovery)\r\n");
    g_string_append(s, "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n");
    g_string_append(s, "Connection: close\r\n\r\n");
    parsed_url_free(u);
    return g_string_free(s, FALSE);
}

static gboolean curl_single_get(const char *url, long *status_out, GString **body_out,
                                GString **headers_out, GError **error) {
    ensure_curl();
    CURL *curl = curl_easy_init();
    if (!curl) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Could not initialize libcurl");
        return FALSE;
    }
    CurlBuffers buf = {g_string_new(NULL), g_string_new(NULL), FALSE};
    char curl_err[CURL_ERROR_SIZE] = {0};
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, curl_header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "SQLHelm/" SQLHELM_VERSION " (authorized form discovery)");
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, curl_err);
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#endif
    CURLcode rc = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);
    if (rc != CURLE_OK) {
        const char *msg = curl_err[0] ? curl_err : curl_easy_strerror(rc);
        if (buf.overflow) msg = "Response exceeds the 4 MB inspection limit";
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "HTTP request failed: %s", msg);
        g_string_free(buf.body, TRUE);
        g_string_free(buf.headers, TRUE);
        return FALSE;
    }
    *status_out = status;
    *body_out = buf.body;
    *headers_out = buf.headers;
    return TRUE;
}

gboolean http_fetch_scoped_sync(const ScopeManager *scope, const char *url, FetchResult **out, GError **error) {
    if (out) *out = NULL;
    if (!scope || !url || !*url) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "URL is empty");
        return FALSE;
    }
    char *current = g_strdup(url);
    FetchResult *res = g_new0(FetchResult, 1);
    res->final_url = g_strdup(url);
    for (int hop = 0; hop <= SQLHELM_MAX_REDIRECTS; hop++) {
        if (!scope_guard_url(scope, current, error)) {
            g_free(current);
            fetch_result_free(res);
            return FALSE;
        }
        long status = 0;
        GString *body = NULL, *headers = NULL;
        if (!curl_single_get(current, &status, &body, &headers, error)) {
            g_free(current);
            fetch_result_free(res);
            return FALSE;
        }
        g_free(res->final_url);
        res->final_url = g_strdup(current);
        g_free(res->body);
        res->body = g_string_free(body, FALSE);
        res->body_len = strlen(res->body);
        g_free(res->response_headers);
        res->response_headers = g_string_free(headers, FALSE);
        g_free(res->request_headers);
        res->request_headers = synthetic_request_headers(current);
        res->status_code = status;
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            char *location = extract_location_header(res->response_headers);
            if (!location || !*location) {
                g_free(location);
                res->success = FALSE;
                res->error = g_strdup_printf("HTTP %ld redirect without a Location header", status);
                if (out) *out = res; else fetch_result_free(res);
                g_free(current);
                return TRUE;
            }
            char *next = url_resolve_reference(current, location);
            g_free(location);
            if (hop == SQLHELM_MAX_REDIRECTS) {
                g_free(next);
                g_free(current);
                fetch_result_free(res);
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Too many redirects (maximum %d)", SQLHELM_MAX_REDIRECTS);
                return FALSE;
            }
            GError *scope_err = NULL;
            if (!scope_validate_url(scope, next, &scope_err)) {
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                            "Redirect blocked by Scope Guard: %s", scope_err ? scope_err->message : "outside scope");
                g_clear_error(&scope_err);
                g_free(next);
                g_free(current);
                fetch_result_free(res);
                return FALSE;
            }
            g_free(current);
            current = next;
            continue;
        }
        g_free(current);
        res->success = status >= 200 && status < 300;
        if (!res->success) {
            res->error = g_strdup_printf("HTTP status %ld", status);
        }
        if (out) *out = res; else fetch_result_free(res);
        return TRUE;
    }
    g_free(current);
    fetch_result_free(res);
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Too many redirects");
    return FALSE;
}

void fetch_result_free(FetchResult *result) {
    if (!result) return;
    g_free(result->body);
    g_free(result->final_url);
    g_free(result->request_headers);
    g_free(result->response_headers);
    g_free(result->error);
    g_free(result);
}

typedef struct {
    ScopeManager *scope;
    char *url;
    FetchCallback callback;
    gpointer user_data;
} FetchAsyncData;

static void fetch_async_data_free(gpointer data) {
    FetchAsyncData *d = data;
    if (!d) return;
    scope_manager_free(d->scope);
    g_free(d->url);
    g_free(d);
}

static void fetch_thread(GTask *task, gpointer source_object, gpointer task_data, GCancellable *cancellable) {
    (void)source_object;
    (void)cancellable;
    FetchAsyncData *d = task_data;
    FetchResult *res = NULL;
    GError *error = NULL;
    gboolean ok = http_fetch_scoped_sync(d->scope, d->url, &res, &error);
    if (!ok) {
        if (!res) res = g_new0(FetchResult, 1);
        res->success = FALSE;
        g_free(res->error);
        res->error = g_strdup(error ? error->message : "Request failed");
        g_clear_error(&error);
    }
    g_task_return_pointer(task, res, (GDestroyNotify)fetch_result_free);
}

static void fetch_async_done(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)user_data;
    FetchAsyncData *d = g_task_get_task_data(G_TASK(result));
    FetchCallback cb = d ? d->callback : NULL;
    gpointer ud = d ? d->user_data : NULL;
    FetchResult *res = g_task_propagate_pointer(G_TASK(result), NULL);
    if (cb) cb(res, ud);
    fetch_result_free(res);
    g_object_unref(source);
}

void http_fetch_scoped_async(const ScopeManager *scope, const char *url, FetchCallback callback, gpointer user_data) {
    FetchAsyncData *d = g_new0(FetchAsyncData, 1);
    d->scope = scope_manager_copy(scope);
    d->url = g_strdup(url);
    d->callback = callback;
    d->user_data = user_data;
    GTask *task = g_task_new(NULL, NULL, fetch_async_done, NULL);
    g_task_set_task_data(task, d, fetch_async_data_free);
    g_task_run_in_thread(task, fetch_thread);
}

gboolean http_fetch_latest_sqlmap_tag(char **tag_out, char **html_url_out, GError **error) {
    if (tag_out) *tag_out = NULL;
    if (html_url_out) *html_url_out = NULL;
    ensure_curl();
    CURL *curl = curl_easy_init();
    if (!curl) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Could not initialize libcurl");
        return FALSE;
    }
    GString *body = g_string_new(NULL);
    char curl_err[CURL_ERROR_SIZE] = {0};
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Accept: application/vnd.github+json");
    headers = curl_slist_append(headers, "X-GitHub-Api-Version: 2022-11-28");
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.github.com/repos/sqlmapproject/sqlmap/releases/latest");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "SQLHelm/" SQLHELM_VERSION);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    CurlBuffers buf = {body, g_string_new(NULL), FALSE};
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, curl_err);
    CURLcode rc = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    gboolean ok = FALSE;
    if (rc != CURLE_OK) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Update check failed: %s",
                    curl_err[0] ? curl_err : curl_easy_strerror(rc));
    } else if (status < 200 || status >= 300) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "GitHub API returned HTTP %ld", status);
    } else {
        JsonParser *parser = json_parser_new();
        if (json_parser_load_from_data(parser, buf.body->str, (gssize)buf.body->len, error)) {
            JsonNode *root = json_parser_get_root(parser);
            if (root && JSON_NODE_HOLDS_OBJECT(root)) {
                JsonObject *obj = json_node_get_object(root);
                if (json_object_has_member(obj, "tag_name")) {
                    const char *tag = json_object_get_string_member(obj, "tag_name");
                    const char *html = json_object_has_member(obj, "html_url") ?
                                       json_object_get_string_member(obj, "html_url") : "https://github.com/sqlmapproject/sqlmap/releases";
                    if (tag_out) *tag_out = g_strdup(tag);
                    if (html_url_out) *html_url_out = g_strdup(html);
                    ok = TRUE;
                } else {
                    g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Release metadata did not include a tag");
                }
            } else {
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Unexpected release metadata");
            }
        }
        g_object_unref(parser);
    }
    g_string_free(buf.headers, TRUE);
    g_string_free(body, TRUE);
    return ok;
}
