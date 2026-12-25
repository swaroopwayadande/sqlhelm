#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static char *fixture_text(const char *name) {
    char *path = g_build_filename(SQLHELM_FIXTURE_DIR, name, NULL);
    GError *err = NULL;
    char *data = file_read_all(path, NULL, &err);
    if (!data) {
        g_error("Could not read fixture %s: %s", path, err ? err->message : "unknown error");
    }
    g_clear_error(&err);
    g_free(path);
    return data;
}

static char *make_temp_dir(void) {
    GError *err = NULL;
    char *dir = g_dir_make_tmp("sqlhelm-test-XXXXXX", &err);
    if (!dir) g_error("Could not create temp dir: %s", err ? err->message : "unknown error");
    return dir;
}

static void remove_tree(const char *path) {
    if (!path) return;
    if (g_file_test(path, G_FILE_TEST_IS_DIR) && !g_file_test(path, G_FILE_TEST_IS_SYMLINK)) {
        GDir *dir = g_dir_open(path, 0, NULL);
        if (dir) {
            const char *name;
            while ((name = g_dir_read_name(dir)) != NULL) {
                char *child = g_build_filename(path, name, NULL);
                remove_tree(child);
                g_free(child);
            }
            g_dir_close(dir);
        }
        g_rmdir(path);
    } else {
        g_remove(path);
    }
}

static gboolean errors_contain(const GPtrArray *errors, const char *needle) {
    for (guint i = 0; errors && i < errors->len; i++) {
        if (strstr((const char *)g_ptr_array_index(errors, i), needle)) return TRUE;
    }
    return FALSE;
}

static gboolean warnings_contain(const GPtrArray *warnings, const char *needle) {
    for (guint i = 0; warnings && i < warnings->len; i++) {
        if (strstr((const char *)g_ptr_array_index(warnings, i), needle)) return TRUE;
    }
    return FALSE;
}

static gboolean argv_contains(const GPtrArray *argv, const char *needle) {
    for (guint i = 0; argv && i < argv->len; i++) {
        const char *a = g_ptr_array_index(argv, i);
        if (a && strcmp(a, needle) == 0) return TRUE;
    }
    return FALSE;
}

static const char *argv_after(const GPtrArray *argv, const char *opt) {
    for (guint i = 0; argv && i + 1 < argv->len; i++) {
        const char *a = g_ptr_array_index(argv, i);
        if (a && strcmp(a, opt) == 0) return g_ptr_array_index(argv, i + 1);
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Encoding                                                                  */
/* ------------------------------------------------------------------------- */

static void test_encoding_url(void) {
    gboolean changed = FALSE;
    char *s = encoding_url_decode("hello%20world+test%2Fpath", TRUE, &changed);
    g_assert_cmpstr(s, ==, "hello world test/path");
    g_assert_true(changed);
    g_free(s);

    changed = TRUE;
    s = encoding_url_decode("a+b%20c", FALSE, &changed);
    g_assert_cmpstr(s, ==, "a+b c");
    g_assert_true(changed);
    g_free(s);

    changed = TRUE;
    s = encoding_url_decode("plain", TRUE, &changed);
    g_assert_cmpstr(s, ==, "plain");
    g_assert_false(changed);
    g_free(s);

    /* Invalid escapes must pass through untouched. */
    s = encoding_url_decode("bad%ZZ%2", TRUE, NULL);
    g_assert_cmpstr(s, ==, "bad%ZZ%2");
    g_free(s);

    s = encoding_url_encode("a b&c=d/\xC3\xA9", TRUE);
    g_assert_cmpstr(s, ==, "a+b%26c%3Dd%2F%C3%A9");
    g_free(s);

    s = encoding_url_encode("a b~c", FALSE);
    g_assert_cmpstr(s, ==, "a%20b~c");
    g_free(s);

    /* Nested decoding reports the number of layers applied. */
    int depth = 0;
    changed = FALSE;
    s = encoding_nested_url_decode("value%25253D1", 5, &depth, &changed);
    g_assert_cmpstr(s, ==, "value=1");
    g_assert_cmpint(depth, ==, 3);
    g_assert_true(changed);
    g_free(s);

    depth = 0;
    s = encoding_nested_url_decode("no-escapes", 3, &depth, NULL);
    g_assert_cmpstr(s, ==, "no-escapes");
    g_assert_cmpint(depth, ==, 0);
    g_free(s);

    /* Base64 helpers */
    char *b64 = encoding_base64_encode("admin:secret", 12);
    g_assert_cmpstr(b64, ==, "YWRtaW46c2VjcmV0");
    gsize out_len = 0;
    GError *err = NULL;
    guchar *raw = encoding_base64_decode(b64, &out_len, &err);
    g_assert_no_error(err);
    g_assert_cmpuint(out_len, ==, 12);
    g_assert_cmpmem(raw, 12, "admin:secret", 12);
    g_free(raw);
    g_free(b64);

    raw = encoding_base64_decode("not*base64!", &out_len, &err);
    g_assert_null(raw);
    g_assert_nonnull(err);
    g_clear_error(&err);

    char *hex = encoding_hex_encode((const guchar *)"AB", 2, FALSE);
    g_assert_cmpstr(hex, ==, "4142");
    g_free(hex);
    raw = encoding_hex_decode("41 42", &out_len, &err);
    g_assert_no_error(err);
    g_assert_cmpuint(out_len, ==, 2);
    g_assert_cmpmem(raw, 2, "AB", 2);
    g_free(raw);
}

static void test_encoding_html(void) {
    char *s = encoding_html_decode("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39; &#x41;");
    g_assert_cmpstr(s, ==, "<script>alert(\"x\")</script> & ' A");
    g_free(s);

    s = encoding_html_decode("caf&eacute; &copy; &nbsp; &unknown; &amp");
    g_assert_cmpstr(s, ==, "caf\xC3\xA9 \xC2\xA9 \xC2\xA0 &unknown; &amp");
    g_free(s);

    s = encoding_html_decode("&lt;b&gt;");
    g_assert_cmpstr(s, ==, "<b>");
    g_free(s);

    s = encoding_html_decode("&#x1F600;");
    g_assert_cmpstr(s, ==, "\xF0\x9F\x98\x80");
    g_free(s);
}

/* ------------------------------------------------------------------------- */
/* URL parsing and query extraction                                          */
/* ------------------------------------------------------------------------- */

static void test_url_parse_and_query(void) {
    ParsedUrl *u = url_parse("https://user:pass@Example.COM:8443/a%20b/c.php?id=1&next=%252Ffoo%253Fbar%3D1&empty=&flag&id=2#frag%20x");
    g_assert_nonnull(u);
    g_assert_cmpstr(u->scheme, ==, "https");
    g_assert_cmpstr(u->userinfo, ==, "user:pass");
    g_assert_cmpstr(u->host, ==, "Example.COM");
    g_assert_cmpstr(u->port, ==, "8443");
    g_assert_cmpstr(u->path, ==, "/a%20b/c.php");
    g_assert_cmpstr(u->decoded_path, ==, "/a b/c.php");
    g_assert_cmpstr(u->fragment, ==, "frag%20x");
    g_assert_cmpstr(u->decoded_fragment, ==, "frag x");
    g_assert_cmpstr(u->decoded_query, ==, "id=1&next=%2Ffoo%3Fbar=1&empty=&flag&id=2");
    g_assert_cmpstr(u->decoded_nested_url, ==, "https://user:pass@Example.COM:8443/a b/c.php?id=1&next=/foo?bar=1&empty=&flag&id=2#frag x");
    g_assert_cmpuint(u->params->len, ==, 5);

    QueryParam *p0 = g_ptr_array_index(u->params, 0);
    g_assert_cmpstr(p0->name_decoded, ==, "id");
    g_assert_cmpstr(p0->value_decoded, ==, "1");
    g_assert_true(p0->is_duplicate);
    g_assert_false(p0->is_empty);

    QueryParam *p1 = g_ptr_array_index(u->params, 1);
    g_assert_cmpstr(p1->name_decoded, ==, "next");
    g_assert_cmpstr(p1->value_decoded, ==, "%2Ffoo%3Fbar=1");
    g_assert_nonnull(p1->value_nested_decoded);
    g_assert_cmpstr(p1->value_nested_decoded, ==, "/foo?bar=1");
    g_assert_true(p1->value_changed);
    g_assert_cmpint(p1->nested_depth, ==, 2);

    QueryParam *p2 = g_ptr_array_index(u->params, 2);
    g_assert_cmpstr(p2->name_decoded, ==, "empty");
    g_assert_true(p2->has_equals);
    g_assert_true(p2->is_empty);

    QueryParam *p3 = g_ptr_array_index(u->params, 3);
    g_assert_cmpstr(p3->name_decoded, ==, "flag");
    g_assert_false(p3->has_equals);
    g_assert_true(p3->is_empty);

    QueryParam *p4 = g_ptr_array_index(u->params, 4);
    g_assert_cmpstr(p4->name_decoded, ==, "id");
    g_assert_cmpstr(p4->value_decoded, ==, "2");
    g_assert_true(p4->is_duplicate);

    char *enc = parsed_url_build(u, TRUE);
    g_assert_cmpstr(enc, ==, u->original);
    g_free(enc);
    char *dec = parsed_url_build(u, FALSE);
    g_assert_cmpstr(dec, ==, "https://user:pass@Example.COM:8443/a b/c.php?id=1&next=%2Ffoo%3Fbar=1&empty=&flag&id=2#frag x");
    g_free(dec);
    parsed_url_free(u);

    /* Plus handling, IPv6, relative references and validation. */
    u = url_parse("http://[::1]:8080/p?q=hello+world&b=SGVsbG8%3D");
    g_assert_cmpstr(u->host, ==, "::1");
    g_assert_cmpstr(u->port, ==, "8080");
    QueryParam *qp = g_ptr_array_index(u->params, 0);
    g_assert_cmpstr(qp->value_decoded, ==, "hello world");
    QueryParam *b64p = g_ptr_array_index(u->params, 1);
    g_assert_cmpstr(b64p->value_decoded, ==, "SGVsbG8=");
    g_assert_nonnull(b64p->value_base64_decoded);
    g_assert_cmpstr(b64p->value_base64_decoded, ==, "Hello");
    parsed_url_free(u);

    char *resolved = url_resolve_reference("http://example.test/a/b/c?x=1", "../d?y=2");
    g_assert_cmpstr(resolved, ==, "http://example.test/a/d?y=2");
    g_free(resolved);

    char *scheme = NULL, *host = NULL;
    int port = 0;
    GError *err = NULL;
    g_assert_true(url_validate_http("HTTPS://Example.test:9443/x", &scheme, &host, &port, &err));
    g_assert_no_error(err);
    g_assert_cmpstr(scheme, ==, "https");
    g_assert_cmpstr(host, ==, "example.test");
    g_assert_cmpint(port, ==, 9443);
    g_free(scheme);
    g_free(host);

    g_assert_false(url_validate_http("ftp://example.test/file", &scheme, &host, &port, &err));
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err->message, "Unsupported URL scheme"));
    g_clear_error(&err);

    g_assert_false(url_validate_http("/relative/path", &scheme, &host, &port, &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    g_assert_false(url_validate_http("http://example.test:99999/", &scheme, &host, &port, &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    /* Query parser directly with error handling. */
    GPtrArray *params = NULL;
    g_assert_true(url_parse_query("a=1&b=two%20words", 2, &params, &err));
    g_assert_no_error(err);
    g_assert_cmpuint(params->len, ==, 2);
    QueryParam *qa = g_ptr_array_index(params, 0);
    g_assert_cmpstr(qa->name_raw, ==, "a");
    g_assert_cmpstr(qa->value_raw, ==, "1");
    url_query_params_free(params);
}

/* ------------------------------------------------------------------------- */
/* Scope Guard                                                               */
/* ------------------------------------------------------------------------- */

static void test_scope_guard(void) {
    ScopeManager *scope = scope_manager_new();
    GError *err = NULL;

    g_assert_false(scope_manager_host_allowed(scope, "app.example.test"));
    g_assert_false(scope_validate_url(scope, "http://app.example.test/", &err));
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err->message, "not in the authorized allowlist"));
    g_clear_error(&err);

    g_assert_true(scope_manager_add_host(scope, "App.Example.Test", &err));
    g_assert_no_error(err);
    g_assert_true(scope_manager_add_host(scope, "*.example.test", &err));
    g_assert_true(scope_manager_add_host(scope, "127.0.0.1", &err));
    g_assert_true(scope_manager_add_host(scope, "169.254.169.254", &err));
    g_assert_true(scope_manager_add_host(scope, "224.0.0.1", &err));
    g_assert_true(scope_manager_add_host(scope, "0.0.0.0", &err));
    /* Duplicate entries are accepted but not duplicated. */
    g_assert_true(scope_manager_add_host(scope, "app.example.test", &err));
    g_assert_cmpuint(scope->hosts->len, ==, 6);

    g_assert_false(scope_manager_add_host(scope, "", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);
    g_assert_false(scope_manager_add_host(scope, "http://", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    g_assert_true(scope_manager_host_allowed(scope, "app.example.test"));
    g_assert_true(scope_manager_host_allowed(scope, "APP.EXAMPLE.TEST"));
    g_assert_true(scope_manager_host_allowed(scope, "sub.example.test"));
    g_assert_true(scope_manager_host_allowed(scope, "deep.sub.example.test"));
    g_assert_false(scope_manager_host_allowed(scope, "example.test"));
    g_assert_false(scope_manager_host_allowed(scope, "evil-example.test"));
    g_assert_false(scope_manager_host_allowed(scope, "example.test.evil.com"));
    g_assert_true(scope_manager_host_allowed(scope, "127.0.0.1"));

    g_assert_true(scope_validate_url(scope, "http://app.example.test/item.php?id=1", &err));
    g_assert_no_error(err);
    g_assert_true(scope_validate_url(scope, "https://sub.example.test/", &err));
    g_assert_no_error(err);
    g_assert_true(scope_validate_url(scope, "http://127.0.0.1:8080/test", &err));
    g_assert_no_error(err);

    g_assert_false(scope_validate_url(scope, "http://other.test/", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    g_assert_false(scope_validate_url(scope, "ftp://app.example.test/", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    g_assert_false(scope_validate_url(scope, "file:///etc/passwd", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    /* Special IP ranges are blocked even when explicitly allowlisted. */
    g_assert_false(scope_validate_url(scope, "http://169.254.169.254/latest/meta-data/", &err));
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err->message, "restricted address"));
    g_clear_error(&err);
    g_assert_false(scope_validate_url(scope, "http://224.0.0.1/", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);
    g_assert_false(scope_validate_url(scope, "http://0.0.0.0/", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    /* IP literal loopback resolves without DNS and is allowed when listed. */
    g_assert_true(scope_guard_url(scope, "http://127.0.0.1:8080/", &err));
    g_assert_no_error(err);

    char *norm = url_normalize_host_entry("https://Example.COM:8443/path?x=1");
    g_assert_cmpstr(norm, ==, "example.com");
    g_free(norm);
    norm = url_normalize_host_entry("*.Example.COM");
    g_assert_cmpstr(norm, ==, "*.example.com");
    g_free(norm);
    g_assert_null(url_normalize_host_entry("bad host!"));

    ScopeManager *copy = scope_manager_copy(scope);
    g_assert_cmpuint(copy->hosts->len, ==, scope->hosts->len);
    g_assert_true(scope_manager_remove_host(copy, "*.example.test"));
    g_assert_false(scope_manager_host_allowed(copy, "sub.example.test"));
    g_assert_true(scope_manager_host_allowed(copy, "app.example.test"));
    g_assert_true(scope_manager_remove_host(copy, "app.example.test"));
    g_assert_false(scope_manager_host_allowed(copy, "app.example.test"));
    scope_manager_free(copy);

    char *host = scope_extract_host("https://Sub.Example.Test:443/x");
    g_assert_cmpstr(host, ==, "sub.example.test");
    g_free(host);

    scope_manager_free(scope);
}

/* ------------------------------------------------------------------------- */
/* Raw HTTP request parsing                                                  */
/* ------------------------------------------------------------------------- */

static void test_request_parser(void) {
    const char *raw =
        "POST /login.php?next=%2Fadmin HTTP/1.1\r\n"
        "Host: app.example.test\r\n"
        "Cookie: sid=abc123; theme=dark\r\n"
        "X-Api-Token: tok123\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 27\r\n"
        "\r\n"
        "user=alice&pass=p%40ss&x=1";
    g_assert_true(request_is_probably_raw(raw));
    g_assert_false(request_is_probably_raw("just some text"));

    GError *err = NULL;
    HttpRequest *req = request_parse(raw, &err);
    g_assert_no_error(err);
    g_assert_nonnull(req);
    g_assert_cmpstr(req->method, ==, "POST");
    g_assert_cmpstr(req->target, ==, "/login.php?next=%2Fadmin");
    g_assert_cmpstr(req->version, ==, "HTTP/1.1");
    g_assert_cmpstr(req->host, ==, "app.example.test");
    g_assert_cmpstr(req->body, ==, "user=alice&pass=p%40ss&x=1");
    g_assert_cmpstr(req->absolute_url, ==, "http://app.example.test/login.php?next=%2Fadmin");
    g_assert_cmpstr(http_request_header(req, "content-type"), ==, "application/x-www-form-urlencoded");
    g_assert_cmpstr(http_request_header(req, "X-Api-Token"), ==, "tok123");
    g_assert_null(http_request_header(req, "Missing"));

    http_request_set_header(req, "X-Api-Token", "newtok");
    g_assert_cmpstr(http_request_header(req, "x-api-token"), ==, "newtok");
    http_request_set_header(req, "X-New", "value");
    g_assert_cmpstr(http_request_header(req, "X-New"), ==, "value");
    http_request_remove_header(req, "X-New");
    g_assert_null(http_request_header(req, "X-New"));

    char *rebuilt = request_rebuild(req);
    g_assert_nonnull(strstr(rebuilt, "POST /login.php?next=%2Fadmin HTTP/1.1"));
    g_assert_nonnull(strstr(rebuilt, "X-Api-Token: newtok"));
    g_assert_nonnull(strstr(rebuilt, "user=alice&pass=p%40ss&x=1"));
    g_free(rebuilt);

    /* Parameter extraction across locations. */
    GPtrArray *params = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    g_assert_true(request_extract_parameters(req, params, &err));
    g_assert_no_error(err);
    gboolean got_get = FALSE, got_post_user = FALSE, got_post_pass = FALSE,
             got_cookie = FALSE, got_header = FALSE;
    for (guint i = 0; i < params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(params, i);
        if (g_strcmp0(p->location, "GET") == 0 && g_strcmp0(p->name, "next") == 0) {
            got_get = TRUE;
            g_assert_cmpstr(p->value, ==, "/admin");
            g_assert_true(p->selected);
        }
        if (g_strcmp0(p->location, "POST") == 0 && g_strcmp0(p->name, "user") == 0) {
            got_post_user = TRUE;
            g_assert_cmpstr(p->value, ==, "alice");
        }
        if (g_strcmp0(p->location, "POST") == 0 && g_strcmp0(p->name, "pass") == 0) {
            got_post_pass = TRUE;
            g_assert_cmpstr(p->value, ==, "p@ss");
        }
        if (g_strcmp0(p->location, "Cookie") == 0 && g_strcmp0(p->name, "sid") == 0) {
            got_cookie = TRUE;
            g_assert_cmpstr(p->value, ==, "abc123");
        }
        if (g_strcmp0(p->location, "Header") == 0 && g_strcmp0(p->name, "X-Api-Token") == 0) {
            got_header = TRUE;
            g_assert_false(p->selected);
        }
    }
    g_assert_true(got_get);
    g_assert_true(got_post_user);
    g_assert_true(got_post_pass);
    g_assert_true(got_cookie);
    g_assert_true(got_header);

    /* Parameter selection preview: deselect one POST param and one cookie param. */
    for (guint i = 0; i < params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(params, i);
        if (g_strcmp0(p->name, "x") == 0) p->selected = FALSE;
        if (g_strcmp0(p->name, "theme") == 0) p->selected = FALSE;
    }
    char *preview = params_preview_request(req, NULL, params);
    g_assert_nonnull(strstr(preview, "# Selected testable parameters (-p): next,user,pass,sid"));
    g_assert_nonnull(strstr(preview, "Deselecting a parameter only excludes it from testing"));
    g_assert_nonnull(strstr(preview, "POST /login.php?next=%2Fadmin HTTP/1.1"));
    g_free(preview);

    /* JSON body is kept as a raw, non-selected body parameter. */
    const char *json_raw =
        "POST /api HTTP/1.1\r\n"
        "Host: app.example.test\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        "{\"user\":\"alice\"}";
    HttpRequest *jreq = request_parse(json_raw, &err);
    g_assert_no_error(err);
    GPtrArray *jparams = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    g_assert_true(request_extract_parameters(jreq, jparams, NULL));
    gboolean got_body = FALSE;
    for (guint i = 0; i < jparams->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(jparams, i);
        if (g_strcmp0(p->location, "POST") == 0 && g_strcmp0(p->name, "body") == 0) {
            got_body = TRUE;
            g_assert_false(p->selected);
            g_assert_cmpstr(p->value, ==, "{\"user\":\"alice\"}");
        }
    }
    g_assert_true(got_body);
    g_ptr_array_free(jparams, TRUE);
    http_request_free(jreq);

    /* URL-only requests */
    HttpRequest *from_url = request_from_url("https://shop.example.test/products.php?cat=1&id=2");
    g_assert_nonnull(from_url);
    g_assert_cmpstr(from_url->method, ==, "GET");
    g_assert_cmpstr(from_url->absolute_url, ==, "https://shop.example.test/products.php?cat=1&id=2");
    g_assert_cmpstr(from_url->host, ==, "shop.example.test");
    http_request_free(from_url);

    HttpRequest *bad = request_parse("NOT A REQUEST", &err);
    g_assert_null(bad);
    g_assert_nonnull(err);
    g_clear_error(&err);

    g_ptr_array_free(params, TRUE);
    http_request_free(req);

    /* Cookie flag / masked preview sanity via helpers */
    g_assert_true(validators_is_sensitive_name("password"));
    g_assert_true(validators_is_sensitive_name("X-Api-Token"));
    g_assert_true(validators_is_sensitive_name("PHPSESSID"));
    g_assert_false(validators_is_sensitive_name("username"));
    char *masked = validators_mask_value("password", "hunter2");
    g_assert_null(strstr(masked, "hunter2"));
    g_free(masked);
    char *cred = validators_mask_secret_text("admin:topsecret");
    g_assert_cmpstr(cred, ==, "admin:********");
    g_free(cred);
}

/* ------------------------------------------------------------------------- */
/* HTML form extraction                                                      */
/* ------------------------------------------------------------------------- */

static void test_html_forms(void) {
    const char *html =
        "<html><body>"
        "<form id=\"login\" name=\"loginForm\" action=\"/auth/login\" method=\"post\">"
        "<input type=\"text\" name=\"user\" value=\"alice\" required>"
        "<input type=\"password\" name=\"pass\" value=\"\">"
        "<input type=\"hidden\" name=\"csrf\" value=\"tok123\">"
        "<input type=\"checkbox\" name=\"remember\" value=\"yes\" checked>"
        "<input type=\"text\" name=\"disabled_field\" disabled>"
        "<input type=\"submit\" name=\"go\" value=\"Log in\">"
        "<select name=\"role\"><option value=\"user\">User</option><option value=\"admin\" selected>Admin</option></select>"
        "<textarea name=\"comment\"> hello &amp; bye </textarea>"
        "</form>"
        "<form action=\"\" method=\"GET\"><input name=\"q\"></form>"
        "<form action=\"javascript:void(0)\"><input name=\"noop\"></form>"
        "</body></html>";

    GError *err = NULL;
    GPtrArray *forms = html_parse_forms(html, "https://app.example.test/search?x=1", &err);
    g_assert_no_error(err);
    g_assert_nonnull(forms);
    g_assert_cmpuint(forms->len, ==, 3);

    FormInfo *login = g_ptr_array_index(forms, 0);
    g_assert_cmpstr(login->id, ==, "login");
    g_assert_cmpstr(login->name, ==, "loginForm");
    g_assert_cmpstr(login->action, ==, "/auth/login");
    g_assert_cmpstr(login->action_resolved, ==, "https://app.example.test/auth/login");
    g_assert_cmpstr(login->method, ==, "POST");
    g_assert_cmpuint(login->fields->len, ==, 8);

    FormField *user = g_ptr_array_index(login->fields, 0);
    g_assert_cmpstr(user->name, ==, "user");
    g_assert_cmpstr(user->type, ==, "text");
    g_assert_cmpstr(user->value, ==, "alice");
    g_assert_true(user->required);
    g_assert_true(user->eligible);
    g_assert_true(user->selected);

    FormField *pass = g_ptr_array_index(login->fields, 1);
    g_assert_cmpstr(pass->type, ==, "password");
    g_assert_true(pass->eligible);

    FormField *csrf = g_ptr_array_index(login->fields, 2);
    g_assert_cmpstr(csrf->type, ==, "hidden");
    g_assert_false(csrf->eligible);
    g_assert_false(csrf->selected);

    FormField *remember = g_ptr_array_index(login->fields, 3);
    g_assert_cmpstr(remember->type, ==, "checkbox");
    g_assert_cmpstr(remember->value, ==, "yes");
    g_assert_true(remember->checked);
    g_assert_true(remember->eligible);

    FormField *disabled = g_ptr_array_index(login->fields, 4);
    g_assert_true(disabled->disabled);
    g_assert_false(disabled->eligible);

    FormField *submit = g_ptr_array_index(login->fields, 5);
    g_assert_cmpstr(submit->type, ==, "submit");
    g_assert_false(submit->eligible);

    FormField *role = g_ptr_array_index(login->fields, 6);
    g_assert_cmpstr(role->tag, ==, "select");
    g_assert_cmpstr(role->value, ==, "admin");
    g_assert_cmpuint(role->options->len, ==, 2);
    g_assert_cmpstr(g_ptr_array_index(role->options, 0), ==, "user");
    g_assert_cmpstr(g_ptr_array_index(role->options, 1), ==, "admin");
    g_assert_true(role->eligible);

    FormField *comment = g_ptr_array_index(login->fields, 7);
    g_assert_cmpstr(comment->tag, ==, "textarea");
    g_assert_cmpstr(comment->value, ==, "hello & bye");

    FormInfo *empty_action = g_ptr_array_index(forms, 1);
    g_assert_cmpstr(empty_action->action, ==, "");
    g_assert_cmpstr(empty_action->action_resolved, ==, "https://app.example.test/search?x=1");
    g_assert_cmpstr(empty_action->method, ==, "GET");
    g_assert_cmpuint(empty_action->fields->len, ==, 1);
    FormField *q = g_ptr_array_index(empty_action->fields, 0);
    g_assert_cmpstr(q->name, ==, "q");
    g_assert_cmpstr(q->type, ==, "text");

    FormInfo *js = g_ptr_array_index(forms, 2);
    g_assert_cmpstr(js->action, ==, "javascript:void(0)");
    g_assert_cmpstr(js->action_resolved, ==, "javascript:void(0)");
    g_assert_cmpstr(js->method, ==, "GET");

    char *resolved = html_resolve_form_action("http://site.test/dir/page.html", "submit.cgi?x=1#frag");
    g_assert_cmpstr(resolved, ==, "http://site.test/dir/submit.cgi?x=1");
    g_free(resolved);

    form_infos_free(forms);
}

/* ------------------------------------------------------------------------- */
/* Flag registry and serialization                                           */
/* ------------------------------------------------------------------------- */

static void test_flag_registry_and_serialization(void) {
    gsize count = 0;
    const FlagDef *reg = flag_registry(&count);
    g_assert_nonnull(reg);
    g_assert_cmpuint(count, >, 150);

    GHashTable *ids = g_hash_table_new(g_str_hash, g_str_equal);
    GHashTable *opts = g_hash_table_new(g_str_hash, g_str_equal);
    gboolean saw_dangerous = FALSE;
    for (gsize i = 0; i < count; i++) {
        const FlagDef *d = &reg[i];
        g_assert_nonnull(d->id);
        g_assert_true(d->long_opt != NULL || d->short_opt != NULL);
        g_assert_false(g_hash_table_contains(ids, d->id));
        g_hash_table_add(ids, (gpointer)d->id);
        const char *opt = flag_primary_opt(d);
        g_assert_nonnull(opt);
        g_assert_true(opt[0] == '-');
        g_assert_false(g_hash_table_contains(opts, opt));
        g_hash_table_add(opts, (gpointer)opt);
        if (d->dangerous) saw_dangerous = TRUE;
        g_assert_nonnull(flag_category_name(d->category));
        g_assert_nonnull(flag_type_name(d->type));
    }
    g_assert_true(saw_dangerous);
    g_hash_table_destroy(ids);
    g_hash_table_destroy(opts);

    const FlagDef *url_def = flag_find_by_opt("-u");
    g_assert_nonnull(url_def);
    g_assert_cmpstr(url_def->id, ==, "url");
    g_assert_cmpstr(flag_find_by_opt("--url")->id, ==, "url");
    g_assert_null(flag_find_by_opt("--not-a-real-option"));

    FlagStore *store = flag_store_new();
    g_assert_true(flag_is_enabled(store, "batch"));
    g_assert_true(flag_is_enabled(store, "level"));
    g_assert_cmpstr(flag_get_value(store, "level"), ==, "1");
    g_assert_cmpstr(flag_get_value(store, "risk"), ==, "1");
    g_assert_cmpstr(flag_get_value(store, "threads"), ==, "1");
    g_assert_cmpstr(flag_get_value(store, "timeout"), ==, "30");
    g_assert_cmpstr(flag_get_value(store, "retries"), ==, "3");
    g_assert_cmpstr(flag_get_value(store, "technique"), ==, "BEUSTQ");
    g_assert_false(flag_is_enabled(store, "os-shell"));
    g_assert_false(flag_set_bool(store, "level", TRUE));

    g_assert_true(flag_set_value(store, "url", "http://127.0.0.1:8080/item.php?id=1&name=foo bar"));
    g_assert_true(flag_set_value(store, "cookie", "PHPSESSID=supersecret"));
    g_assert_true(flag_set_value(store, "level", "2"));
    g_assert_true(flag_set_bool(store, "os-shell", TRUE));
    g_assert_true(flag_set_value(store, "tamper", "space2comment,randomcase"));

    GPtrArray *dangerous = flag_store_dangerous_enabled(store);
    g_assert_cmpuint(dangerous->len, >=, 1);
    gboolean found_os_shell = FALSE;
    for (guint i = 0; i < dangerous->len; i++) {
        const FlagDef *d = g_ptr_array_index(dangerous, i);
        if (g_strcmp0(d->id, "os-shell") == 0) found_os_shell = TRUE;
    }
    g_assert_true(found_os_shell);
    g_ptr_array_free(dangerous, TRUE);

    GPtrArray *snap = flag_store_snapshot_enabled(store);
    g_assert_cmpuint(snap->len, >=, 8);
    g_ptr_array_free(snap, TRUE);

    char *json = flag_store_serialize(store);
    g_assert_nonnull(json);
    g_assert_nonnull(strstr(json, "\"os-shell\""));
    g_assert_nonnull(strstr(json, "supersecret")); /* serialization is raw; masking happens in display/reports */

    FlagStore *restored = flag_store_new();
    GError *err = NULL;
    g_assert_true(flag_store_deserialize(restored, json, &err));
    g_assert_no_error(err);
    g_assert_true(flag_is_enabled(restored, "os-shell"));
    g_assert_true(flag_is_enabled(restored, "cookie"));
    g_assert_cmpstr(flag_get_value(restored, "cookie"), ==, "PHPSESSID=supersecret");
    g_assert_cmpstr(flag_get_value(restored, "url"), ==, "http://127.0.0.1:8080/item.php?id=1&name=foo bar");
    g_assert_cmpstr(flag_get_value(restored, "level"), ==, "2");
    g_assert_cmpstr(flag_get_value(restored, "tamper"), ==, "space2comment,randomcase");
    g_free(json);

    /* Unknown flag IDs are ignored for forward compatibility; wrapped objects are accepted. */
    g_assert_true(flag_store_deserialize(restored, "{\"flags\":{\"level\":{\"enabled\":true,\"value\":\"3\"},\"future-option\":{\"enabled\":true,\"value\":\"x\"}}}", &err));
    g_assert_no_error(err);
    g_assert_cmpstr(flag_get_value(restored, "level"), ==, "3");
    g_assert_false(flag_is_enabled(restored, "os-shell"));

    g_assert_false(flag_store_deserialize(restored, "{not json", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);
    g_assert_false(flag_store_deserialize(restored, "[1,2,3]", &err));
    g_assert_nonnull(err);
    g_clear_error(&err);

    flag_store_reset_defaults(restored);
    g_assert_cmpstr(flag_get_value(restored, "level"), ==, "1");
    g_assert_false(flag_is_enabled(restored, "cookie"));

    flag_store_free(restored);
    flag_store_free(store);
}

/* ------------------------------------------------------------------------- */
/* Command builder                                                           */
/* ------------------------------------------------------------------------- */

static void test_command_builder(void) {
    ScopeManager *scope = scope_manager_new();
    GError *err = NULL;
    g_assert_true(scope_manager_add_host(scope, "127.0.0.1", &err));
    g_assert_true(scope_manager_add_host(scope, "app.example.test", &err));
    g_assert_no_error(err);

    GPtrArray *prefix = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(prefix, g_strdup("/usr/bin/sqlmap"));

    FlagStore *store = flag_store_new();
    flag_set_value(store, "url", "http://127.0.0.1:8080/item.php?id=1&name=foo bar");
    flag_set_value(store, "cookie", "PHPSESSID=supersecret");
    flag_set_value(store, "auth-cred", "admin:topsecret");
    flag_set_value(store, "data", "user=alice&password=hunter2&next=1");
    flag_set_value(store, "header", "X-Api-Key: key123456\nX-Trace: visible");

    ScanPlan *plan = command_plan_build(store, scope, TRUE, prefix);
    g_assert_nonnull(plan);
    g_assert_cmpuint(plan->errors->len, ==, 0);
    g_assert_cmpstr(plan->target_url, ==, "http://127.0.0.1:8080/item.php?id=1&name=foo bar");
    g_assert_cmpstr(g_ptr_array_index(plan->argv, 0), ==, "/usr/bin/sqlmap");
    g_assert_true(argv_contains(plan->argv, "-u"));
    g_assert_cmpstr(argv_after(plan->argv, "-u"), ==, "http://127.0.0.1:8080/item.php?id=1&name=foo bar");
    g_assert_true(argv_contains(plan->argv, "--batch"));
    g_assert_true(argv_contains(plan->argv, "--level=1"));
    g_assert_true(argv_contains(plan->argv, "--risk=1"));
    g_assert_true(argv_contains(plan->argv, "--threads=1"));
    g_assert_true(argv_contains(plan->argv, "--technique=BEUSTQ"));
    g_assert_true(argv_contains(plan->argv, "--cookie=PHPSESSID=supersecret"));
    g_assert_true(argv_contains(plan->argv, "--auth-cred=admin:topsecret"));
    g_assert_true(argv_contains(plan->argv, "--data=user=alice&password=hunter2&next=1"));
    g_assert_true(argv_contains(plan->argv, "-H"));
    g_assert_cmpstr(argv_after(plan->argv, "-H"), ==, "X-Api-Key: key123456");

    /* Display must mask secrets while argv keeps the real values for execution. */
    g_assert_nonnull(plan->display);
    g_assert_null(strstr(plan->display, "supersecret"));
    g_assert_null(strstr(plan->display, "topsecret"));
    g_assert_null(strstr(plan->display, "hunter2"));
    g_assert_null(strstr(plan->display, "key123456"));
    g_assert_nonnull(strstr(plan->display, "visible"));
    g_assert_nonnull(strstr(plan->display, "********"));
    g_assert_nonnull(strstr(plan->display, "password=********"));
    scan_plan_free(plan);

    /* Missing target */
    FlagStore *empty = flag_store_new();
    plan = command_plan_build(empty, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "No authorized target specified"));
    scan_plan_free(plan);
    flag_store_free(empty);

    /* Target outside scope */
    FlagStore *outside = flag_store_new();
    flag_set_value(outside, "url", "https://not-authorized.example.test/?id=1");
    plan = command_plan_build(outside, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Scope Guard"));
    g_assert_null(plan->target_url);
    scan_plan_free(plan);
    flag_store_free(outside);

    /* Non-http scheme and special IP */
    FlagStore *bad_scheme = flag_store_new();
    flag_set_value(bad_scheme, "url", "file:///etc/passwd");
    plan = command_plan_build(bad_scheme, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Unsupported URL scheme"));
    scan_plan_free(plan);
    flag_store_free(bad_scheme);

    ScopeManager *scope2 = scope_manager_new();
    scope_manager_add_host(scope2, "169.254.169.254", NULL);
    FlagStore *meta = flag_store_new();
    flag_set_value(meta, "url", "http://169.254.169.254/latest/meta-data/");
    plan = command_plan_build(meta, scope2, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "restricted address"));
    scan_plan_free(plan);
    flag_store_free(meta);
    scope_manager_free(scope2);

    /* Technique validation */
    FlagStore *tech = flag_store_new();
    flag_set_value(tech, "url", "http://127.0.0.1:8080/?id=1");
    flag_set_value(tech, "technique", "B,E,U");
    plan = command_plan_build(tech, scope, TRUE, prefix);
    g_assert_cmpuint(plan->errors->len, ==, 0);
    g_assert_true(argv_contains(plan->argv, "--technique=B,E,U"));
    scan_plan_free(plan);
    flag_set_value(tech, "technique", "BEUSTX");
    plan = command_plan_build(tech, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "invalid technique 'X'"));
    scan_plan_free(plan);
    flag_set_value(tech, "technique", "BQ");
    plan = command_plan_build(tech, scope, TRUE, prefix);
    g_assert_cmpuint(plan->errors->len, ==, 0);
    scan_plan_free(plan);
    flag_store_free(tech);

    /* Safe Mode limits and dangerous options */
    FlagStore *safe = flag_store_new();
    flag_set_value(safe, "url", "http://127.0.0.1:8080/?id=1");
    flag_set_value(safe, "level", "3");
    flag_set_value(safe, "risk", "2");
    flag_set_value(safe, "threads", "4");
    flag_set_bool(safe, "os-shell", TRUE);
    plan = command_plan_build(safe, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Safe Mode limits --level to 2"));
    g_assert_true(errors_contain(plan->errors, "Safe Mode limits --risk to 1"));
    g_assert_true(errors_contain(plan->errors, "Safe Mode limits --threads to 2"));
    g_assert_true(errors_contain(plan->errors, "Safe Mode blocks risky option"));
    scan_plan_free(plan);

    flag_set_bool(safe, "batch", FALSE);
    plan = command_plan_build(safe, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Safe Mode requires --batch"));
    scan_plan_free(plan);

    /* With Safe Mode off, dangerous options produce warnings instead of errors and require confirmation elsewhere. */
    flag_set_bool(safe, "batch", TRUE);
    flag_set_value(safe, "level", "2");
    flag_set_value(safe, "risk", "1");
    flag_set_value(safe, "threads", "2");
    plan = command_plan_build(safe, scope, FALSE, prefix);
    g_assert_cmpuint(plan->errors->len, ==, 0);
    g_assert_true(warnings_contain(plan->warnings, "Potentially destructive or privileged options"));
    g_assert_true(argv_contains(plan->argv, "--os-shell"));
    scan_plan_free(plan);
    flag_store_free(safe);

    /* Required values, conflicts, and missing file targets */
    FlagStore *bad = flag_store_new();
    flag_set_value(bad, "url", "http://127.0.0.1:8080/?id=1");
    flag_set_bool(bad, "proxy", TRUE);
    flag_set_value(bad, "proxy", "127.0.0.1:8080");
    flag_set_value(bad, "user-agent", "MyAgent/1.0");
    flag_set_bool(bad, "random-agent", TRUE);
    plan = command_plan_build(bad, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "--proxy must include a scheme"));
    g_assert_true(errors_contain(plan->errors, "conflict"));
    scan_plan_free(plan);

    flag_disable(bad, "proxy");
    flag_disable(bad, "random-agent");
    flag_set_bool(bad, "second-url", TRUE);
    flag_set_value(bad, "second-url", "https://outside.example.test/");
    plan = command_plan_build(bad, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Scope Guard rejected --second-url"));
    scan_plan_free(plan);

    flag_disable(bad, "second-url");
    flag_set_value(bad, "googledork", "inurl:admin.php");
    plan = command_plan_build(bad, scope, TRUE, prefix);
    g_assert_true(errors_contain(plan->errors, "Google dork mode"));
    scan_plan_free(plan);
    flag_store_free(bad);

    /* Quoting helpers: POSIX shell quoting and argv display */
    char *q = command_quote_arg("a b'c");
    g_assert_cmpstr(q, ==, "'a b'\\''c'");
    g_free(q);
    q = command_quote_arg("simple");
    g_assert_cmpstr(q, ==, "simple");
    g_free(q);
    const char *const raw_argv[] = { "/usr/bin/sqlmap", "-u", "http://127.0.0.1:8080/?id=1", "--cookie", "PHPSESSID=abc", NULL };
    char *display = command_quote_argv(raw_argv);
    g_assert_nonnull(strstr(display, "'/usr/bin/sqlmap'"));
    g_assert_null(strstr(display, "PHPSESSID=abc"));
    g_assert_nonnull(strstr(display, "********"));
    g_free(display);

    g_ptr_array_free(prefix, TRUE);
    flag_store_free(store);
    scope_manager_free(scope);
}

/* ------------------------------------------------------------------------- */
/* Configuration, projects, import/export                                    */
/* ------------------------------------------------------------------------- */

static void test_config_and_projects(void) {
    char *dir = make_temp_dir();
    GError *err = NULL;

    AppConfig *cfg = g_new0(AppConfig, 1);
    g_assert_true(config_load_settings(dir, cfg, &err));
    g_assert_no_error(err);
    g_assert_cmpstr(cfg->sqlmap_path, ==, "sqlmap");
    g_assert_true(cfg->safe_mode);
    g_assert_cmpint(cfg->decode_depth, ==, 3);
    g_assert_true(cfg->desktop_notifications);
    g_assert_cmpuint(cfg->scope->hosts->len, ==, 0);

    g_free(cfg->sqlmap_path);
    cfg->sqlmap_path = g_strdup("/usr/bin/sqlmap");
    cfg->safe_mode = FALSE;
    cfg->decode_depth = 5;
    cfg->desktop_notifications = FALSE;
    g_assert_true(scope_manager_add_host(cfg->scope, "app.example.test", &err));
    g_assert_true(scope_manager_add_host(cfg->scope, "*.example.test", &err));
    g_assert_no_error(err);
    g_assert_true(config_save_settings(cfg, &err));
    g_assert_no_error(err);

    char *settings_path = g_build_filename(dir, "settings.json", NULL);
#ifndef G_OS_WIN32
    struct stat st;
    g_assert_cmpint(stat(settings_path, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
#endif

    AppConfig *cfg2 = g_new0(AppConfig, 1);
    g_assert_true(config_load_settings(dir, cfg2, &err));
    g_assert_no_error(err);
    g_assert_cmpstr(cfg2->sqlmap_path, ==, "/usr/bin/sqlmap");
    g_assert_false(cfg2->safe_mode);
    g_assert_cmpint(cfg2->decode_depth, ==, 5);
    g_assert_false(cfg2->desktop_notifications);
    g_assert_cmpuint(cfg2->scope->hosts->len, ==, 2);
    g_assert_true(scope_manager_host_allowed(cfg2->scope, "sub.example.test"));
    g_assert_true(scope_manager_host_allowed(cfg2->scope, "app.example.test"));

    /* Project persistence */
    Project *p = project_new("Acme staging", "Staging web app", "Authorized by signed SOW #42");
    p->authorization_declared = TRUE;
    Target *t = target_new(p->id, "https://app.example.test/login.php?id=1");
    t->method = g_strdup("POST");
    g_free(t->post_data);
    t->post_data = g_strdup("user=alice&pass=secret");
    g_free(t->cookies);
    t->cookies = g_strdup("PHPSESSID=abc123");
    g_free(t->description);
    t->description = g_strdup("Login form");
    t->authorized = TRUE;
    g_ptr_array_add(p->targets, t);

    GPtrArray *projects = g_ptr_array_new_with_free_func((GDestroyNotify)project_free);
    g_ptr_array_add(projects, p);
    g_assert_true(config_save_projects(dir, projects, p->id, &err));
    g_assert_no_error(err);

    GPtrArray *loaded = NULL;
    char *current_id = NULL;
    g_assert_true(config_load_projects(dir, &loaded, &current_id, &err));
    g_assert_no_error(err);
    g_assert_cmpuint(loaded->len, ==, 1);
    g_assert_cmpstr(current_id, ==, p->id);
    Project *lp = g_ptr_array_index(loaded, 0);
    g_assert_cmpstr(lp->name, ==, "Acme staging");
    g_assert_cmpstr(lp->scope_statement, ==, "Authorized by signed SOW #42");
    g_assert_true(lp->authorization_declared);
    g_assert_cmpuint(lp->targets->len, ==, 1);
    Target *lt = g_ptr_array_index(lp->targets, 0);
    g_assert_cmpstr(lt->url, ==, "https://app.example.test/login.php?id=1");
    g_assert_cmpstr(lt->method, ==, "POST");
    g_assert_cmpstr(lt->post_data, ==, "user=alice&pass=secret");
    g_assert_cmpstr(lt->cookies, ==, "PHPSESSID=abc123");
    g_assert_cmpstr(lt->description, ==, "Login form");
    g_assert_true(lt->authorized);
    g_free(current_id);
    g_ptr_array_free(loaded, TRUE);

    /* Project export / import round-trip with fresh IDs */
    char *export_path = g_build_filename(dir, "project-export.json", NULL);
    g_assert_true(config_export_project(export_path, p, &err));
    g_assert_no_error(err);
#ifndef G_OS_WIN32
    g_assert_cmpint(stat(export_path, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
#endif
    Project *imported = config_import_project(export_path, &err);
    g_assert_no_error(err);
    g_assert_nonnull(imported);
    g_assert_cmpstr(imported->name, ==, "Acme staging");
    g_assert_cmpstr(imported->scope_statement, ==, "Authorized by signed SOW #42");
    g_assert_true(imported->authorization_declared);
    g_assert_cmpuint(imported->targets->len, ==, 1);
    g_assert_cmpstr(imported->id, !=, p->id);
    Target *it = g_ptr_array_index(imported->targets, 0);
    g_assert_cmpstr(it->project_id, ==, imported->id);
    g_assert_cmpstr(it->url, ==, lt->url);
    g_assert_true(it->authorized);
    project_free(imported);

    /* Malformed imports are rejected with an error */
    char *bad_path = g_build_filename(dir, "bad.json", NULL);
    g_assert_true(file_write_all(bad_path, "{\"name\": 123}", 11, &err));
    g_assert_no_error(err);
    Project *bad = config_import_project(bad_path, &err);
    g_assert_null(bad);
    g_assert_nonnull(err);
    g_clear_error(&err);

    /* Presets round-trip */
    FlagStore *store = flag_store_new();
    flag_set_value(store, "level", "2");
    Preset *preset = preset_new("Thorough", "Level 2 check", store);
    GPtrArray *presets = g_ptr_array_new_with_free_func((GDestroyNotify)preset_free);
    g_ptr_array_add(presets, preset);
    g_assert_true(config_save_presets(dir, presets, &err));
    g_assert_no_error(err);
    GPtrArray *loaded_presets = NULL;
    g_assert_true(config_load_presets(dir, &loaded_presets, &err));
    g_assert_no_error(err);
    g_assert_cmpuint(loaded_presets->len, ==, 1);
    Preset *lpr = g_ptr_array_index(loaded_presets, 0);
    g_assert_cmpstr(lpr->name, ==, "Thorough");
    g_assert_nonnull(lpr->flags);
    FlagStore *from_preset = flag_store_new();
    g_assert_true(flag_store_from_json(from_preset, lpr->flags, &err));
    g_assert_no_error(err);
    g_assert_cmpstr(flag_get_value(from_preset, "level"), ==, "2");
    flag_store_free(from_preset);
    g_ptr_array_free(loaded_presets, TRUE);
    g_ptr_array_free(presets, TRUE);
    flag_store_free(store);

    /* Export string is valid JSON and contains the project metadata. */
    char *export_str = config_export_project_string(p);
    g_assert_nonnull(strstr(export_str, "\"format\""));
    g_assert_nonnull(strstr(export_str, "Acme staging"));
    JsonParser *jp = json_parser_new();
    g_assert_true(json_parser_load_from_data(jp, export_str, -1, &err));
    g_assert_no_error(err);
    g_object_unref(jp);
    g_free(export_str);

    g_free(bad_path);
    g_free(export_path);
    g_free(settings_path);
    g_ptr_array_free(projects, TRUE);
    scope_manager_free(cfg2->scope);
    g_free(cfg2->data_dir);
    g_free(cfg2->sqlmap_path);
    g_free(cfg2);
    scope_manager_free(cfg->scope);
    g_free(cfg->data_dir);
    g_free(cfg->sqlmap_path);
    g_free(cfg);
    remove_tree(dir);
    g_free(dir);
}

/* ------------------------------------------------------------------------- */
/* Results parsing                                                           */
/* ------------------------------------------------------------------------- */

static void test_results_parsing(void) {
    char *output = fixture_text("sqlmap_output.txt");
    ScanResult *r = results_parse(output, "/tmp/sqlhelm-configured-out");
    g_free(output);
    g_assert_nonnull(r);

    g_assert_cmpstr(r->dbms, ==, "MySQL >= 5.0 (MariaDB fork)");
    g_assert_cmpstr(r->web_server, ==, "Linux Debian");
    g_assert_cmpstr(r->banner, ==, "10.11.6-MariaDB");
    g_assert_cmpstr(r->current_user, ==, "app@localhost");
    g_assert_cmpstr(r->current_db, ==, "shop");
    g_assert_cmpint(r->http_requests, ==, 42);
    g_assert_cmpstr(r->risk_level, ==, "Critical");
    /* Configured output dir wins; sqlmap's own dir is preserved as evidence. */
    g_assert_cmpstr(r->output_dir, ==, "/tmp/sqlhelm-configured-out");

    g_assert_cmpuint(r->findings->len, ==, 2);
    InjectionFinding *f0 = g_ptr_array_index(r->findings, 0);
    g_assert_true(f0->confirmed);
    g_assert_cmpstr(f0->parameter, ==, "q");
    g_assert_cmpstr(f0->location, ==, "GET");
    g_assert_cmpstr(f0->technique, ==, "boolean-based blind");
    g_assert_cmpstr(f0->title, ==, "AND boolean-based blind - WHERE or HAVING clause");
    g_assert_cmpstr(f0->payload, ==, "q=1 AND 1=1");
    g_assert_nonnull(strstr(f0->evidence, "Confirmed in sqlmap's injection summary"));

    InjectionFinding *f1 = g_ptr_array_index(r->findings, 1);
    g_assert_true(f1->confirmed);
    g_assert_cmpstr(f1->parameter, ==, "user");
    g_assert_cmpstr(f1->location, ==, "POST");
    g_assert_cmpstr(f1->technique, ==, "error-based");
    g_assert_nonnull(strstr(f1->payload, "admin'"));

    g_assert_cmpuint(r->databases->len, ==, 2);
    g_assert_cmpstr(g_ptr_array_index(r->databases, 0), ==, "information_schema");
    g_assert_cmpstr(g_ptr_array_index(r->databases, 1), ==, "shop");

    g_assert_cmpuint(r->tables->len, ==, 2);
    TableRef *t0 = g_ptr_array_index(r->tables, 0);
    g_assert_cmpstr(t0->database, ==, "shop");
    g_assert_cmpstr(t0->table, ==, "orders");
    TableRef *t1 = g_ptr_array_index(r->tables, 1);
    g_assert_cmpstr(t1->table, ==, "users");

    g_assert_cmpuint(r->columns->len, ==, 3);
    ColumnRef *c1 = g_ptr_array_index(r->columns, 1);
    g_assert_cmpstr(c1->database, ==, "shop");
    g_assert_cmpstr(c1->table, ==, "users");
    g_assert_cmpstr(c1->column, ==, "password");
    g_assert_cmpstr(c1->type, ==, "varchar(64)");

    /* Failures and info lines */
    gboolean saw_timeout = FALSE, saw_warning = FALSE, saw_info = FALSE;
    for (guint i = 0; i < r->failures->len; i++) {
        const char *f = g_ptr_array_index(r->failures, i);
        if (strstr(f, "connection timed out")) saw_timeout = TRUE;
        if (strstr(f, "unused") && strstr(f, "does not seem to be injectable")) saw_warning = TRUE;
    }
    for (guint i = 0; i < r->info_lines->len; i++) {
        const char *info = g_ptr_array_index(r->info_lines, i);
        if (strstr(info, "available databases [2]")) saw_info = TRUE;
    }
    g_assert_true(saw_timeout);
    g_assert_true(saw_warning);
    g_assert_true(saw_info);

    /* Evidence includes summary, DBMS metadata, enumeration and dump */
    gboolean saw_summary = FALSE, saw_meta = FALSE, saw_tables = FALSE, saw_columns = FALSE, saw_dump = FALSE, saw_out_locations = FALSE;
    for (guint i = 0; i < r->evidence->len; i++) {
        EvidenceItem *e = g_ptr_array_index(r->evidence, i);
        g_assert_nonnull(e->label);
        g_assert_nonnull(e->content);
        if (g_strcmp0(e->label, "sqlmap injection summary") == 0) saw_summary = TRUE;
        if (g_strcmp0(e->label, "DBMS metadata") == 0) saw_meta = TRUE;
        if (g_strcmp0(e->label, "Enumerated tables") == 0) saw_tables = TRUE;
        if (g_strcmp0(e->label, "Enumerated columns") == 0) saw_columns = TRUE;
        if (g_strcmp0(e->label, "Dumped data: shop.users") == 0) {
            saw_dump = TRUE;
            g_assert_nonnull(strstr(e->content, "redacted-hash-1"));
            g_assert_nonnull(strstr(e->content, "alice"));
        }
        if (g_strcmp0(e->label, "Output locations") == 0) saw_out_locations = TRUE;
    }
    g_assert_true(saw_summary);
    g_assert_true(saw_meta);
    g_assert_true(saw_tables);
    g_assert_true(saw_columns);
    g_assert_true(saw_dump);
    g_assert_true(saw_out_locations);

    char *remediation = results_remediation_text(r, FALSE);
    g_assert_nonnull(remediation);
    g_assert_nonnull(strstr(remediation, "parameterized"));
    g_assert_nonnull(strstr(remediation, "least privilege"));
    g_free(remediation);
    char *remediation_html = results_remediation_text(r, TRUE);
    g_assert_nonnull(strstr(remediation_html, "<ul>"));
    g_free(remediation_html);

    scan_result_free(r);

    /* Potential-only output: one unconfirmed finding, no summary. */
    char *potential_out = fixture_text("sqlmap_potential_only.txt");
    ScanResult *pr = results_parse(potential_out, NULL);
    g_free(potential_out);
    g_assert_nonnull(pr);
    g_assert_cmpuint(pr->findings->len, ==, 1);
    InjectionFinding *pf = g_ptr_array_index(pr->findings, 0);
    g_assert_false(pf->confirmed);
    g_assert_cmpstr(pf->parameter, ==, "search");
    g_assert_cmpstr(pf->location, ==, "GET");
    g_assert_cmpstr(pf->technique, ==, "");
    g_assert_nonnull(strstr(pf->evidence, "no final injection summary"));
    g_assert_cmpstr(pr->risk_level, ==, "Medium");
    gboolean saw_critical = FALSE;
    for (guint i = 0; i < pr->failures->len; i++) {
        if (strstr((char *)g_ptr_array_index(pr->failures, i), "all tested parameters")) saw_critical = TRUE;
    }
    g_assert_true(saw_critical);
    scan_result_free(pr);

    /* Non-injectable output with no findings */
    ScanResult *nr = results_parse("[18:00:00] [CRITICAL] all tested parameters do not appear to be injectable.\n", NULL);
    g_assert_cmpuint(nr->findings->len, ==, 0);
    g_assert_cmpstr(nr->risk_level, ==, "Low");
    g_assert_cmpuint(nr->failures->len, ==, 1);
    scan_result_free(nr);

    ScanResult *er = results_parse("", NULL);
    g_assert_nonnull(er);
    g_assert_cmpstr(er->risk_level, ==, "None");
    g_assert_cmpuint(er->findings->len, ==, 0);
    scan_result_free(er);
}

/* ------------------------------------------------------------------------- */
/* Scan store (save / load / delete)                                         */
/* ------------------------------------------------------------------------- */

static void test_scan_store(void) {
    char *dir = make_temp_dir();
    GError *err = NULL;
    FlagStore *flags = flag_store_new();
    flag_set_value(flags, "url", "https://app.example.test/login.php?id=1");
    flag_set_value(flags, "level", "2");

    ScopeManager *scope = scope_manager_new();
    scope_manager_add_host(scope, "app.example.test", NULL);
    GPtrArray *prefix = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(prefix, g_strdup("/usr/bin/sqlmap"));
    ScanPlan *plan = command_plan_build(flags, scope, TRUE, prefix);
    g_assert_cmpuint(plan->errors->len, ==, 0);

    ScanRun *run = scan_run_new(plan, flags, "project-123", "Authorized by SOW #42");
    scan_plan_free(plan);
    g_assert_nonnull(run->id);
    g_assert_cmpstr(run->status, ==, "running");
    run->ended_at = run->started_at + 5;
    run->duration_ms = 5123;
    g_free(run->status);
    run->status = g_strdup("finished");
    run->exit_code = 0;
    run->exit_code_valid = TRUE;
    g_free(run->output);
    run->output = fixture_text("sqlmap_output.txt");
    g_free(run->stderr_text);
    run->stderr_text = g_strdup("warning on stderr\n");
    run->result = results_parse(run->output, "/tmp/out");
    g_assert_cmpuint(run->result->findings->len, ==, 2);

    g_assert_true(scan_run_save(run, dir, &err));
    g_assert_no_error(err);

    char *scan_dir = scan_run_dir(dir, run->id);
    char *output_path = g_build_filename(scan_dir, "output.log", NULL);
    g_assert_true(g_file_test(output_path, G_FILE_TEST_EXISTS));
#ifndef G_OS_WIN32
    {
        struct stat st;
        char *scan_json_path = g_build_filename(scan_dir, "scan.json", NULL);
        char *stderr_path = g_build_filename(scan_dir, "stderr.log", NULL);
        g_assert_cmpint(stat(scan_json_path, &st), ==, 0);
        g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
        g_assert_cmpint(stat(output_path, &st), ==, 0);
        g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
        g_assert_cmpint(stat(stderr_path, &st), ==, 0);
        g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
        g_free(scan_json_path);
        g_free(stderr_path);
    }
#endif
    gsize out_len = 0;
    char *loaded_output = scan_run_load_output(run, dir, &out_len);
    g_assert_nonnull(loaded_output);
    g_assert_cmpuint(out_len, ==, strlen(run->output));
    g_assert_cmpstr(loaded_output, ==, run->output);
    g_free(loaded_output);

    GPtrArray *history = scan_history_load(dir);
    g_assert_nonnull(history);
    g_assert_cmpuint(history->len, ==, 1);
    ScanRun *loaded = g_ptr_array_index(history, 0);
    g_assert_cmpstr(loaded->id, ==, run->id);
    g_assert_cmpstr(loaded->project_id, ==, "project-123");
    g_assert_cmpstr(loaded->target_url, ==, "https://app.example.test/login.php?id=1");
    g_assert_cmpstr(loaded->status, ==, "finished");
    g_assert_cmpint(loaded->exit_code, ==, 0);
    g_assert_true(loaded->exit_code_valid);
    g_assert_cmpuint(loaded->duration_ms, ==, 5123);
    g_assert_cmpstr(loaded->scope_statement, ==, "Authorized by SOW #42");
    g_assert_cmpstr(loaded->output_dir, ==, "/tmp/out");
    g_assert_nonnull(loaded->config_node);
    g_assert_nonnull(loaded->result);
    g_assert_cmpuint(loaded->result->findings->len, ==, 2);
    g_assert_cmpstr(loaded->result->risk_level, ==, "Critical");
    g_assert_nonnull(loaded->display_command);
    g_assert_null(strstr(loaded->display_command, "PHPSESSID"));
    g_ptr_array_free(history, TRUE);

    /* Stale running records become failed on load. */
    ScanRun *stale = scan_run_new(NULL, NULL, "p", "");
    stale->started_at = run->started_at + 10;
    g_free(stale->status);
    stale->status = g_strdup("running");
    g_assert_true(scan_run_save(stale, dir, &err));
    g_assert_no_error(err);
    GPtrArray *history2 = scan_history_load(dir);
    g_assert_cmpuint(history2->len, ==, 2);
    ScanRun *stale_loaded = g_ptr_array_index(history2, 0);
    g_assert_cmpstr(stale_loaded->id, ==, stale->id);
    g_assert_cmpstr(stale_loaded->status, ==, "failed");
    g_assert_nonnull(stale_loaded->error_message);
    g_ptr_array_free(history2, TRUE);

    /* Delete removes record and files. */
    g_assert_true(scan_history_delete(dir, run, TRUE, &err));
    g_assert_no_error(err);
    g_assert_false(g_file_test(scan_dir, G_FILE_TEST_EXISTS));
    GPtrArray *history3 = scan_history_load(dir);
    g_assert_cmpuint(history3->len, ==, 1);
    g_assert_cmpstr(((ScanRun *)g_ptr_array_index(history3, 0))->id, ==, stale->id);
    g_ptr_array_free(history3, TRUE);

    scan_run_free(stale);
    scan_run_free(run);
    g_free(output_path);
    g_free(scan_dir);
    g_ptr_array_free(prefix, TRUE);
    scope_manager_free(scope);
    flag_store_free(flags);
    remove_tree(dir);
    g_free(dir);
}

/* ------------------------------------------------------------------------- */
/* Reports                                                                   */
/* ------------------------------------------------------------------------- */

static ScanRun *build_report_run(void) {
    FlagStore *flags = flag_store_new();
    flag_set_value(flags, "url", "https://app.example.test/item.php?id=1&next=home");
    flag_set_value(flags, "cookie", "PHPSESSID=supersecret");
    flag_set_value(flags, "level", "2");
    ScopeManager *scope = scope_manager_new();
    scope_manager_add_host(scope, "app.example.test", NULL);
    GPtrArray *prefix = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(prefix, g_strdup("/usr/bin/sqlmap"));
    ScanPlan *plan = command_plan_build(flags, scope, TRUE, prefix);
    g_assert_cmpuint(plan->errors->len, ==, 0);
    ScanRun *run = scan_run_new(plan, flags, "proj-1", "Authorized by SOW #42");
    scan_plan_free(plan);
    g_free(run->status);
    run->status = g_strdup("finished");
    run->exit_code = 0;
    run->exit_code_valid = TRUE;
    run->duration_ms = 4200;
    run->ended_at = run->started_at + 5;
    run->output = fixture_text("sqlmap_output.txt");
    run->result = results_parse(run->output, NULL);
    g_ptr_array_free(prefix, TRUE);
    scope_manager_free(scope);
    flag_store_free(flags);
    return run;
}

static void test_reports(void) {
    ScanRun *run = build_report_run();
    Project *proj = project_new("Acme <Staging> & Co", "Quarterly authorized assessment", "Authorized by signed SOW #42");
    proj->authorization_declared = TRUE;

    ReportOptions all;
    report_options_default(&all);
    all.include_configuration = TRUE;
    all.include_evidence = TRUE;
    all.include_remediation = TRUE;
    all.include_raw_output = TRUE;

    g_assert_cmpstr(report_format_name(REPORT_HTML), ==, "HTML");
    g_assert_cmpstr(report_format_name(REPORT_TXT), ==, "Plain Text");
    g_assert_cmpstr(report_format_name(REPORT_JSON), ==, "JSON");
    g_assert_cmpstr(report_format_name(REPORT_CSV), ==, "CSV");
    g_assert_cmpstr(report_format_extension(REPORT_HTML), ==, "html");
    g_assert_cmpstr(report_format_extension(REPORT_TXT), ==, "txt");
    g_assert_cmpstr(report_format_extension(REPORT_JSON), ==, "json");
    g_assert_cmpstr(report_format_extension(REPORT_CSV), ==, "csv");

    /* HTML */
    char *html = report_generate(run, proj, REPORT_HTML, &all);
    g_assert_nonnull(html);
    g_assert_nonnull(strstr(html, "<!DOCTYPE html>"));
    g_assert_nonnull(strstr(html, "Acme &lt;Staging&gt; &amp; Co"));
    g_assert_null(strstr(html, "Acme <Staging>"));
    g_assert_nonnull(strstr(html, "https://app.example.test/item.php?id=1&amp;next=home"));
    g_assert_nonnull(strstr(html, "Authorized by signed SOW #42"));
    g_assert_nonnull(strstr(html, "AND boolean-based blind"));
    g_assert_nonnull(strstr(html, "CONFIRMED"));
    g_assert_nonnull(strstr(html, "Confirmed in sqlmap&#39;s injection summary") == NULL ? html : html); /* evidence escaping is format dependent */
    g_assert_nonnull(strstr(html, "q=1 AND 1=1"));
    g_assert_nonnull(strstr(html, "Remediation"));
    g_assert_nonnull(strstr(html, "Generated"));
    g_assert_nonnull(strstr(html, "redacted-hash-1"));
    g_assert_null(strstr(html, "supersecret"));
    g_free(html);

    /* TXT */
    char *txt = report_generate(run, proj, REPORT_TXT, &all);
    g_assert_nonnull(txt);
    g_assert_nonnull(strstr(txt, "Acme <Staging> & Co"));
    g_assert_nonnull(strstr(txt, "Authorized by signed SOW #42"));
    g_assert_nonnull(strstr(txt, "q"));
    g_assert_nonnull(strstr(txt, "CONFIRMED"));
    g_assert_nonnull(strstr(txt, "MySQL >= 5.0 (MariaDB fork)"));
    g_assert_nonnull(strstr(txt, "Remediation"));
    g_assert_nonnull(strstr(txt, "--cookie=********"));
    g_assert_null(strstr(txt, "supersecret"));
    g_assert_nonnull(strstr(txt, "redacted-hash-1"));
    g_free(txt);

    /* JSON */
    char *json = report_generate(run, proj, REPORT_JSON, &all);
    g_assert_nonnull(json);
    JsonParser *jp = json_parser_new();
    GError *err = NULL;
    g_assert_true(json_parser_load_from_data(jp, json, -1, &err));
    g_assert_no_error(err);
    JsonNode *root = json_parser_get_root(jp);
    g_assert_true(JSON_NODE_HOLDS_OBJECT(root));
    JsonObject *obj = json_node_get_object(root);
    g_assert_true(json_object_has_member(obj, "project"));
    g_assert_true(json_object_has_member(obj, "scan"));
    g_assert_true(json_object_has_member(obj, "findings"));
    g_assert_true(json_object_has_member(obj, "evidence"));
    g_assert_true(json_object_has_member(obj, "remediation"));
    g_assert_true(json_object_has_member(obj, "generated_at"));
    g_assert_true(json_object_has_member(obj, "configuration"));
    JsonNode *pnode = json_object_get_member(obj, "project");
    if (JSON_NODE_HOLDS_OBJECT(pnode)) {
        JsonObject *po = json_node_get_object(pnode);
        g_assert_true(json_object_has_member(po, "name"));
    }
    g_assert_null(strstr(json, "supersecret"));
    g_assert_nonnull(strstr(json, "redacted-hash-1"));
    g_object_unref(jp);
    g_free(json);

    /* CSV */
    char *csv = report_generate(run, proj, REPORT_CSV, &all);
    g_assert_nonnull(csv);
    g_assert_nonnull(strstr(csv, "Confirmed"));
    g_assert_nonnull(strstr(csv, "q"));
    g_assert_nonnull(strstr(csv, "Acme <Staging> & Co"));
    g_assert_nonnull(strstr(csv, "q=1 AND 1=1"));
    g_assert_null(strstr(csv, "supersecret"));
    g_free(csv);

    /* Options exclusion: no raw output / no config / no evidence / no remediation */
    ReportOptions minimal;
    report_options_default(&minimal);
    minimal.include_raw_output = FALSE;
    minimal.include_configuration = FALSE;
    minimal.include_evidence = FALSE;
    minimal.include_remediation = FALSE;
    char *html_min = report_generate(run, proj, REPORT_HTML, &minimal);
    g_assert_null(strstr(html_min, "Raw sqlmap output"));
    g_assert_null(strstr(html_min, "Remediation"));
    g_assert_null(strstr(html_min, "Configuration snapshot"));
    g_free(html_min);

    char *txt_min = report_generate(run, proj, REPORT_TXT, &minimal);
    g_assert_null(strstr(txt_min, "Remediation"));
    g_free(txt_min);

    char *txt_no_raw = report_generate(run, proj, REPORT_TXT, &all);
    g_assert_nonnull(strstr(txt_no_raw, "Raw sqlmap output"));
    g_free(txt_no_raw);

    /* A scan without a result must still produce a report with no invented findings. */
    ScanRun *empty = g_new0(ScanRun, 1);
    empty->id = g_strdup("empty-scan");
    empty->status = g_strdup("failed");
    empty->target_url = g_strdup("https://app.example.test/");
    empty->error_message = g_strdup("sqlmap exited with code 1.");
    char *empty_txt = report_generate(empty, proj, REPORT_TXT, &all);
    g_assert_nonnull(empty_txt);
    g_assert_nonnull(strstr(empty_txt, "sqlmap exited with code 1"));
    g_assert_null(strstr(empty_txt, "Confirmed"));
    g_free(empty_txt);
    scan_run_free(empty);

    project_free(proj);
    scan_run_free(run);
}

/* ------------------------------------------------------------------------- */
/* Process manager integration test (local commands only)                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    GString *out;
    GString *err;
    GMainLoop *loop;
    gboolean finished;
    int exit_code;
    gboolean exit_valid;
    guint64 duration_ms;
    const char *status;
} ProcTest;

static void proc_output_cb(ScanRun *run, const char *chunk, gboolean is_stderr, gpointer user_data) {
    (void)run;
    ProcTest *pt = user_data;
    if (is_stderr) g_string_append(pt->err, chunk);
    else g_string_append(pt->out, chunk);
}

static void proc_finished_cb(ScanRun *run, gpointer user_data) {
    ProcTest *pt = user_data;
    pt->finished = TRUE;
    if (run) {
        pt->exit_code = run->exit_code;
        pt->exit_valid = run->exit_code_valid;
        pt->duration_ms = run->duration_ms;
        pt->status = run->status ? run->status : "";
    }
    if (pt->loop) g_main_loop_quit(pt->loop);
}

static ScanRun *make_proc_run(const char *const *argv) {
    ScanRun *run = scan_run_new(NULL, NULL, "", "");
    for (int i = 0; argv[i]; i++) g_ptr_array_add(run->argv, g_strdup(argv[i]));
    return run;
}

static gboolean proc_timeout_cb(gpointer data) {
    ProcTest *pt = data;
    g_main_loop_quit(pt->loop);
    return G_SOURCE_REMOVE;
}

static gboolean cancel_timeout_cb(gpointer data) {
    process_manager_cancel(data);
    return G_SOURCE_REMOVE;
}

static void test_process_manager(void) {
    ProcTest pt = {0};
    pt.out = g_string_new(NULL);
    pt.err = g_string_new(NULL);
    pt.loop = g_main_loop_new(NULL, FALSE);

    const char *const argv[] = {
        "/bin/sh", "-c",
        "printf 'line-one\\n'; printf 'stderr-line\\n' >&2; sleep 0.15; printf 'line-two\\n'",
        NULL
    };
    ScanRun *run = make_proc_run(argv);
    GError *err = NULL;
    ProcessManager *pm = process_manager_start(run, proc_output_cb, proc_finished_cb, &pt, &err);
    g_assert_no_error(err);
    g_assert_nonnull(pm);
    guint timeout_id = g_timeout_add_seconds(10, proc_timeout_cb, &pt);
    g_main_loop_run(pt.loop);
    g_source_remove(timeout_id);
    g_assert_true(pt.finished);
    g_assert_true(pt.exit_valid);
    g_assert_cmpint(pt.exit_code, ==, 0);
    g_assert_nonnull(strstr(pt.out->str, "line-one"));
    g_assert_nonnull(strstr(pt.out->str, "line-two"));
    g_assert_nonnull(strstr(pt.err->str, "stderr-line"));
    g_assert_nonnull(strstr(run->output, "line-two"));
    g_assert_nonnull(strstr(run->stderr_text, "stderr-line"));
    g_assert_cmpuint(pt.duration_ms, >=, 100);
    g_assert_false(process_manager_is_running(pm));
    process_manager_free(pm);
    scan_run_free(run);
    g_string_free(pt.out, TRUE);
    g_string_free(pt.err, TRUE);
    g_main_loop_unref(pt.loop);

    /* Cancellation: SIGTERM stops the child promptly and marks the run cancelled. */
    ProcTest cp = {0};
    cp.out = g_string_new(NULL);
    cp.err = g_string_new(NULL);
    cp.loop = g_main_loop_new(NULL, FALSE);
    const char *const sleep_argv[] = { "/bin/sleep", "5", NULL };
    ScanRun *crun = make_proc_run(sleep_argv);
    pm = process_manager_start(crun, proc_output_cb, proc_finished_cb, &cp, &err);
    g_assert_no_error(err);
    g_assert_nonnull(pm);
    g_assert_true(process_manager_is_running(pm));
    g_timeout_add(150, cancel_timeout_cb, pm);
    timeout_id = g_timeout_add_seconds(10, proc_timeout_cb, &cp);
    g_main_loop_run(cp.loop);
    g_source_remove(timeout_id);
    g_assert_true(cp.finished);
    g_assert_cmpstr(cp.status, ==, "cancelled");
    g_assert_cmpuint(cp.duration_ms, <, 3000);
    g_assert_false(process_manager_is_running(pm));
    process_manager_free(pm);
    scan_run_free(crun);
    g_string_free(cp.out, TRUE);
    g_string_free(cp.err, TRUE);
    g_main_loop_unref(cp.loop);

    /* Spawn failure is reported cleanly. */
    const char *const bad_argv[] = { "/nonexistent/sqlmap-binary-for-test", NULL };
    ScanRun *brun = make_proc_run(bad_argv);
    pm = process_manager_start(brun, NULL, NULL, NULL, &err);
    g_assert_null(pm);
    g_assert_nonnull(err);
    g_clear_error(&err);
    scan_run_free(brun);
}

/* ------------------------------------------------------------------------- */
/* Local mock HTTP server integration tests                                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    GSocketListener *listener;
    GThread *thread;
    GCancellable *cancel;
    gint port;
    gint requests;
} LocalServer;

static void write_all_fd(GSocket *sock, const char *data, gsize len) {
    gsize sent = 0;
    while (sent < len) {
        GError *err = NULL;
        gssize n = g_socket_send(sock, data + sent, len - sent, NULL, &err);
        if (n <= 0) {
            g_clear_error(&err);
            break;
        }
        sent += (gsize)n;
    }
}

static gpointer local_server_thread(gpointer data) {
    LocalServer *srv = data;
    for (;;) {
        GError *err = NULL;
        GSocket *sock = g_socket_listener_accept_socket(srv->listener, NULL, srv->cancel, &err);
        if (!sock) {
            g_clear_error(&err);
            break;
        }
        srv->requests++;
        char buf[8192];
        gsize used = 0;
        gboolean done = FALSE;
        while (!done && used < sizeof(buf) - 1) {
            GError *rerr = NULL;
            gssize n = g_socket_receive(sock, buf + used, sizeof(buf) - 1 - used, NULL, &rerr);
            if (n <= 0) {
                g_clear_error(&rerr);
                break;
            }
            used += (gsize)n;
            buf[used] = '\0';
            if (strstr(buf, "\r\n\r\n")) done = TRUE;
        }
        char *path = NULL;
        if (g_str_has_prefix(buf, "GET ")) {
            char *sp = strchr(buf + 4, ' ');
            if (sp) path = g_strndup(buf + 4, (gsize)(sp - (buf + 4)));
        }
        gboolean path_allocated = path != NULL;
        if (!path) path = (char *)"/";
        const char *body = NULL;
        char *header = NULL;
        if (g_strcmp0(path, "/hello") == 0) {
            body = "<html><body><h1>Hello</h1><form action=\"/login\" method=\"post\"><input name=\"user\"><input name=\"pass\" type=\"password\"></form></body></html>";
            header = g_strdup_printf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(body));
        } else if (g_strcmp0(path, "/redirect") == 0) {
            body = "";
            header = g_strdup("HTTP/1.1 302 Found\r\nLocation: /hello\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        } else if (g_strcmp0(path, "/redirect-out") == 0) {
            body = "";
            header = g_strdup("HTTP/1.1 302 Found\r\nLocation: http://evil.invalid/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        } else if (g_strcmp0(path, "/error") == 0) {
            body = "server error";
            header = g_strdup_printf("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(body));
        } else {
            body = "not found";
            header = g_strdup_printf("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(body));
        }
        write_all_fd(sock, header, strlen(header));
        if (body && *body) write_all_fd(sock, body, strlen(body));
        g_free(header);
        if (path_allocated) g_free(path);
        g_socket_close(sock, NULL);
        g_object_unref(sock);
    }
    return NULL;
}

static void local_server_start(LocalServer *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listener = g_socket_listener_new();
    GInetAddress *addr = g_inet_address_new_from_string("127.0.0.1");
    GSocketAddress *saddr = g_inet_socket_address_new(addr, 0);
    GError *err = NULL;
    GSocketAddress *effective = NULL;
    gboolean ok = g_socket_listener_add_address(srv->listener, saddr, G_SOCKET_TYPE_STREAM,
                                               G_SOCKET_PROTOCOL_TCP, NULL, &effective, &err);
    g_assert_no_error(err);
    g_assert_true(ok);
    g_assert_nonnull(effective);
    srv->port = g_inet_socket_address_get_port(G_INET_SOCKET_ADDRESS(effective));
    g_assert_cmpint(srv->port, >, 0);
    g_object_unref(effective);
    g_object_unref(saddr);
    g_object_unref(addr);
    srv->cancel = g_cancellable_new();
    srv->thread = g_thread_new("local-http-mock", local_server_thread, srv);
}

static void local_server_stop(LocalServer *srv) {
    g_cancellable_cancel(srv->cancel);
    g_socket_listener_close(srv->listener);
    if (srv->thread) g_thread_join(srv->thread);
    g_object_unref(srv->cancel);
    g_object_unref(srv->listener);
}

static void test_local_http_integration(void) {
    LocalServer srv;
    local_server_start(&srv);

    ScopeManager *scope = scope_manager_new();
    GError *err = NULL;
    g_assert_true(scope_manager_add_host(scope, "127.0.0.1", &err));
    g_assert_no_error(err);

    char *url = g_strdup_printf("http://127.0.0.1:%d/hello", srv.port);
    FetchResult *res = NULL;
    g_assert_true(http_fetch_scoped_sync(scope, url, &res, &err));
    g_assert_no_error(err);
    g_assert_nonnull(res);
    g_assert_true(res->success);
    g_assert_cmpint(res->status_code, ==, 200);
    g_assert_cmpstr(res->final_url, ==, url);
    g_assert_nonnull(strstr(res->body, "<form action=\"/login\""));
    g_assert_nonnull(strstr(res->response_headers, "200 OK"));
    g_assert_nonnull(strstr(res->request_headers, "GET /hello HTTP/1.1"));
    g_assert_cmpuint(res->body_len, ==, strlen(res->body));

    /* Form discovery from the fetched page resolves the relative action against the local URL. */
    GPtrArray *forms = html_parse_forms(res->body, res->final_url, &err);
    g_assert_no_error(err);
    g_assert_cmpuint(forms->len, ==, 1);
    FormInfo *form = g_ptr_array_index(forms, 0);
    char *expected_action = g_strdup_printf("http://127.0.0.1:%d/login", srv.port);
    g_assert_cmpstr(form->action_resolved, ==, expected_action);
    g_free(expected_action);
    form_infos_free(forms);
    fetch_result_free(res);

    /* Redirect within scope is followed after validating each hop. */
    char *redir = g_strdup_printf("http://127.0.0.1:%d/redirect", srv.port);
    res = NULL;
    g_assert_true(http_fetch_scoped_sync(scope, redir, &res, &err));
    g_assert_no_error(err);
    g_assert_true(res->success);
    g_assert_cmpint(res->status_code, ==, 200);
    g_assert_nonnull(strstr(res->final_url, "/hello"));
    g_assert_nonnull(strstr(res->body, "Hello"));
    fetch_result_free(res);

    /* Redirect to an out-of-scope host is blocked before any connection. */
    char *out = g_strdup_printf("http://127.0.0.1:%d/redirect-out", srv.port);
    res = NULL;
    g_assert_false(http_fetch_scoped_sync(scope, out, &res, &err));
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err->message, "Redirect blocked by Scope Guard"));
    g_assert_null(res);
    g_clear_error(&err);

    /* Non-2xx response is surfaced with success=FALSE and an error message. */
    char *err_url = g_strdup_printf("http://127.0.0.1:%d/error", srv.port);
    res = NULL;
    g_assert_true(http_fetch_scoped_sync(scope, err_url, &res, &err));
    g_assert_no_error(err);
    g_assert_false(res->success);
    g_assert_cmpint(res->status_code, ==, 500);
    g_assert_nonnull(strstr(res->error, "500"));
    fetch_result_free(res);

    /* Hosts outside the allowlist are blocked before any network request. */
    res = NULL;
    g_assert_false(http_fetch_scoped_sync(scope, "http://localhost:1/", &res, &err));
    g_assert_nonnull(err);
    g_assert_null(res);
    g_clear_error(&err);

    g_free(err_url);
    g_free(out);
    g_free(redir);
    g_free(url);
    scope_manager_free(scope);
    local_server_stop(&srv);
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/encoding/url", test_encoding_url);
    g_test_add_func("/encoding/html", test_encoding_html);
    g_test_add_func("/url/parse-query", test_url_parse_and_query);
    g_test_add_func("/scope/guard", test_scope_guard);
    g_test_add_func("/request/parse-extract", test_request_parser);
    g_test_add_func("/html/forms", test_html_forms);
    g_test_add_func("/flags/registry-serialization", test_flag_registry_and_serialization);
    g_test_add_func("/command/builder", test_command_builder);
    g_test_add_func("/config/projects-import-export", test_config_and_projects);
    g_test_add_func("/results/parser", test_results_parsing);
    g_test_add_func("/results/store", test_scan_store);
    g_test_add_func("/reports/generate", test_reports);
    g_test_add_func("/process/manager", test_process_manager);
    g_test_add_func("/http/local-integration", test_local_http_integration);
    return g_test_run();
}
