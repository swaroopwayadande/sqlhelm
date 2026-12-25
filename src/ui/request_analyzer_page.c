#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *notebook;
    /* URL tab */
    GtkWidget *url_entry;
    GtkWidget *target_combo;
    gboolean updating_targets;
    GtkWidget *url_status;
    GtkWidget *components_view;
    GtkWidget *decoded_url_view;
    GtkWidget *param_tree;
    GtkListStore *param_store;
    GtkWidget *param_empty;
    GtkWidget *param_detail;
    GtkWidget *fetch_button;
    GtkWidget *fetch_spinner;
    GtkWidget *response_status;
    GtkWidget *response_view;
    GtkWidget *response_meta;
    ParsedUrl *parsed;
    /* Raw tab */
    GtkWidget *raw_view;
    GtkWidget *raw_summary;
    GtkWidget *raw_rebuilt;
    GtkWidget *raw_error;
    HttpRequest *raw_req;
    guint fetch_generation;
} AnalyzerPage;

static void set_text_view(GtkWidget *view, const char *text) {
    ui_text_view_set_text(view, text ? text : "");
}

/* ------------------------------------------------------------------------- */
/* URL analysis                                                              */
/* ------------------------------------------------------------------------- */

static void update_param_detail(AnalyzerPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->param_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!sel || !gtk_tree_selection_get_selected(sel, &model, &iter) || !page->parsed) {
        set_text_view(page->param_detail, "Select a parameter to inspect its raw, decoded and nested forms.");
        return;
    }
    int index = -1;
    char *idx_str = NULL;
    gtk_tree_model_get(model, &iter, 8, &idx_str, -1);
    if (idx_str) index = atoi(idx_str);
    g_free(idx_str);
    if (index < 0 || (guint)index >= page->parsed->params->len) return;
    QueryParam *qp = g_ptr_array_index(page->parsed->params, index);
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Parameter: %s\n", qp->name_decoded ? qp->name_decoded : qp->name_raw);
    g_string_append_printf(s, "Raw name:  %s\n", qp->name_raw ? qp->name_raw : "");
    g_string_append_printf(s, "Raw value: %s\n", qp->value_raw ? qp->value_raw : "");
    g_string_append_printf(s, "Decoded value: %s\n", qp->value_decoded ? qp->value_decoded : "");
    if (qp->value_nested_decoded)
        g_string_append_printf(s, "Nested decoded (%d layers): %s\n", qp->nested_depth, qp->value_nested_decoded);
    if (qp->value_base64_decoded)
        g_string_append_printf(s, "Base64 decoded: %s\n", qp->value_base64_decoded);
    g_string_append_printf(s, "Inferred type: %s\n", validators_guess_type(qp->value_decoded));
    GString *flags = g_string_new(NULL);
    if (qp->name_changed) g_string_append(flags, "name decoded  ");
    if (qp->value_changed) g_string_append(flags, "value decoded  ");
    if (qp->value_nested_decoded) g_string_append(flags, "multi-layer encoding  ");
    if (qp->is_duplicate) g_string_append(flags, "duplicate name  ");
    if (qp->is_empty) g_string_append(flags, "empty value  ");
    if (!qp->has_equals) g_string_append(flags, "no '=' in query  ");
    if (flags->len == 0) g_string_append(flags, "none");
    g_string_append_printf(s, "Flags: %s\n", flags->str);
    g_string_free(flags, TRUE);
    set_text_view(page->param_detail, s->str);
    g_string_free(s, TRUE);
}

static void fill_url_results(AnalyzerPage *page) {
    ParsedUrl *u = page->parsed;
    gtk_list_store_clear(page->param_store);
    if (!u) {
        set_text_view(page->components_view, "Enter a URL and click Analyze.");
        set_text_view(page->decoded_url_view, "");
        gtk_widget_set_visible(page->param_tree, FALSE);
        gtk_widget_set_visible(page->param_empty, TRUE);
        update_param_detail(page);
        return;
    }
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Scheme:      %s\n", u->scheme ? u->scheme : "(none)");
    g_string_append_printf(s, "Userinfo:    %s\n", u->userinfo && *u->userinfo ? u->userinfo : "(none)");
    g_string_append_printf(s, "Host:        %s\n", u->host ? u->host : "(none)");
    g_string_append_printf(s, "Port:        %s\n", u->port && *u->port ? u->port : "(default)");
    g_string_append_printf(s, "Path (raw):  %s\n", u->path && *u->path ? u->path : "/");
    g_string_append_printf(s, "Path (decoded): %s\n", u->decoded_path ? u->decoded_path : "");
    g_string_append_printf(s, "Query (raw): %s\n", u->query && *u->query ? u->query : "(none)");
    g_string_append_printf(s, "Query (decoded): %s\n", u->decoded_query && *u->decoded_query ? u->decoded_query : "(none)");
    g_string_append_printf(s, "Fragment (decoded): %s\n", u->decoded_fragment && *u->decoded_fragment ? u->decoded_fragment : "(none)");
    g_string_append_printf(s, "Parameters:  %u\n", u->params ? u->params->len : 0);
    if (u->decoded_nested_url)
        g_string_append_printf(s, "Nested URL decoded: %s\n", u->decoded_nested_url);
    set_text_view(page->components_view, s->str);
    g_string_free(s, TRUE);

    char *decoded = parsed_url_decoded_string(u);
    set_text_view(page->decoded_url_view, decoded);
    g_free(decoded);

    for (guint i = 0; u->params && i < u->params->len; i++) {
        QueryParam *qp = g_ptr_array_index(u->params, i);
        GString *notes = g_string_new(NULL);
        if (qp->name_changed) g_string_append(notes, "name-decoded ");
        if (qp->value_changed) g_string_append(notes, "value-decoded ");
        if (qp->value_nested_decoded) g_string_append(notes, "nested ");
        if (qp->value_base64_decoded) g_string_append(notes, "base64 ");
        if (qp->is_duplicate) g_string_append(notes, "duplicate ");
        if (qp->is_empty) g_string_append(notes, "empty ");
        if (!qp->has_equals) g_string_append(notes, "bare ");
        if (notes->len == 0) g_string_append(notes, "-");
        char *idx = g_strdup_printf("%u", i);
        GtkTreeIter iter;
        gtk_list_store_append(page->param_store, &iter);
        gtk_list_store_set(page->param_store, &iter,
                           0, qp->name_raw ? qp->name_raw : "",
                           1, qp->value_raw ? qp->value_raw : "",
                           2, qp->name_decoded ? qp->name_decoded : "",
                           3, qp->value_decoded ? qp->value_decoded : "",
                           4, qp->value_nested_decoded ? qp->value_nested_decoded : "",
                           5, qp->value_base64_decoded ? qp->value_base64_decoded : "",
                           6, validators_guess_type(qp->value_decoded),
                           7, notes->str, 8, idx, -1);
        g_free(idx);
        g_string_free(notes, TRUE);
    }
    gboolean has = u->params && u->params->len > 0;
    gtk_widget_set_visible(page->param_tree, has);
    gtk_widget_set_visible(page->param_empty, !has);
    if (has) {
        GtkTreePath *path = gtk_tree_path_new_first();
        gtk_tree_selection_select_path(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->param_tree)), path);
        gtk_tree_path_free(path);
    }
    update_param_detail(page);
}

static void analyze_url(AnalyzerPage *page) {
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    GError *err = NULL;
    char *scheme = NULL, *host = NULL;
    int port = 0;
    if (!url_validate_http(url, &scheme, &host, &port, &err)) {
        char *msg = g_strdup_printf("Invalid URL: %s", err ? err->message : "must start with http:// or https://");
        gtk_label_set_text(GTK_LABEL(page->url_status), msg);
        ui_add_class(page->url_status, "error-text");
        g_free(msg); g_clear_error(&err);
        g_free(url); g_free(scheme); g_free(host);
        if (page->parsed) { parsed_url_free(page->parsed); page->parsed = NULL; }
        fill_url_results(page);
        return;
    }
    if (page->parsed) parsed_url_free(page->parsed);
    int depth = page->app->config ? page->app->config->decode_depth : 3;
    page->parsed = url_parse_with_depth(url, depth);
    char *status = g_strdup_printf("Parsed %s:%d  ·  %u parameter%s  ·  decode depth %d", host, port > 0 ? port : (g_strcmp0(scheme, "https") == 0 ? 443 : 80),
                                   page->parsed->params ? page->parsed->params->len : 0,
                                   (page->parsed->params && page->parsed->params->len == 1) ? "" : "s", depth);
    gtk_label_set_text(GTK_LABEL(page->url_status), status);
    GtkStyleContext *sc = gtk_widget_get_style_context(page->url_status);
    gtk_style_context_remove_class(sc, "error-text");
    ui_add_class(page->url_status, "muted");
    g_free(status);
    fill_url_results(page);
    g_free(url); g_free(scheme); g_free(host);
}

static void on_analyze_url(GtkButton *button, gpointer user_data) {
    (void)button;
    analyze_url(user_data);
}

static void on_url_activate(GtkEntry *entry, gpointer user_data) {
    (void)entry;
    analyze_url(user_data);
}

static void on_url_changed(GtkEditable *editable, gpointer user_data) {
    (void)editable;
    AnalyzerPage *page = user_data;
    gtk_label_set_text(GTK_LABEL(page->url_status), "Press Enter or click Analyze to parse this URL.");
    ui_add_class(page->url_status, "muted");
}

static void on_clear_url(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    gtk_entry_set_text(GTK_ENTRY(page->url_entry), "");
    if (page->parsed) { parsed_url_free(page->parsed); page->parsed = NULL; }
    gtk_label_set_text(GTK_LABEL(page->url_status), "Enter a URL and click Analyze.");
    fill_url_results(page);
    set_text_view(page->response_view, "");
    gtk_label_set_text(GTK_LABEL(page->response_status), "No page fetched yet.");
    gtk_label_set_text(GTK_LABEL(page->response_meta), "");
}

static void on_target_combo_changed(GtkComboBox *combo, gpointer user_data) {
    AnalyzerPage *page = user_data;
    if (page->updating_targets) return;
    int idx = gtk_combo_box_get_active(combo);
    Project *proj = app_current_project(page->app);
    if (idx <= 0 || !proj || !proj->targets || (guint)(idx - 1) >= proj->targets->len) return;
    Target *t = g_ptr_array_index(proj->targets, idx - 1);
    gtk_entry_set_text(GTK_ENTRY(page->url_entry), t->url ? t->url : "");
    analyze_url(page);
}

static void refresh_analyzer_targets(AppState *app, gpointer user_data) {
    AnalyzerPage *page = user_data;
    page->updating_targets = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->target_combo));
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->target_combo), "Load URL from project target...");
    Project *proj = app_current_project(app);
    for (guint i = 0; proj && proj->targets && i < proj->targets->len; i++) {
        Target *t = g_ptr_array_index(proj->targets, i);
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->target_combo), t->url ? t->url : "");
    }
    gtk_combo_box_set_active(GTK_COMBO_BOX(page->target_combo), 0);
    page->updating_targets = FALSE;
}

/* ------------------------------------------------------------------------- */
/* Scoped fetch                                                              */
/* ------------------------------------------------------------------------- */

typedef struct {
    AnalyzerPage *page;
    guint generation;
} FetchCtx;

static void on_fetch_done(FetchResult *result, gpointer user_data) {
    FetchCtx *ctx = user_data;
    AnalyzerPage *page = ctx->page;
    if (ctx->generation == page->fetch_generation) {
        gtk_spinner_stop(GTK_SPINNER(page->fetch_spinner));
        gtk_widget_set_visible(page->fetch_spinner, FALSE);
        gtk_widget_set_sensitive(page->fetch_button, TRUE);
        if (result && result->success) {
            char *status = g_strdup_printf("HTTP %ld  ·  %" G_GSIZE_FORMAT " bytes  ·  final URL: %s", result->status_code, result->body_len,
                                           result->final_url ? result->final_url : "");
            gtk_label_set_text(GTK_LABEL(page->response_status), status);
            ui_add_class(page->response_status, "success-text");
            g_free(status);
            const char *body = result->body ? result->body : "";
            gsize show = result->body_len > 300000 ? 300000 : result->body_len;
            char *shown = g_strndup(body, show);
            set_text_view(page->response_view, shown);
            g_free(shown);
            char *meta = g_strdup_printf("Response headers:\n%s", result->response_headers ? result->response_headers : "(none)");
            gtk_label_set_text(GTK_LABEL(page->response_meta), meta);
            g_free(meta);
            if (result->body_len > show) {
                char *note = g_strdup_printf("Preview truncated to %" G_GSIZE_FORMAT " of %" G_GSIZE_FORMAT " bytes.", show, result->body_len);
                app_notify(page->app, "info", "%s", note);
                g_free(note);
            }
        } else {
            char *status = g_strdup_printf("Fetch failed: %s", result && result->error ? result->error : "unknown error");
            gtk_label_set_text(GTK_LABEL(page->response_status), status);
            ui_add_class(page->response_status, "error-text");
            g_free(status);
            set_text_view(page->response_view, "");
            gtk_label_set_text(GTK_LABEL(page->response_meta), "");
        }
    }
    g_free(ctx);
    if (result) fetch_result_free(result);
}

static void on_fetch_page(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    GError *err = NULL;
    if (!url_validate_http(url, NULL, NULL, NULL, &err)) {
        gtk_label_set_text(GTK_LABEL(page->response_status), err ? err->message : "Invalid URL");
        ui_add_class(page->response_status, "error-text");
        g_clear_error(&err);
        g_free(url);
        return;
    }
    err = NULL;
    if (!scope_validate_url(page->app->config->scope, url, &err)) {
        char *msg = g_strdup_printf("Scope Guard blocked the fetch: %s. Add the host to the allowlist (Authorize Host or Settings) first.",
                                    err ? err->message : "host not allowlisted");
        gtk_label_set_text(GTK_LABEL(page->response_status), msg);
        ui_add_class(page->response_status, "error-text");
        app_notify(page->app, "warning", "%s", msg);
        g_free(msg);
        g_clear_error(&err);
        g_free(url);
        return;
    }
    page->fetch_generation++;
    FetchCtx *ctx = g_new0(FetchCtx, 1);
    ctx->page = page;
    ctx->generation = page->fetch_generation;
    gtk_widget_set_visible(page->fetch_spinner, TRUE);
    gtk_spinner_start(GTK_SPINNER(page->fetch_spinner));
    gtk_widget_set_sensitive(page->fetch_button, FALSE);
    gtk_label_set_text(GTK_LABEL(page->response_status), "Fetching with Scope Guard validation (manual redirect checks, timeouts, 4 MB limit)...");
    ui_add_class(page->response_status, "muted");
    http_fetch_scoped_async(page->app->config->scope, url, on_fetch_done, ctx);
    g_free(url);
}

static void on_authorize_host(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    char *scheme = NULL, *host = NULL;
    GError *err = NULL;
    if (!url_validate_http(url, &scheme, &host, NULL, &err)) {
        gtk_label_set_text(GTK_LABEL(page->response_status), err ? err->message : "Enter a valid http(s) URL first.");
        g_clear_error(&err);
        g_free(url); g_free(scheme); g_free(host);
        return;
    }
    if (scope_manager_host_allowed(page->app->config->scope, host)) {
        app_notify(page->app, "info", "Host %s is already in the Scope Guard allowlist.", host);
    } else {
        char *msg = g_strdup_printf("Add host '%s' to the Scope Guard allowlist?\n\nOnly authorize hosts you own or have explicit written permission to test.", host);
        if (ui_confirm(page->app->window, "Authorize host", msg, "Authorize Host", FALSE)) {
            err = NULL;
            if (app_authorize_url_host(page->app, url, &err)) {
                app_notify(page->app, "success", "Host %s added to the Scope Guard allowlist.", host);
                app_emit(page->app, APP_EVENT_DATA);
            } else {
                ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not authorize host", err ? err->message : "Unknown error");
                g_clear_error(&err);
            }
        }
        g_free(msg);
    }
    g_free(url); g_free(scheme); g_free(host);
}

static void on_extract_url_params(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    if (!page->parsed) analyze_url(page);
    if (!page->parsed) return;
    GPtrArray *out = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    for (guint i = 0; page->parsed->params && i < page->parsed->params->len; i++) {
        QueryParam *qp = g_ptr_array_index(page->parsed->params, i);
        const char *name = qp->name_decoded && *qp->name_decoded ? qp->name_decoded : qp->name_raw;
        if (!name || !*name) continue;
        const char *value = qp->value_decoded ? qp->value_decoded : "";
        g_ptr_array_add(out, discovered_param_new(name, value, "GET", "URL query", TRUE, FALSE));
    }
    if (out->len == 0) {
        g_ptr_array_free(out, TRUE);
        app_notify(page->app, "warning", "No query parameters were found in this URL.");
        return;
    }
    guint n = out->len;
    app_params_replace(page->app, out);
    app_notify(page->app, "success", "Extracted %u parameter%s into Parameter Discovery.", n, n == 1 ? "" : "s");
    app_navigate(page->app, PAGE_PARAMETERS);
}

static void on_open_toolkit(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    GtkWidget *dialog = encoding_toolkit_dialog_new(GTK_WINDOW(page->app->window));
    gtk_widget_show_all(dialog);
}

static void on_copy_decoded_url(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    char *text = ui_text_view_get_text(page->decoded_url_view);
    if (!*text) {
        g_free(text);
        app_notify(page->app, "warning", "Analyze a URL first.");
        return;
    }
    ui_copy_text(page->app->window, text);
    app_notify(page->app, "info", "Decoded URL copied to clipboard.");
    g_free(text);
}

static void on_param_selection_changed(GtkTreeSelection *sel, gpointer user_data) {
    (void)sel;
    update_param_detail(user_data);
}

/* ------------------------------------------------------------------------- */
/* Raw request analysis                                                      */
/* ------------------------------------------------------------------------- */

static gboolean analyze_raw(AnalyzerPage *page, gboolean from_user) {
    char *text = ui_text_view_get_text(page->raw_view);
    char *trimmed = g_strstrip(g_strdup(text));
    if (!*trimmed) {
        gtk_label_set_text(GTK_LABEL(page->raw_error), "Paste a raw HTTP request or an http(s) URL first.");
        g_free(trimmed); g_free(text);
        return FALSE;
    }
    GError *err = NULL;
    HttpRequest *req = NULL;
    if (request_is_probably_raw(trimmed)) {
        req = request_parse(text, &err);
    } else if (g_ascii_strncasecmp(trimmed, "http://", 7) == 0 || g_ascii_strncasecmp(trimmed, "https://", 8) == 0) {
        if (!url_validate_http(trimmed, NULL, NULL, NULL, &err)) req = NULL;
        else req = request_from_url(trimmed);
    } else {
        g_set_error(&err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "Text is neither an HTTP request (METHOD /path HTTP/1.1) nor an http(s) URL.");
    }
    if (!req) {
        char *msg = g_strdup_printf("Could not parse request: %s", err ? err->message : "unknown format");
        gtk_label_set_text(GTK_LABEL(page->raw_error), msg);
        g_free(msg);
        g_clear_error(&err);
        g_free(trimmed); g_free(text);
        return FALSE;
    }
    g_clear_error(&err);
    if (page->raw_req) http_request_free(page->raw_req);
    page->raw_req = req;
    if (from_user && !page->app->analyzer_original) page->app->analyzer_original = g_strdup(text);
    g_free(page->app->analyzer_base_request);
    page->app->analyzer_base_request = request_parse(request_rebuild(req), NULL);
    gtk_label_set_text(GTK_LABEL(page->raw_error), "");

    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Method:       %s\n", req->method ? req->method : "");
    g_string_append_printf(s, "Target:       %s\n", req->target ? req->target : "");
    g_string_append_printf(s, "Version:      %s\n", req->version ? req->version : "");
    g_string_append_printf(s, "Host header:  %s\n", req->host ? req->host : "(none)");
    g_string_append_printf(s, "Absolute URL: %s\n", req->absolute_url ? req->absolute_url : "(could not resolve)");
    g_string_append_printf(s, "Headers:      %u\n", req->headers ? req->headers->len : 0);
    if (req->body && *req->body) g_string_append_printf(s, "Body:         %" G_GSIZE_FORMAT " bytes\n", strlen(req->body));
    else g_string_append(s, "Body:         (none)\n");
    if (req->url) {
        g_string_append_printf(s, "Query params: %u\n", req->url->params ? req->url->params->len : 0);
        char *decoded = parsed_url_decoded_string(req->url);
        g_string_append_printf(s, "Decoded URL:  %s\n", decoded ? decoded : "");
        g_free(decoded);
    }
    set_text_view(page->raw_summary, s->str);
    g_string_free(s, TRUE);

    char *rebuilt = request_rebuild(req);
    set_text_view(page->raw_rebuilt, rebuilt);
    g_free(rebuilt);
    ui_apply_syntax_highlight(gtk_text_view_get_buffer(GTK_TEXT_VIEW(page->raw_view)));
    g_free(trimmed);
    g_free(text);
    return TRUE;
}

static void on_analyze_raw(GtkButton *button, gpointer user_data) {
    (void)button;
    analyze_raw(user_data, TRUE);
}

static void on_rebuild_raw(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    if (analyze_raw(page, FALSE) && page->raw_req) {
        char *rebuilt = request_rebuild(page->raw_req);
        set_text_view(page->raw_view, rebuilt);
        g_free(rebuilt);
        app_notify(page->app, "info", "Request normalized into the editor.");
    }
}

static void on_load_url_as_request(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    GError *err = NULL;
    if (!url_validate_http(url, NULL, NULL, NULL, &err)) {
        gtk_label_set_text(GTK_LABEL(page->raw_error), err ? err->message : "Enter a valid URL in the URL Analyzer tab first.");
        g_clear_error(&err);
        g_free(url);
        return;
    }
    HttpRequest *req = request_from_url(url);
    if (!req) {
        gtk_label_set_text(GTK_LABEL(page->raw_error), "Could not build a request from that URL.");
        g_free(url);
        return;
    }
    char *rebuilt = request_rebuild(req);
    http_request_free(req);
    set_text_view(page->raw_view, rebuilt);
    g_free(rebuilt);
    g_free(url);
    gtk_notebook_set_current_page(GTK_NOTEBOOK(page->notebook), 1);
    analyze_raw(page, FALSE);
}

static void on_highlight_raw(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    ui_apply_syntax_highlight(gtk_text_view_get_buffer(GTK_TEXT_VIEW(page->raw_view)));
}

static void on_clear_raw(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    set_text_view(page->raw_view, "");
    set_text_view(page->raw_summary, "Paste a request above and click Analyze Request.");
    set_text_view(page->raw_rebuilt, "");
    gtk_label_set_text(GTK_LABEL(page->raw_error), "");
    if (page->raw_req) { http_request_free(page->raw_req); page->raw_req = NULL; }
}

static void on_set_baseline(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    char *text = ui_text_view_get_text(page->raw_view);
    g_free(page->app->analyzer_original);
    page->app->analyzer_original = g_strdup(text);
    g_free(text);
    app_notify(page->app, "info", "Current editor content saved as the diff baseline.");
}

static void on_show_diff(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    if (!page->app->analyzer_original) {
        app_notify(page->app, "warning", "No baseline yet. Click 'Set Baseline' first, then edit the request and compare.");
        return;
    }
    char *current = ui_text_view_get_text(page->raw_view);
    request_analyzer_show_diff(GTK_WINDOW(page->app->window), page->app->analyzer_original, current);
    g_free(current);
}

static void on_extract_raw_params(GtkButton *button, gpointer user_data) {
    (void)button;
    AnalyzerPage *page = user_data;
    if (!page->raw_req || !analyze_raw(page, FALSE)) return;
    GPtrArray *out = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    request_extract_parameters(page->raw_req, out, NULL);
    if (out->len == 0) {
        g_ptr_array_free(out, TRUE);
        app_notify(page->app, "warning", "No parameters were found in this request (check query string, body and cookies).");
        return;
    }
    guint n = out->len;
    app_params_replace(page->app, out);
    app_notify(page->app, "success", "Extracted %u parameter%s into Parameter Discovery.", n, n == 1 ? "" : "s");
    app_navigate(page->app, PAGE_PARAMETERS);
}

/* ------------------------------------------------------------------------- */
/* Cross-page entry                                                          */
/* ------------------------------------------------------------------------- */

void request_analyzer_load_text(AppState *app, const char *text) {
    if (!app || !app->pages[PAGE_ANALYZER]) return;
    AnalyzerPage *page = g_object_get_data(G_OBJECT(app->pages[PAGE_ANALYZER]), "analyzer-page");
    if (!page) return;
    set_text_view(page->raw_view, text ? text : "");
    g_free(app->analyzer_original);
    app->analyzer_original = g_strdup(text ? text : "");
    if (page->raw_req) { http_request_free(page->raw_req); page->raw_req = NULL; }
    gtk_notebook_set_current_page(GTK_NOTEBOOK(page->notebook), 1);
    analyze_raw(page, FALSE);
    app_navigate(app, PAGE_ANALYZER);
}

/* ------------------------------------------------------------------------- */
/* Page construction                                                         */
/* ------------------------------------------------------------------------- */

static GtkWidget *build_url_tab(AnalyzerPage *page) {
    GtkWidget *tab = ui_vbox(10);
    ui_set_margins(tab, 12, 12, 12, 12);
    GtkWidget *top = ui_vbox(8);

    GtkWidget *row1 = ui_hbox(8);
    page->url_entry = ui_entry("https://example.test/products.php?id=1&next=%252Faccount", "");
    g_signal_connect(page->url_entry, "activate", G_CALLBACK(on_url_activate), page);
    g_signal_connect(page->url_entry, "changed", G_CALLBACK(on_url_changed), page);
    gtk_box_pack_start(GTK_BOX(row1), page->url_entry, TRUE, TRUE, 0);
    GtkWidget *analyze_btn = ui_primary_button("Analyze", "system-search-symbolic");
    g_signal_connect(analyze_btn, "clicked", G_CALLBACK(on_analyze_url), page);
    gtk_box_pack_start(GTK_BOX(row1), analyze_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_button("Clear", "edit-clear-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_url), page);
    gtk_box_pack_start(GTK_BOX(row1), clear_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), row1, FALSE, FALSE, 0);

    GtkWidget *row2 = ui_hbox(8);
    page->target_combo = gtk_combo_box_text_new();
    gtk_widget_set_size_request(page->target_combo, 280, -1);
    g_signal_connect(page->target_combo, "changed", G_CALLBACK(on_target_combo_changed), page);
    gtk_box_pack_start(GTK_BOX(row2), page->target_combo, FALSE, FALSE, 0);
    GtkWidget *fetch_btn = ui_button("Fetch Page", "folder-download-symbolic");
    gtk_widget_set_tooltip_text(fetch_btn, "Fetch the URL through the Scope Guard: allowlist check, DNS resolution checks, manual redirect validation, timeouts and a 4 MB cap.");
    g_signal_connect(fetch_btn, "clicked", G_CALLBACK(on_fetch_page), page);
    page->fetch_button = fetch_btn;
    gtk_box_pack_start(GTK_BOX(row2), fetch_btn, FALSE, FALSE, 0);
    page->fetch_spinner = gtk_spinner_new();
    gtk_widget_set_no_show_all(page->fetch_spinner, TRUE);
    gtk_widget_set_visible(page->fetch_spinner, FALSE);
    gtk_box_pack_start(GTK_BOX(row2), page->fetch_spinner, FALSE, FALSE, 0);
    GtkWidget *auth_btn = ui_button("Authorize Host...", "security-medium-symbolic");
    g_signal_connect(auth_btn, "clicked", G_CALLBACK(on_authorize_host), page);
    gtk_box_pack_start(GTK_BOX(row2), auth_btn, FALSE, FALSE, 0);
    GtkWidget *tk_btn = ui_button("Encoding Toolkit", "accessories-text-editor-symbolic");
    g_signal_connect(tk_btn, "clicked", G_CALLBACK(on_open_toolkit), page);
    gtk_box_pack_start(GTK_BOX(row2), tk_btn, FALSE, FALSE, 0);
    GtkWidget *extract_btn = ui_primary_button("Extract to Parameters", "list-add-symbolic");
    g_signal_connect(extract_btn, "clicked", G_CALLBACK(on_extract_url_params), page);
    gtk_box_pack_end(GTK_BOX(row2), extract_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), row2, FALSE, FALSE, 0);

    page->url_status = ui_label("Enter a URL and click Analyze.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->url_status), TRUE);
    gtk_box_pack_start(GTK_BOX(top), page->url_status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab), ui_card("URL input", top), FALSE, FALSE, 0);

    /* Components + decoded URL */
    GtkWidget *comp_box = ui_vbox(8);
    page->components_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->components_view, -1, 230);
    gtk_box_pack_start(GTK_BOX(comp_box), ui_scrolled(page->components_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    GtkWidget *decoded_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(decoded_row), ui_label("Fully decoded URL", "field-label"), FALSE, FALSE, 0);
    GtkWidget *copy_btn = ui_button("Copy Decoded URL", "edit-copy-symbolic");
    g_signal_connect(copy_btn, "clicked", G_CALLBACK(on_copy_decoded_url), page);
    gtk_box_pack_end(GTK_BOX(decoded_row), copy_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(comp_box), decoded_row, FALSE, FALSE, 0);
    page->decoded_url_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->decoded_url_view, -1, 48);
    gtk_box_pack_start(GTK_BOX(comp_box), ui_scrolled(page->decoded_url_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab), ui_card("Parsed components", comp_box), FALSE, FALSE, 0);

    /* Parameter table */
    GtkWidget *param_box = ui_vbox(8);
    page->param_store = gtk_list_store_new(9, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                           G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->param_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->param_store));
    g_object_unref(page->param_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->param_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *cols[8] = { "Name (raw)", "Value (raw)", "Name (decoded)", "Value (decoded)", "Nested decoded", "Base64 decoded", "Type", "Flags" };
    for (int i = 0; i < 8; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(cols[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, 100);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->param_tree), c);
    }
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->param_tree)), "changed", G_CALLBACK(on_param_selection_changed), page);
    GtkWidget *param_scroll = ui_tree_scrolled(page->param_tree);
    gtk_widget_set_size_request(param_scroll, -1, 150);
    gtk_box_pack_start(GTK_BOX(param_box), param_scroll, FALSE, FALSE, 0);
    page->param_empty = ui_muted("No query parameters in this URL.");
    gtk_box_pack_start(GTK_BOX(param_box), page->param_empty, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(param_box), ui_label("Selected parameter detail", "field-label"), FALSE, FALSE, 4);
    page->param_detail = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->param_detail, -1, 150);
    gtk_box_pack_start(GTK_BOX(param_box), ui_scrolled(page->param_detail, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab), ui_card("Query parameters", param_box), FALSE, FALSE, 0);

    /* Fetched response */
    GtkWidget *resp_box = ui_vbox(6);
    page->response_status = ui_label("No page fetched yet.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->response_status), TRUE);
    gtk_box_pack_start(GTK_BOX(resp_box), page->response_status, FALSE, FALSE, 0);
    page->response_meta = ui_label("", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(page->response_meta), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->response_meta), 100);
    gtk_label_set_selectable(GTK_LABEL(page->response_meta), TRUE);
    gtk_box_pack_start(GTK_BOX(resp_box), page->response_meta, FALSE, FALSE, 0);
    page->response_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->response_view, -1, 170);
    gtk_box_pack_start(GTK_BOX(resp_box), ui_scrolled(page->response_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab), ui_card("Fetched response (Scoped HTTP client)", resp_box), FALSE, FALSE, 0);

    GtkWidget *scroll = ui_scrolled(tab, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    return scroll;
}

static GtkWidget *build_raw_tab(AnalyzerPage *page) {
    GtkWidget *tab = ui_vbox(10);
    ui_set_margins(tab, 12, 12, 12, 12);

    GtkWidget *buttons = ui_hbox(8);
    GtkWidget *analyze_btn = ui_primary_button("Analyze Request", "system-search-symbolic");
    g_signal_connect(analyze_btn, "clicked", G_CALLBACK(on_analyze_raw), page);
    gtk_box_pack_start(GTK_BOX(buttons), analyze_btn, FALSE, FALSE, 0);
    GtkWidget *extract_btn = ui_button("Extract to Parameters", "list-add-symbolic");
    g_signal_connect(extract_btn, "clicked", G_CALLBACK(on_extract_raw_params), page);
    gtk_box_pack_start(GTK_BOX(buttons), extract_btn, FALSE, FALSE, 0);
    GtkWidget *rebuild_btn = ui_button("Normalize", "view-refresh-symbolic");
    g_signal_connect(rebuild_btn, "clicked", G_CALLBACK(on_rebuild_raw), page);
    gtk_box_pack_start(GTK_BOX(buttons), rebuild_btn, FALSE, FALSE, 0);
    GtkWidget *from_url_btn = ui_button("From URL", "insert-link-symbolic");
    g_signal_connect(from_url_btn, "clicked", G_CALLBACK(on_load_url_as_request), page);
    gtk_box_pack_start(GTK_BOX(buttons), from_url_btn, FALSE, FALSE, 0);
    GtkWidget *highlight_btn = ui_button("Highlight", "applications-graphics-symbolic");
    g_signal_connect(highlight_btn, "clicked", G_CALLBACK(on_highlight_raw), page);
    gtk_box_pack_start(GTK_BOX(buttons), highlight_btn, FALSE, FALSE, 0);
    GtkWidget *baseline_btn = ui_button("Set Baseline", "document-save-symbolic");
    g_signal_connect(baseline_btn, "clicked", G_CALLBACK(on_set_baseline), page);
    gtk_box_pack_start(GTK_BOX(buttons), baseline_btn, FALSE, FALSE, 0);
    GtkWidget *diff_btn = ui_button("Diff vs Baseline", "edit-find-symbolic");
    g_signal_connect(diff_btn, "clicked", G_CALLBACK(on_show_diff), page);
    gtk_box_pack_start(GTK_BOX(buttons), diff_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_button("Clear", "edit-clear-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_raw), page);
    gtk_box_pack_end(GTK_BOX(buttons), clear_btn, FALSE, FALSE, 0);

    GtkWidget *input_card = ui_vbox(8);
    GtkWidget *hint = ui_muted("Paste a raw HTTP request (request line, headers, blank line, body) or an http(s) URL. The editor applies request syntax highlighting; nothing is sent over the network from this tab.");
    gtk_box_pack_start(GTK_BOX(input_card), hint, FALSE, FALSE, 0);
    page->raw_view = ui_text_view(TRUE, TRUE);
    gtk_widget_set_size_request(page->raw_view, -1, 240);
    gtk_box_pack_start(GTK_BOX(input_card), ui_scrolled(page->raw_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    page->raw_error = ui_label("", "error-text");
    gtk_label_set_line_wrap(GTK_LABEL(page->raw_error), TRUE);
    gtk_box_pack_start(GTK_BOX(input_card), page->raw_error, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab), ui_card("Request editor", input_card), TRUE, TRUE, 0);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_column_spacing(GTK_GRID(grid), 10);
    gtk_grid_set_column_homogeneous(GTK_GRID(grid), TRUE);

    GtkWidget *summary_box = ui_vbox(6);
    page->raw_summary = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->raw_summary, -1, 190);
    set_text_view(page->raw_summary, "Paste a request above and click Analyze Request.");
    gtk_box_pack_start(GTK_BOX(summary_box), ui_scrolled(page->raw_summary, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    GtkWidget *summary_card = ui_card("Parsed request", summary_box);
    gtk_grid_attach(GTK_GRID(grid), summary_card, 0, 0, 1, 1);

    GtkWidget *rebuilt_box = ui_vbox(6);
    page->raw_rebuilt = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->raw_rebuilt, -1, 190);
    gtk_box_pack_start(GTK_BOX(rebuilt_box), ui_scrolled(page->raw_rebuilt, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    GtkWidget *rebuilt_card = ui_card("Normalized request", rebuilt_box);
    gtk_grid_attach(GTK_GRID(grid), rebuilt_card, 1, 0, 1, 1);
    gtk_box_pack_start(GTK_BOX(tab), grid, FALSE, FALSE, 0);

    return ui_scrolled(tab, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
}

GtkWidget *request_analyzer_page_new(AppState *app) {
    AnalyzerPage *page = g_new0(AnalyzerPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    g_object_set_data(G_OBJECT(outer), "analyzer-page", page);

    GtkWidget *header_wrap = ui_vbox(0);
    ui_set_margins(header_wrap, 18, 20, 4, 20);
    gtk_box_pack_start(GTK_BOX(header_wrap), ui_page_header("URL & Request Analyzer",
        "Inspect URL components, decoded and nested parameters, and raw HTTP requests. Extraction feeds Parameter Discovery."), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(outer), header_wrap, FALSE, FALSE, 0);

    page->notebook = ui_notebook();
    GtkWidget *url_tab = build_url_tab(page);
    GtkWidget *raw_tab = build_raw_tab(page);
    ui_notebook_append(page->notebook, url_tab, "URL Analyzer");
    ui_notebook_append(page->notebook, raw_tab, "Raw HTTP Request");
    gtk_box_pack_start(GTK_BOX(outer), page->notebook, TRUE, TRUE, 0);

    set_text_view(page->components_view, "Enter a URL and click Analyze.");
    set_text_view(page->param_detail, "Select a parameter to inspect its raw, decoded and nested forms.");
    set_text_view(page->raw_summary, "Paste a request above and click Analyze Request.");
    fill_url_results(page);

    app_on(app, APP_EVENT_DATA, refresh_analyzer_targets, page);
    refresh_analyzer_targets(app, page);
    return outer;
}
