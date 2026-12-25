#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    AppState *app;
    GtkWidget *url_entry;
    GtkWidget *fetch_button;
    GtkWidget *spinner;
    GtkWidget *status;
    GtkWidget *forms_combo;
    gboolean updating_combo;
    GtkWidget *form_meta;
    GtkWidget *field_tree;
    GtkListStore *field_store;
    GtkWidget *field_empty;
    GtkWidget *response_view;
    GPtrArray *forms; /* FormInfo* */
    guint generation;
    int current_form;
} FormPage;

static FormInfo *current_form(FormPage *page) {
    if (!page->forms || page->current_form < 0 || (guint)page->current_form >= page->forms->len) return NULL;
    return g_ptr_array_index(page->forms, page->current_form);
}

static void set_status(FormPage *page, const char *text, const char *css) {
    gtk_label_set_text(GTK_LABEL(page->status), text ? text : "");
    GtkStyleContext *sc = gtk_widget_get_style_context(page->status);
    gtk_style_context_remove_class(sc, "error-text");
    gtk_style_context_remove_class(sc, "muted");
    gtk_style_context_remove_class(sc, "success-text");
    gtk_style_context_add_class(sc, css ? css : "muted");
}

static void populate_fields(FormPage *page) {
    gtk_list_store_clear(page->field_store);
    FormInfo *form = current_form(page);
    if (!form) {
        gtk_label_set_text(GTK_LABEL(page->form_meta), "No form selected.");
        gtk_widget_set_visible(page->field_tree, FALSE);
        gtk_widget_set_visible(page->field_empty, TRUE);
        return;
    }
    char *meta = g_strdup_printf("Method: %s  ·  Action: %s  ·  Resolved: %s  ·  ID: %s  ·  Name: %s  ·  %u field%s",
                                 form->method ? form->method : "GET",
                                 form->action && *form->action ? form->action : "(empty)",
                                 form->action_resolved ? form->action_resolved : "(unresolved)",
                                 form->id && *form->id ? form->id : "-",
                                 form->name && *form->name ? form->name : "-",
                                 form->fields ? form->fields->len : 0,
                                 (form->fields && form->fields->len == 1) ? "" : "s");
    gtk_label_set_text(GTK_LABEL(page->form_meta), meta);
    g_free(meta);
    for (guint i = 0; form->fields && i < form->fields->len; i++) {
        FormField *f = g_ptr_array_index(form->fields, i);
        GString *opts = g_string_new(NULL);
        for (guint k = 0; f->options && k < f->options->len; k++) {
            if (k > 0) g_string_append(opts, ", ");
            g_string_append(opts, (char *)g_ptr_array_index(f->options, k));
        }
        char *idx = g_strdup_printf("%u", i);
        GtkTreeIter iter;
        gtk_list_store_append(page->field_store, &iter);
        gtk_list_store_set(page->field_store, &iter,
                           0, f->eligible && f->selected,
                           1, f->name ? f->name : "",
                           2, f->type ? f->type : "",
                           3, f->value ? f->value : "",
                           4, f->eligible,
                           5, f->required ? "yes" : "",
                           6, f->disabled ? "disabled" : "",
                           7, opts->str, 8, idx, -1);
        g_string_free(opts, TRUE);
        g_free(idx);
    }
    gboolean has = form->fields && form->fields->len > 0;
    gtk_widget_set_visible(page->field_tree, has);
    gtk_widget_set_visible(page->field_empty, !has);
}

static void on_form_changed(GtkComboBox *combo, gpointer user_data) {
    FormPage *page = user_data;
    if (page->updating_combo) return;
    page->current_form = gtk_combo_box_get_active(combo);
    populate_fields(page);
}

static void install_forms(FormPage *page, GPtrArray *forms) {
    if (page->forms) form_infos_free(page->forms);
    page->forms = forms;
    page->current_form = -1;
    page->updating_combo = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->forms_combo));
    for (guint i = 0; forms && i < forms->len; i++) {
        FormInfo *f = g_ptr_array_index(forms, i);
        char *label = g_strdup_printf("Form %u  ·  %s %s%s%s", i + 1, f->method ? f->method : "GET",
                                      f->action_resolved ? f->action_resolved : (f->action && *f->action ? f->action : "(current page)"),
                                      (f->id && *f->id) ? "  #" : "", (f->id && *f->id) ? f->id : "");
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->forms_combo), label);
        g_free(label);
    }
    if (forms && forms->len > 0) {
        page->current_form = 0;
        gtk_combo_box_set_active(GTK_COMBO_BOX(page->forms_combo), 0);
    }
    page->updating_combo = FALSE;
    populate_fields(page);
}

typedef struct {
    FormPage *page;
    guint generation;
} FormFetchCtx;

static void on_forms_fetched(FetchResult *result, gpointer user_data) {
    FormFetchCtx *ctx = user_data;
    FormPage *page = ctx->page;
    if (ctx->generation == page->generation) {
        gtk_spinner_stop(GTK_SPINNER(page->spinner));
        gtk_widget_set_visible(page->spinner, FALSE);
        gtk_widget_set_sensitive(page->fetch_button, TRUE);
        if (result && result->success) {
            GError *err = NULL;
            GPtrArray *forms = html_parse_forms(result->body ? result->body : "", result->final_url ? result->final_url : "", &err);
            if (err) {
                sqlhelm_log("WARNING", "HTML parse warning: %s", err->message);
                g_clear_error(&err);
            }
            guint count = forms ? forms->len : 0;
            char *msg = g_strdup_printf("Fetched HTTP %ld  ·  %" G_GSIZE_FORMAT " bytes  ·  %u form%s discovered  ·  %s",
                                        result->status_code, result->body_len, count, count == 1 ? "" : "s",
                                        result->final_url ? result->final_url : "");
            set_status(page, msg, count > 0 ? "success-text" : "muted");
            g_free(msg);
            install_forms(page, forms);
            const char *body = result->body ? result->body : "";
            gsize show = result->body_len > 250000 ? 250000 : result->body_len;
            char *preview = g_strndup(body, show);
            ui_text_view_set_text(page->response_view, preview);
            g_free(preview);
        } else {
            char *msg = g_strdup_printf("Fetch failed: %s", result && result->error ? result->error : "unknown error");
            set_status(page, msg, "error-text");
            g_free(msg);
        }
    }
    g_free(ctx);
    if (result) fetch_result_free(result);
}

static void on_fetch_forms(GtkButton *button, gpointer user_data) {
    (void)button;
    FormPage *page = user_data;
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    GError *err = NULL;
    if (!url_validate_http(url, NULL, NULL, NULL, &err)) {
        set_status(page, err ? err->message : "Enter a valid http(s) URL first.", "error-text");
        g_clear_error(&err);
        g_free(url);
        return;
    }
    err = NULL;
    if (!scope_validate_url(page->app->config->scope, url, &err)) {
        char *msg = g_strdup_printf("Scope Guard blocked this fetch: %s. Authorize the host first.", err ? err->message : "host not allowlisted");
        set_status(page, msg, "error-text");
        app_notify(page->app, "warning", "%s", msg);
        g_free(msg);
        g_clear_error(&err);
        g_free(url);
        return;
    }
    page->generation++;
    FormFetchCtx *ctx = g_new0(FormFetchCtx, 1);
    ctx->page = page;
    ctx->generation = page->generation;
    gtk_widget_set_visible(page->spinner, TRUE);
    gtk_spinner_start(GTK_SPINNER(page->spinner));
    gtk_widget_set_sensitive(page->fetch_button, FALSE);
    set_status(page, "Fetching page through the Scope Guard...", "muted");
    http_fetch_scoped_async(page->app->config->scope, url, on_forms_fetched, ctx);
    g_free(url);
}

static void on_authorize(GtkButton *button, gpointer user_data) {
    (void)button;
    FormPage *page = user_data;
    char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->url_entry))));
    char *scheme = NULL, *host = NULL;
    GError *err = NULL;
    if (!url_validate_http(url, &scheme, &host, NULL, &err)) {
        set_status(page, err ? err->message : "Enter a valid http(s) URL first.", "error-text");
        g_clear_error(&err);
        g_free(url); g_free(scheme); g_free(host);
        return;
    }
    if (scope_manager_host_allowed(page->app->config->scope, host)) {
        app_notify(page->app, "info", "Host %s is already allowlisted.", host);
    } else {
        char *msg = g_strdup_printf("Add host '%s' to the Scope Guard allowlist?\n\nOnly authorize systems you own or have explicit written permission to test.", host);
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

static void on_field_toggled(GtkCellRendererToggle *renderer, gchar *path_str, gpointer user_data) {
    (void)renderer;
    FormPage *page = user_data;
    FormInfo *form = current_form(page);
    if (!form) return;
    GtkTreePath *path = gtk_tree_path_new_from_string(path_str);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter(GTK_TREE_MODEL(page->field_store), &iter, path)) {
        char *idx_str = NULL;
        gtk_tree_model_get(GTK_TREE_MODEL(page->field_store), &iter, 8, &idx_str, -1);
        int idx = idx_str ? atoi(idx_str) : -1;
        g_free(idx_str);
        if (idx >= 0 && (guint)idx < form->fields->len) {
            FormField *f = g_ptr_array_index(form->fields, idx);
            if (!f->eligible) {
                gtk_tree_path_free(path);
                app_notify(page->app, "warning", "Field '%s' is disabled or unnamed and cannot be selected.", f->name ? f->name : "");
                return;
            }
            f->selected = !f->selected;
            gtk_list_store_set(page->field_store, &iter, 0, f->selected, -1);
        }
    }
    gtk_tree_path_free(path);
}

static GPtrArray *selected_form_fields(FormInfo *form, guint *count_out) {
    GPtrArray *selected = g_ptr_array_new();
    for (guint i = 0; form && form->fields && i < form->fields->len; i++) {
        FormField *f = g_ptr_array_index(form->fields, i);
        if (f->eligible && f->selected) g_ptr_array_add(selected, f);
    }
    if (count_out) *count_out = selected->len;
    return selected;
}

static void on_extract_fields(GtkButton *button, gpointer user_data) {
    (void)button;
    FormPage *page = user_data;
    FormInfo *form = current_form(page);
    if (!form) {
        app_notify(page->app, "warning", "Fetch a page with forms first.");
        return;
    }
    guint count = 0;
    GPtrArray *fields = selected_form_fields(form, &count);
    if (count == 0) {
        g_ptr_array_free(fields, TRUE);
        app_notify(page->app, "warning", "No eligible form fields are selected.");
        return;
    }
    gboolean is_post = form->method && g_ascii_strcasecmp(form->method, "POST") == 0;
    GPtrArray *out = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    char *source = g_strdup_printf("HTML form %s %s", is_post ? "POST" : "GET", form->action_resolved ? form->action_resolved : "");
    for (guint i = 0; i < fields->len; i++) {
        FormField *f = g_ptr_array_index(fields, i);
        g_ptr_array_add(out, discovered_param_new(f->name, f->value ? f->value : "", is_post ? "POST" : "GET", source, TRUE, FALSE));
    }
    g_free(source);
    g_ptr_array_free(fields, TRUE);
    app_params_replace(page->app, out);
    app_notify(page->app, "success", "Extracted %u form field%s into Parameter Discovery.", count, count == 1 ? "" : "s");
    app_navigate(page->app, PAGE_PARAMETERS);
}

static void on_use_form_in_scan(GtkButton *button, gpointer user_data) {
    (void)button;
    FormPage *page = user_data;
    FormInfo *form = current_form(page);
    if (!form) {
        app_notify(page->app, "warning", "Fetch a page with forms first.");
        return;
    }
    const char *action = form->action_resolved && *form->action_resolved ? form->action_resolved : NULL;
    if (!action) {
        app_notify(page->app, "error", "The selected form has no resolvable action URL.");
        return;
    }
    GError *err = NULL;
    if (!url_validate_http(action, NULL, NULL, NULL, &err)) {
        char *msg = g_strdup_printf("Form action is not an http(s) URL: %s", err ? err->message : action);
        app_notify(page->app, "error", "%s", msg);
        g_free(msg);
        g_clear_error(&err);
        return;
    }
    err = NULL;
    if (!app_target_url_in_scope(page->app, action, &err)) {
        char *msg = g_strdup_printf("Scope Guard has not allowlisted this form's action host: %s\n\nAuthorize it now?", err ? err->message : "");
        gboolean ok = ui_confirm(page->app->window, "Authorize form action host", msg, "Authorize Host", FALSE);
        g_free(msg);
        g_clear_error(&err);
        if (!ok) return;
        err = NULL;
        if (!app_authorize_url_host(page->app, action, &err)) {
            ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not authorize host", err ? err->message : "Unknown error");
            g_clear_error(&err);
            return;
        }
    }
    guint count = 0;
    GPtrArray *fields = selected_form_fields(form, &count);
    gboolean is_post = form->method && g_ascii_strcasecmp(form->method, "POST") == 0;
    GString *pairs = g_string_new(NULL);
    for (guint i = 0; i < fields->len; i++) {
        FormField *f = g_ptr_array_index(fields, i);
        if (pairs->len) g_string_append_c(pairs, '&');
        char *en = encoding_url_encode(f->name ? f->name : "", TRUE);
        char *ev = encoding_url_encode(f->value ? f->value : "", TRUE);
        g_string_append_printf(pairs, "%s=%s", en, ev);
        g_free(en);
        g_free(ev);
    }
    g_ptr_array_free(fields, TRUE);

    FlagStore *fs = page->app->flags;
    if (is_post) {
        flag_set_value(fs, "url", action);
        flag_set_value(fs, "method", "POST");
        if (pairs->len) flag_set_value(fs, "data", pairs->str);
        else flag_disable(fs, "data");
    } else {
        char *full = NULL;
        if (pairs->len) {
            full = g_strdup_printf("%s%s%s", action, strchr(action, '?') ? "&" : "?", pairs->str);
        } else full = g_strdup(action);
        flag_set_value(fs, "url", full);
        g_free(full);
        flag_disable(fs, "data");
        flag_disable(fs, "method");
    }
    g_string_free(pairs, TRUE);
    app_emit(page->app, APP_EVENT_CONFIG);
    app_notify(page->app, "success", "Form loaded into Scan Configuration (%s, %u field%s).", is_post ? "POST" : "GET", count, count == 1 ? "" : "s");
    app_navigate(page->app, PAGE_SCAN_CONFIG);
}

static void on_copy_action(GtkButton *button, gpointer user_data) {
    (void)button;
    FormPage *page = user_data;
    FormInfo *form = current_form(page);
    if (!form || !form->action_resolved) {
        app_notify(page->app, "warning", "No form action to copy.");
        return;
    }
    ui_copy_text(page->app->window, form->action_resolved);
    app_notify(page->app, "info", "Form action URL copied to clipboard.");
}

GtkWidget *form_discovery_page_new(AppState *app) {
    FormPage *page = g_new0(FormPage, 1);
    page->app = app;
    page->current_form = -1;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("HTML Form Discovery",
        "Fetch an allowlisted page with the scoped HTTP client, discover HTML forms and choose fields to feed into Parameter Discovery or Scan Configuration."), FALSE, FALSE, 0);

    GtkWidget *top = ui_vbox(8);
    GtkWidget *row = ui_hbox(8);
    page->url_entry = ui_entry("https://example.test/login.php", "");
    g_signal_connect(page->url_entry, "activate", G_CALLBACK(on_fetch_forms), page);
    gtk_box_pack_start(GTK_BOX(row), page->url_entry, TRUE, TRUE, 0);
    page->fetch_button = ui_primary_button("Fetch & Discover Forms", "folder-download-symbolic");
    g_signal_connect(page->fetch_button, "clicked", G_CALLBACK(on_fetch_forms), page);
    gtk_box_pack_start(GTK_BOX(row), page->fetch_button, FALSE, FALSE, 0);
    page->spinner = gtk_spinner_new();
    gtk_widget_set_no_show_all(page->spinner, TRUE);
    gtk_widget_set_visible(page->spinner, FALSE);
    gtk_box_pack_start(GTK_BOX(row), page->spinner, FALSE, FALSE, 0);
    GtkWidget *auth_btn = ui_button("Authorize Host...", "security-medium-symbolic");
    g_signal_connect(auth_btn, "clicked", G_CALLBACK(on_authorize), page);
    gtk_box_pack_start(GTK_BOX(row), auth_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), row, FALSE, FALSE, 0);
    page->status = ui_label("Enter an allowlisted URL and fetch the page to discover forms.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->status), TRUE);
    gtk_box_pack_start(GTK_BOX(top), page->status, FALSE, FALSE, 0);
    GtkWidget *scope_note = ui_muted("Requests go through the Scope Guard: host allowlist, DNS checks, manual redirect validation, timeouts and a 4 MB response limit. No forms are fetched without an explicit click.");
    gtk_box_pack_start(GTK_BOX(top), scope_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Page to inspect", top), FALSE, FALSE, 0);

    /* Forms and fields */
    GtkWidget *forms_box = ui_vbox(8);
    GtkWidget *form_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(form_row), ui_label("Discovered form", "field-label"), FALSE, FALSE, 0);
    page->forms_combo = gtk_combo_box_text_new();
    gtk_widget_set_hexpand(page->forms_combo, TRUE);
    g_signal_connect(page->forms_combo, "changed", G_CALLBACK(on_form_changed), page);
    gtk_box_pack_start(GTK_BOX(form_row), page->forms_combo, TRUE, TRUE, 0);
    GtkWidget *copy_btn = ui_button("Copy Action", "edit-copy-symbolic");
    g_signal_connect(copy_btn, "clicked", G_CALLBACK(on_copy_action), page);
    gtk_box_pack_start(GTK_BOX(form_row), copy_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(forms_box), form_row, FALSE, FALSE, 0);
    page->form_meta = ui_label("No form selected.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->form_meta), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->form_meta), TRUE);
    gtk_box_pack_start(GTK_BOX(forms_box), page->form_meta, FALSE, FALSE, 0);

    page->field_store = gtk_list_store_new(9, G_TYPE_BOOLEAN, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_BOOLEAN,
                                           G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->field_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->field_store));
    g_object_unref(page->field_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->field_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    GtkCellRenderer *toggle = gtk_cell_renderer_toggle_new();
    g_signal_connect(toggle, "toggled", G_CALLBACK(on_field_toggled), page);
    GtkTreeViewColumn *tc = gtk_tree_view_column_new_with_attributes("Test", toggle, "active", 0, "activatable", 4, NULL);
    gtk_tree_view_append_column(GTK_TREE_VIEW(page->field_tree), tc);
    const char *titles[7] = { "Field name", "Type", "Default value", "Eligible", "Required", "Disabled", "Options" };
    const int model_cols[7] = { 1, 2, 3, 4, 5, 6, 7 };
    for (int i = 0; i < 7; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", model_cols[i], NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i == 0);
        gtk_tree_view_column_set_min_width(c, i == 0 ? 160 : 85);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->field_tree), c);
    }
    GtkWidget *field_scroll = ui_tree_scrolled(page->field_tree);
    gtk_widget_set_size_request(field_scroll, -1, 220);
    gtk_box_pack_start(GTK_BOX(forms_box), field_scroll, TRUE, TRUE, 0);
    page->field_empty = ui_muted("No forms discovered yet. Fetch a page to see its forms and fields here. Ineligible (disabled or unnamed) fields are shown but cannot be selected.");
    gtk_box_pack_start(GTK_BOX(forms_box), page->field_empty, FALSE, FALSE, 4);

    GtkWidget *actions = ui_hbox(8);
    GtkWidget *extract_btn = ui_button("Extract Selected Fields to Parameters", "list-add-symbolic");
    g_signal_connect(extract_btn, "clicked", G_CALLBACK(on_extract_fields), page);
    gtk_box_pack_start(GTK_BOX(actions), extract_btn, FALSE, FALSE, 0);
    GtkWidget *use_btn = ui_primary_button("Use Form in Scan Configuration", "media-playback-start-symbolic");
    g_signal_connect(use_btn, "clicked", G_CALLBACK(on_use_form_in_scan), page);
    gtk_box_pack_end(GTK_BOX(actions), use_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(forms_box), actions, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Discovered forms", forms_box), FALSE, FALSE, 0);

    /* Response preview */
    GtkWidget *resp_box = ui_vbox(6);
    gtk_box_pack_start(GTK_BOX(resp_box), ui_muted("Fetched HTML source (preview, truncated at 250 KB):"), FALSE, FALSE, 0);
    page->response_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->response_view, -1, 160);
    gtk_box_pack_start(GTK_BOX(resp_box), ui_scrolled(page->response_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Response preview", resp_box), FALSE, FALSE, 0);

    populate_fields(page);
    return outer;
}
