#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *path_entry;
    GtkWidget *sqlmap_status;
    GtkWidget *sqlmap_details;
    GtkWidget *update_button;
    GtkWidget *update_status;
    GtkWidget *safe_check;
    GtkWidget *decode_spin;
    GtkWidget *notify_check;
    GtkWidget *save_button;
    GtkWidget *save_status;
    GtkWidget *scope_entry;
    GtkWidget *scope_tree;
    GtkListStore *scope_store;
    GtkWidget *scope_count;
    GtkWidget *data_dir_label;
    gboolean refreshing;
    gboolean checking_update;
} SettingsPage;

/* ------------------------------------------------------------------------- */
/* sqlmap info                                                               */
/* ------------------------------------------------------------------------- */

static void refresh_sqlmap_info(SettingsPage *page) {
    AppState *app = page->app;
    SqlmapInfo *info = app->sqlmap;
    if (info && info->installed) {
        char *s = g_strdup_printf("sqlmap %s detected — ready to use.", info->version ? info->version : "(version unknown)");
        gtk_label_set_text(GTK_LABEL(page->sqlmap_status), s);
        g_free(s);
        GtkStyleContext *sc = gtk_widget_get_style_context(page->sqlmap_status);
        gtk_style_context_remove_class(sc, "error-text");
        gtk_style_context_add_class(sc, "success-text");

        GString *d = g_string_new(NULL);
        g_string_append_printf(d, "Executable: %s\n", info->executable_path ? info->executable_path : "?");
        if (info->python_version && *info->python_version) g_string_append_printf(d, "Python: %s\n", info->python_version);
        if (info->launch_prefix && info->launch_prefix->len > 0) {
            g_string_append(d, "Launch prefix:");
            for (guint i = 0; i < info->launch_prefix->len; i++) g_string_append_printf(d, " %s", (char *)g_ptr_array_index(info->launch_prefix, i));
            g_string_append_c(d, '\n');
        }
        g_string_append_printf(d, "Tamper directory: %s\n", info->tamper_dir && *info->tamper_dir ? info->tamper_dir : "(not found)");
        g_string_append_printf(d, "Tamper scripts discovered: %u", app->tampers ? app->tampers->len : 0);
        gtk_label_set_text(GTK_LABEL(page->sqlmap_details), d->str);
        g_string_free(d, TRUE);
    } else {
        gtk_label_set_text(GTK_LABEL(page->sqlmap_status),
                           info && info->error ? info->error : "sqlmap was not found. Set the path to the sqlmap executable or script and click Detect.");
        GtkStyleContext *sc = gtk_widget_get_style_context(page->sqlmap_status);
        gtk_style_context_remove_class(sc, "success-text");
        gtk_style_context_add_class(sc, "error-text");
        gtk_label_set_text(GTK_LABEL(page->sqlmap_details), "");
    }
}

static void refresh_settings_view(SettingsPage *page) {
    AppState *app = page->app;
    page->refreshing = TRUE;
    if (app->config) {
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->safe_check), app->config->safe_mode);
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(page->decode_spin), app->config->decode_depth);
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->notify_check), app->config->desktop_notifications);
        if (!gtk_widget_has_focus(page->path_entry)) {
            gtk_entry_set_text(GTK_ENTRY(page->path_entry), app->config->sqlmap_path ? app->config->sqlmap_path : "sqlmap");
        }
        gtk_label_set_text(GTK_LABEL(page->data_dir_label), app->config->data_dir ? app->config->data_dir : "");
    }
    refresh_sqlmap_info(page);

    gtk_list_store_clear(page->scope_store);
    ScopeManager *scope = app->config ? app->config->scope : NULL;
    guint count = scope && scope->hosts ? scope->hosts->len : 0;
    for (guint i = 0; scope && scope->hosts && i < scope->hosts->len; i++) {
        const char *pattern = g_ptr_array_index(scope->hosts, i);
        gboolean wildcard = g_str_has_prefix(pattern, "*.");
        GtkTreeIter iter;
        gtk_list_store_append(page->scope_store, &iter);
        gtk_list_store_set(page->scope_store, &iter,
                           0, pattern,
                           1, wildcard ? "wildcard: subdomains only (not the apex domain)" : "exact host",
                           2, pattern, -1);
    }
    char *ct = g_strdup_printf("%u allowlisted host pattern%s  ·  %s", count, count == 1 ? "" : "s",
                               count == 0 ? "all scans and fetches are blocked until a host is authorized" : "Scope Guard is enforcing this allowlist");
    gtk_label_set_text(GTK_LABEL(page->scope_count), ct);
    g_free(ct);
    page->refreshing = FALSE;
}

/* ------------------------------------------------------------------------- */
/* sqlmap detection                                                          */
/* ------------------------------------------------------------------------- */

static void apply_sqlmap_detection(SettingsPage *page, const char *path) {
    AppState *app = page->app;
    char *clean = g_strstrip(g_strdup(path ? path : ""));
    if (!*clean) {
        g_free(clean);
        app_notify(app, "warning", "Enter a sqlmap executable name or path (e.g. sqlmap or /usr/bin/sqlmap).");
        return;
    }
    app_detect_sqlmap(app, clean, TRUE);
    g_free(clean);
    refresh_sqlmap_info(page);
}

static void on_detect_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    apply_sqlmap_detection(page, gtk_entry_get_text(GTK_ENTRY(page->path_entry)));
}

static void on_browse_sqlmap(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    const char *patterns[] = { "sqlmap", "sqlmap.py", "*.py", "*", NULL };
    char *path = ui_choose_open_file(page->app->window, "Locate sqlmap executable or sqlmap.py", "sqlmap", patterns);
    if (!path) return;
    gtk_entry_set_text(GTK_ENTRY(page->path_entry), path);
    apply_sqlmap_detection(page, path);
    g_free(path);
}

/* ------------------------------------------------------------------------- */
/* Latest release check (explicit user action, background thread)            */
/* ------------------------------------------------------------------------- */

typedef struct {
    char *tag;
    char *url;
    char *error;
} LatestResult;

static void latest_result_free(gpointer p) {
    LatestResult *r = p;
    if (!r) return;
    g_free(r->tag);
    g_free(r->url);
    g_free(r->error);
    g_free(r);
}

static void latest_thread(GTask *task, gpointer source_object, gpointer task_data, GCancellable *cancellable) {
    (void)source_object;
    (void)task_data;
    (void)cancellable;
    LatestResult *r = g_new0(LatestResult, 1);
    char *tag = NULL, *url = NULL;
    GError *err = NULL;
    if (http_fetch_latest_sqlmap_tag(&tag, &url, &err)) {
        r->tag = tag;
        r->url = url;
    } else {
        r->error = g_strdup(err ? err->message : "Unknown error");
        g_free(tag);
        g_free(url);
        g_clear_error(&err);
    }
    g_task_return_pointer(task, r, latest_result_free);
}

static void on_latest_ready(GObject *source, GAsyncResult *res, gpointer user_data) {
    SettingsPage *page = user_data;
    LatestResult *r = g_task_propagate_pointer(G_TASK(res), NULL);
    page->checking_update = FALSE;
    gtk_widget_set_sensitive(page->update_button, TRUE);
    const char *installed = page->app->sqlmap && page->app->sqlmap->installed ? page->app->sqlmap->version : NULL;
    if (!r || r->error) {
        char *msg = g_strdup_printf("Update check failed: %s", r && r->error ? r->error : "unknown error");
        gtk_label_set_text(GTK_LABEL(page->update_status), msg);
        GtkStyleContext *sc = gtk_widget_get_style_context(page->update_status);
        gtk_style_context_remove_class(sc, "success-text");
        gtk_style_context_add_class(sc, "error-text");
        g_free(msg);
    } else {
        gboolean older = installed && r->tag ? sqlmap_version_is_older(installed, r->tag) : FALSE;
        char *msg = g_strdup_printf("Latest sqlmap release on GitHub: %s%s%s%s\nRelease page: %s",
                                    r->tag ? r->tag : "?",
                                    installed ? "  ·  installed: " : "",
                                    installed ? installed : "",
                                    installed ? (older ? "  (update available)" : "  (not older than the latest release)") : "",
                                    r->url ? r->url : "https://github.com/sqlmapproject/sqlmap/releases");
        gtk_label_set_text(GTK_LABEL(page->update_status), msg);
        GtkStyleContext *sc = gtk_widget_get_style_context(page->update_status);
        gtk_style_context_remove_class(sc, "error-text");
        gtk_style_context_add_class(sc, older ? "warning-text" : "success-text");
        g_free(msg);
    }
    if (r) latest_result_free(r);
    (void)source;
}

static void on_check_update(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    if (page->checking_update) return;
    page->checking_update = TRUE;
    gtk_widget_set_sensitive(page->update_button, FALSE);
    gtk_label_set_text(GTK_LABEL(page->update_status), "Contacting api.github.com (one request, only because you clicked this button)...");
    GtkStyleContext *sc = gtk_widget_get_style_context(page->update_status);
    gtk_style_context_remove_class(sc, "error-text");
    gtk_style_context_remove_class(sc, "success-text");
    gtk_style_context_add_class(sc, "muted");
    GTask *task = g_task_new(NULL, NULL, on_latest_ready, page);
    g_task_set_check_cancellable(task, FALSE);
    g_task_run_in_thread(task, latest_thread);
    g_object_unref(task);
}

/* ------------------------------------------------------------------------- */
/* Settings save                                                             */
/* ------------------------------------------------------------------------- */

static void on_save_settings(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    AppState *app = page->app;
    if (!app->config) return;
    char *new_path = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->path_entry))));
    if (!*new_path) {
        g_free(new_path);
        new_path = g_strdup("sqlmap");
    }
    gboolean path_changed = g_strcmp0(new_path, app->config->sqlmap_path) != 0;
    g_free(app->config->sqlmap_path);
    app->config->sqlmap_path = new_path;
    gboolean old_safe = app->config->safe_mode;
    app->config->safe_mode = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->safe_check));
    app->config->decode_depth = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(page->decode_spin));
    app->config->desktop_notifications = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->notify_check));

    if (path_changed) app_detect_sqlmap(app, app->config->sqlmap_path, FALSE);
    if (app_state_save_settings(app)) {
        char *msg = g_strdup_printf("Settings saved%s.", path_changed ? " (sqlmap path re-checked)" : "");
        gtk_label_set_text(GTK_LABEL(page->save_status), msg);
        g_free(msg);
        GtkStyleContext *sc = gtk_widget_get_style_context(page->save_status);
        gtk_style_context_remove_class(sc, "error-text");
        gtk_style_context_add_class(sc, "success-text");
        if (old_safe != app->config->safe_mode) {
            app_notify(app, app->config->safe_mode ? "success" : "warning",
                       app->config->safe_mode ? "Safe Mode enabled." : "Safe Mode disabled — dangerous options still require an extra confirmation before every scan.");
        } else {
            app_notify(app, "info", "Settings saved.");
        }
    } else {
        gtk_label_set_text(GTK_LABEL(page->save_status), "Could not save settings; see the notification for details.");
        GtkStyleContext *sc = gtk_widget_get_style_context(page->save_status);
        gtk_style_context_remove_class(sc, "success-text");
        gtk_style_context_add_class(sc, "error-text");
    }
    app_refresh_chrome(app);
    app_emit(app, APP_EVENT_CONFIG);
    app_emit(app, APP_EVENT_DATA);
}

/* ------------------------------------------------------------------------- */
/* Scope Guard allowlist                                                     */
/* ------------------------------------------------------------------------- */

static void scope_changed(SettingsPage *page, const char *notify_msg, const char *kind) {
    AppState *app = page->app;
    app_state_save_settings(app);
    app_refresh_chrome(app);
    app_emit(app, APP_EVENT_DATA);
    if (notify_msg) app_notify(app, kind ? kind : "info", "%s", notify_msg);
}

static void on_scope_add(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    AppState *app = page->app;
    char *text = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->scope_entry))));
    if (!*text) {
        app_notify(app, "warning", "Enter a hostname, IP address, wildcard pattern (*.example.com) or URL to authorize.");
        g_free(text);
        return;
    }
    char *norm = url_normalize_host_entry(text);
    if (!norm) {
        char *msg = g_strdup_printf("'%s' is not a valid host or wildcard pattern. Examples: app.example.test, 127.0.0.1, *.example.test", text);
        ui_message(app->window, GTK_MESSAGE_ERROR, "Invalid host pattern", msg);
        g_free(msg);
        g_free(text);
        return;
    }
    GError *err = NULL;
    gboolean added = scope_manager_add_host(app->config->scope, norm, &err);
    if (!added) {
        ui_message(app->window, GTK_MESSAGE_ERROR, "Could not add host", err ? err->message : "Invalid host pattern");
        g_clear_error(&err);
        g_free(norm);
        g_free(text);
        return;
    }
    char *msg = g_strdup_printf("Host pattern '%s' added to the Scope Guard allowlist.", norm);
    g_free(norm);
    g_free(text);
    gtk_entry_set_text(GTK_ENTRY(page->scope_entry), "");
    scope_changed(page, msg, "success");
    g_free(msg);
}

static char *selected_scope_pattern(SettingsPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->scope_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return NULL;
    char *pattern = NULL;
    gtk_tree_model_get(model, &iter, 2, &pattern, -1);
    return pattern;
}

static void on_scope_remove(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    char *pattern = selected_scope_pattern(page);
    if (!pattern) {
        app_notify(page->app, "warning", "Select a host pattern in the allowlist to remove.");
        return;
    }
    if (scope_manager_remove_host(page->app->config->scope, pattern)) {
        char *msg = g_strdup_printf("Removed '%s' from the Scope Guard allowlist. Future scans and fetches to that host will be blocked.", pattern);
        scope_changed(page, msg, "info");
        g_free(msg);
    }
    g_free(pattern);
}

static void on_scope_clear(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    ScopeManager *scope = page->app->config->scope;
    if (!scope || !scope->hosts || scope->hosts->len == 0) {
        app_notify(page->app, "info", "The allowlist is already empty.");
        return;
    }
    if (!ui_confirm(page->app->window, "Clear Scope Guard allowlist",
                    "Remove every host from the allowlist?\n\nAll scans and scoped page fetches will be blocked until you authorize a host again. Saved scan history is not affected.",
                    "Clear Allowlist", TRUE)) return;
    g_ptr_array_set_size(scope->hosts, 0);
    scope_changed(page, "Scope Guard allowlist cleared. All scans and fetches are blocked until a host is authorized.", "warning");
}

/* ------------------------------------------------------------------------- */
/* Data dir / about                                                          */
/* ------------------------------------------------------------------------- */

static void on_open_data_dir(GtkButton *button, gpointer user_data) {
    (void)button;
    SettingsPage *page = user_data;
    const char *dir = page->app->config->data_dir;
    if (!dir || !*dir) return;
    char *uri = g_filename_to_uri(dir, NULL, NULL);
    GError *err = NULL;
    if (!uri || !g_app_info_launch_default_for_uri(uri, NULL, &err)) {
        char *msg = g_strdup_printf("Data directory: %s", dir);
        ui_message(page->app->window, GTK_MESSAGE_INFO, "Data directory", msg);
        g_free(msg);
        g_clear_error(&err);
    }
    g_free(uri);
}

static void on_data_event(AppState *app, gpointer user_data) {
    (void)app;
    SettingsPage *page = user_data;
    if (page->refreshing) return;
    refresh_settings_view(page);
}

/* ------------------------------------------------------------------------- */
/* Page construction                                                         */
/* ------------------------------------------------------------------------- */

GtkWidget *settings_page_new(AppState *app) {
    SettingsPage *page = g_new0(SettingsPage, 1);
    page->app = app;

    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Settings",
        "Configure the sqlmap engine, Safe Mode, analysis depth, Scope Guard allowlist and local data storage. SQLHelm never sends telemetry or runs background scans."), FALSE, FALSE, 0);

    /* sqlmap engine */
    GtkWidget *engine_box = ui_vbox(8);
    GtkWidget *path_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(path_row), ui_label("sqlmap path", "field-label"), FALSE, FALSE, 0);
    page->path_entry = ui_entry("sqlmap or /usr/bin/sqlmap or C:\\sqlmap\\sqlmap.py", "");
    gtk_widget_set_hexpand(page->path_entry, TRUE);
    g_signal_connect(page->path_entry, "activate", G_CALLBACK(on_detect_clicked), page);
    gtk_box_pack_start(GTK_BOX(path_row), page->path_entry, TRUE, TRUE, 0);
    GtkWidget *browse_btn = ui_button("Browse...", "document-open-symbolic");
    g_signal_connect(browse_btn, "clicked", G_CALLBACK(on_browse_sqlmap), page);
    gtk_box_pack_start(GTK_BOX(path_row), browse_btn, FALSE, FALSE, 0);
    GtkWidget *detect_btn = ui_primary_button("Detect", "system-search-symbolic");
    g_signal_connect(detect_btn, "clicked", G_CALLBACK(on_detect_clicked), page);
    gtk_box_pack_start(GTK_BOX(path_row), detect_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(engine_box), path_row, FALSE, FALSE, 0);
    page->sqlmap_status = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->sqlmap_status), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->sqlmap_status), TRUE);
    gtk_box_pack_start(GTK_BOX(engine_box), page->sqlmap_status, FALSE, FALSE, 0);
    page->sqlmap_details = ui_label("", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(page->sqlmap_details), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->sqlmap_details), TRUE);
    gtk_label_set_xalign(GTK_LABEL(page->sqlmap_details), 0.0f);
    gtk_box_pack_start(GTK_BOX(engine_box), page->sqlmap_details, FALSE, FALSE, 0);

    GtkWidget *update_row = ui_hbox(8);
    page->update_button = ui_button("Check Latest Release on GitHub", "folder-remote-symbolic");
    gtk_widget_set_tooltip_text(page->update_button, "Makes one request to api.github.com to look up the latest sqlmap release. No data about you or your targets is sent.");
    g_signal_connect(page->update_button, "clicked", G_CALLBACK(on_check_update), page);
    gtk_box_pack_start(GTK_BOX(update_row), page->update_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(engine_box), update_row, FALSE, FALSE, 4);
    page->update_status = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->update_status), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->update_status), TRUE);
    gtk_box_pack_start(GTK_BOX(engine_box), page->update_status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("sqlmap engine", engine_box), FALSE, FALSE, 0);

    /* Safety + analysis */
    GtkWidget *safety_box = ui_vbox(8);
    page->safe_check = gtk_check_button_new_with_label("Safe Mode (recommended)");
    gtk_box_pack_start(GTK_BOX(safety_box), page->safe_check, FALSE, FALSE, 0);
    GtkWidget *safe_note = ui_muted("Safe Mode blocks dangerous options (OS shell, file read/write, UDF, registry, --sql-query, --eval, etc.), limits --level to 2, --risk to 1, --threads to 2 and --crawl to 2, and requires --batch. Turning it off requires an extra confirmation for dangerous options before every scan.");
    gtk_label_set_line_wrap(GTK_LABEL(safe_note), TRUE);
    gtk_box_pack_start(GTK_BOX(safety_box), safe_note, FALSE, FALSE, 0);

    GtkWidget *decode_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(decode_row), ui_label("Nested URL decoding depth", "field-label"), FALSE, FALSE, 0);
    page->decode_spin = gtk_spin_button_new_with_range(0, 10, 1);
    gtk_widget_set_tooltip_text(page->decode_spin, "How many decoding layers the URL Analyzer applies when showing decoded and nested values (0 disables nested decoding)");
    gtk_box_pack_start(GTK_BOX(decode_row), page->decode_spin, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(safety_box), decode_row, FALSE, FALSE, 0);

    page->notify_check = gtk_check_button_new_with_label("Show desktop notifications when a scan finishes");
    gtk_box_pack_start(GTK_BOX(safety_box), page->notify_check, FALSE, FALSE, 0);

    GtkWidget *save_row = ui_hbox(10);
    page->save_button = ui_primary_button("Save Settings", "document-save-symbolic");
    g_signal_connect(page->save_button, "clicked", G_CALLBACK(on_save_settings), page);
    gtk_box_pack_start(GTK_BOX(save_row), page->save_button, FALSE, FALSE, 0);
    page->save_status = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->save_status), TRUE);
    gtk_box_pack_start(GTK_BOX(save_row), page->save_status, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(safety_box), save_row, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Safety & analysis", safety_box), FALSE, FALSE, 0);

    /* Scope Guard */
    GtkWidget *scope_box = ui_vbox(8);
    GtkWidget *scope_note = ui_muted("Scope Guard only allows targets, redirects, secondary URLs, request files and page fetches whose hosts match this allowlist. Entries are exact hostnames/IPs or wildcard patterns like *.example.test (wildcards match subdomains only, not the apex domain). Link-local, multicast and unspecified addresses are always blocked. The allowlist is empty by default.");
    gtk_label_set_line_wrap(GTK_LABEL(scope_note), TRUE);
    gtk_box_pack_start(GTK_BOX(scope_box), scope_note, FALSE, FALSE, 0);
    GtkWidget *add_row = ui_hbox(8);
    page->scope_entry = ui_entry("hostname, IP, *.example.test or https://host/path", "");
    g_signal_connect(page->scope_entry, "activate", G_CALLBACK(on_scope_add), page);
    gtk_box_pack_start(GTK_BOX(add_row), page->scope_entry, TRUE, TRUE, 0);
    GtkWidget *add_btn = ui_primary_button("Add Host", "list-add-symbolic");
    g_signal_connect(add_btn, "clicked", G_CALLBACK(on_scope_add), page);
    gtk_box_pack_start(GTK_BOX(add_row), add_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(scope_box), add_row, FALSE, FALSE, 0);
    page->scope_count = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->scope_count), TRUE);
    gtk_box_pack_start(GTK_BOX(scope_box), page->scope_count, FALSE, FALSE, 0);

    page->scope_store = gtk_list_store_new(3, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->scope_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->scope_store));
    g_object_unref(page->scope_store);
    GtkCellRenderer *r1 = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *c1 = gtk_tree_view_column_new_with_attributes("Allowlisted host / pattern", r1, "text", 0, NULL);
    gtk_tree_view_column_set_expand(c1, TRUE);
    gtk_tree_view_append_column(GTK_TREE_VIEW(page->scope_tree), c1);
    GtkCellRenderer *r2 = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *c2 = gtk_tree_view_column_new_with_attributes("Match rule", r2, "text", 1, NULL);
    gtk_tree_view_column_set_min_width(c2, 240);
    gtk_tree_view_append_column(GTK_TREE_VIEW(page->scope_tree), c2);
    GtkWidget *scope_scroll = ui_tree_scrolled(page->scope_tree);
    gtk_widget_set_size_request(scope_scroll, -1, 140);
    gtk_box_pack_start(GTK_BOX(scope_box), scope_scroll, FALSE, FALSE, 0);
    GtkWidget *scope_actions = ui_hbox(6);
    GtkWidget *remove_btn = ui_button("Remove Selected", "list-remove-symbolic");
    g_signal_connect(remove_btn, "clicked", G_CALLBACK(on_scope_remove), page);
    gtk_box_pack_start(GTK_BOX(scope_actions), remove_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_danger_button("Clear Allowlist", "user-trash-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_scope_clear), page);
    gtk_box_pack_start(GTK_BOX(scope_actions), clear_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(scope_box), scope_actions, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Scope Guard allowlist", scope_box), FALSE, FALSE, 0);

    /* Data & privacy */
    GtkWidget *data_box = ui_vbox(8);
    GtkWidget *dir_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(dir_row), ui_label("Data directory", "field-label"), FALSE, FALSE, 0);
    page->data_dir_label = ui_label("", "mono");
    gtk_label_set_selectable(GTK_LABEL(page->data_dir_label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(page->data_dir_label), TRUE);
    gtk_widget_set_hexpand(page->data_dir_label, TRUE);
    gtk_box_pack_start(GTK_BOX(dir_row), page->data_dir_label, TRUE, TRUE, 0);
    GtkWidget *open_btn = ui_button("Open Folder", "folder-open-symbolic");
    g_signal_connect(open_btn, "clicked", G_CALLBACK(on_open_data_dir), page);
    gtk_box_pack_start(GTK_BOX(dir_row), open_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(data_box), dir_row, FALSE, FALSE, 0);
    GtkWidget *privacy = ui_muted("Stores settings.json, projects.json, presets.json and one folder per scan under scans/<id>/ (scan.json, output.log, stderr.log). Files are created with owner-only permissions (0600) on POSIX. Secrets such as credentials and cookies are masked in command previews and reports. There is no telemetry, analytics or automatic network access; the only outbound requests are those you explicitly trigger (scoped page fetches, scans, and the GitHub release check above).");
    gtk_label_set_line_wrap(GTK_LABEL(privacy), TRUE);
    gtk_box_pack_start(GTK_BOX(data_box), privacy, FALSE, FALSE, 0);

    char *about = g_strdup_printf("%s %s  ·  GTK %u.%u.%u  ·  GLib %u.%u.%u  ·  libcurl %s  ·  json-glib %u.%u.%u  ·  libxml2 %s",
                                  SQLHELM_APP_NAME, SQLHELM_VERSION,
                                  gtk_get_major_version(), gtk_get_minor_version(), gtk_get_micro_version(),
                                  glib_major_version, glib_minor_version, glib_micro_version,
                                  curl_version() ? curl_version() : "?",
                                  JSON_MAJOR_VERSION, JSON_MINOR_VERSION, JSON_MICRO_VERSION,
                                  LIBXML_DOTTED_VERSION);
    GtkWidget *about_label = ui_label(about, "dim");
    gtk_label_set_line_wrap(GTK_LABEL(about_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(about_label), TRUE);
    g_free(about);
    gtk_box_pack_start(GTK_BOX(data_box), about_label, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Data & privacy", data_box), FALSE, FALSE, 0);

    app_on(app, APP_EVENT_DATA, on_data_event, page);
    refresh_settings_view(page);
    return outer;
}
