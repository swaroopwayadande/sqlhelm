#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *project_combo;
    gboolean updating_projects;
    GtkWidget *target_tree;
    GtkListStore *target_store;
    GtkWidget *empty_label;
    GtkWidget *summary_label;
    GtkWidget *authorization_note;
} TargetPage;

static Target *selected_target(TargetPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->target_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return NULL;
    char *id = NULL;
    gtk_tree_model_get(model, &iter, 5, &id, -1);
    Target *t = id ? app_find_target(page->app, id) : NULL;
    g_free(id);
    return t;
}

static char *build_target_raw_request(const Target *t) {
    HttpRequest *req = request_from_url(t->url);
    if (!req) {
        return g_strdup_printf("%s %s HTTP/1.1\r\nHost: \r\n\r\n", t->method && *t->method ? t->method : "GET", t->url ? t->url : "");
    }
    if (t->method && *t->method) {
        g_free(req->method);
        req->method = g_strdup(t->method);
    }
    if (t->headers && *t->headers) {
        char **lines = g_strsplit(t->headers, "\n", -1);
        for (int i = 0; lines[i]; i++) {
            char *line = g_strstrip(lines[i]);
            if (!*line) continue;
            char *colon = strchr(line, ':');
            if (!colon) continue;
            char *name = g_strndup(line, (gsize)(colon - line));
            char *value = g_strdup(g_strstrip(colon + 1));
            http_request_set_header(req, name, value);
            g_free(name);
            g_free(value);
        }
        g_strfreev(lines);
    }
    if (t->cookies && *t->cookies) http_request_set_header(req, "Cookie", t->cookies);
    if (t->post_data && *t->post_data) {
        g_free(req->body);
        req->body = g_strdup(t->post_data);
    }
    char *out = request_rebuild(req);
    http_request_free(req);
    return out;
}

static void load_into_scan(TargetPage *page, Target *t) {
    if (!t) return;
    GError *err = NULL;
    if (!app_target_url_in_scope(page->app, t->url, &err)) {
        char *msg = g_strdup_printf("Scope Guard blocked this target: %s", err ? err->message : "host not allowlisted");
        g_clear_error(&err);
        if (!ui_confirm(page->app->window, "Host not in allowlist",
                        "The target host is not currently in the Scope Guard allowlist. Authorize this host now?",
                        "Authorize Host", FALSE)) {
            g_free(msg);
            return;
        }
        err = NULL;
        if (!app_authorize_url_host(page->app, t->url, &err)) {
            ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not authorize host", err ? err->message : "Unknown error");
            g_clear_error(&err);
            g_free(msg);
            return;
        }
        g_free(msg);
    }
    app_load_target_into_flags(page->app, t);
    app_notify(page->app, "success", "Target loaded into Scan Configuration: %s", t->url);
    app_navigate(page->app, PAGE_SCAN_CONFIG);
}

static void on_add_target(GtkButton *button, gpointer user_data);
static void on_edit_target(GtkButton *button, gpointer user_data);

static void on_remove_target(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Target *t = selected_target(page);
    if (!t) {
        app_notify(page->app, "warning", "Select a target to remove.");
        return;
    }
    char *msg = g_strdup_printf("Remove '%s' from the project? The host remains in the Scope Guard allowlist until removed in Settings.", t->url);
    gboolean ok = ui_confirm(page->app->window, "Remove target", msg, "Remove", TRUE);
    g_free(msg);
    if (!ok) return;
    char *id = g_strdup(t->id);
    char *url = g_strdup(t->url);
    app_remove_target(page->app, id);
    app_notify(page->app, "info", "Removed target %s", url);
    g_free(id);
    g_free(url);
}

static void on_load_scan(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Target *t = selected_target(page);
    if (!t) {
        app_notify(page->app, "warning", "Select a target first.");
        return;
    }
    load_into_scan(page, t);
}

static void on_open_analyzer(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Target *t = selected_target(page);
    if (!t) {
        app_notify(page->app, "warning", "Select a target first.");
        return;
    }
    char *raw = build_target_raw_request(t);
    request_analyzer_load_text(page->app, raw);
    g_free(raw);
}

static void on_row_activated(GtkTreeView *tree, GtkTreePath *path, GtkTreeViewColumn *col, gpointer user_data) {
    (void)tree; (void)path; (void)col;
    TargetPage *page = user_data;
    Target *t = selected_target(page);
    if (t) load_into_scan(page, t);
}

static void on_new_project(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Project *p = ui_project_dialog(GTK_WINDOW(page->app->window), NULL);
    if (!p) return;
    g_ptr_array_add(page->app->projects, p);
    g_free(page->app->current_project_id);
    page->app->current_project_id = g_strdup(p->id);
    app_state_save_projects(page->app);
    app_emit(page->app, APP_EVENT_DATA);
    app_refresh_chrome(page->app);
    app_notify(page->app, "success", "Project '%s' created.", p->name);
}

static void on_edit_project(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Project *p = app_current_project(page->app);
    if (!p) return;
    if (ui_project_dialog(GTK_WINDOW(page->app->window), p)) {
        app_state_save_projects(page->app);
        app_emit(page->app, APP_EVENT_DATA);
        app_refresh_chrome(page->app);
        app_notify(page->app, "success", "Project details saved.");
    }
}

static void on_delete_project(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Project *p = app_current_project(page->app);
    if (!p) return;
    char *msg = g_strdup_printf("Delete project '%s'? Its target list and settings will be removed. Recorded scans are kept in History.", p->name);
    gboolean ok = ui_confirm(page->app->window, "Delete project", msg, "Delete Project", TRUE);
    g_free(msg);
    if (!ok) return;
    char *id = g_strdup(p->id);
    app_delete_project(page->app, id);
    g_free(id);
}

static void on_project_changed(GtkComboBox *combo, gpointer user_data) {
    TargetPage *page = user_data;
    if (page->updating_projects) return;
    int idx = gtk_combo_box_get_active(combo);
    if (idx < 0 || !page->app->projects || (guint)idx >= page->app->projects->len) return;
    Project *p = g_ptr_array_index(page->app->projects, idx);
    app_set_current_project(page->app, p->id);
}

typedef struct {
    GtkWidget *dialog;
    GtkWidget *url_entry;
    GtkWidget *method_combo;
    GtkWidget *post_view;
    GtkWidget *headers_view;
    GtkWidget *cookies_entry;
    GtkWidget *desc_entry;
    GtkWidget *notes_view;
    GtkWidget *auth_check;
    GtkWidget *error_label;
    GtkWidget *post_label;
} TargetDialog;

static void target_dialog_update_post_visibility(TargetDialog *td) {
    const char *method = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(td->method_combo));
    gboolean show = method && (g_ascii_strcasecmp(method, "POST") == 0 || g_ascii_strcasecmp(method, "PUT") == 0 ||
                               g_ascii_strcasecmp(method, "PATCH") == 0);
    gtk_widget_set_visible(td->post_label, show);
    gtk_widget_set_visible(td->post_view, show);
    gtk_widget_set_visible(gtk_widget_get_parent(td->post_view), show);
}

static void on_method_changed(GtkComboBox *combo, gpointer user_data) {
    (void)combo;
    target_dialog_update_post_visibility(user_data);
}

/* Returns a new Target (add) or updates the existing target (edit) on accept. */
static gboolean run_target_dialog(TargetPage *page, Target *existing, gboolean *saved) {
    *saved = FALSE;
    TargetDialog *td = g_new0(TargetDialog, 1);
    GtkWidget *dialog = gtk_dialog_new_with_buttons(existing ? "Edit Target" : "Add Authorized Target",
                                                    GTK_WINDOW(page->app->window),
                                                    GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                                    "_Cancel", GTK_RESPONSE_CANCEL,
                                                    existing ? "_Save" : "_Add Target", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 620, -1);
    td->dialog = dialog;
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 16, 16, 16, 16);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Target URL", "field-label"), FALSE, FALSE, 0);
    td->url_entry = ui_entry("https://staging.example.test/item.php?id=1", existing ? existing->url : "");
    gtk_box_pack_start(GTK_BOX(box), td->url_entry, FALSE, FALSE, 0);

    GtkWidget *row = ui_hbox(10);
    GtkWidget *method_box = ui_vbox(4);
    gtk_box_pack_start(GTK_BOX(method_box), ui_label("HTTP method", "field-label"), FALSE, FALSE, 0);
    td->method_combo = gtk_combo_box_text_new();
    const char *methods[] = { "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", NULL };
    for (int i = 0; methods[i]; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(td->method_combo), methods[i]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(td->method_combo), 0);
    if (existing && existing->method) {
        int found = 0;
        for (int i = 0; methods[i]; i++) if (g_ascii_strcasecmp(methods[i], existing->method) == 0) found = i;
        gtk_combo_box_set_active(GTK_COMBO_BOX(td->method_combo), found);
    }
    gtk_box_pack_start(GTK_BOX(method_box), td->method_combo, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), method_box, FALSE, FALSE, 0);

    GtkWidget *cookie_box = ui_vbox(4);
    gtk_widget_set_hexpand(cookie_box, TRUE);
    gtk_box_pack_start(GTK_BOX(cookie_box), ui_label("Cookies (optional)", "field-label"), FALSE, FALSE, 0);
    td->cookies_entry = ui_entry("PHPSESSID=abc123; theme=dark", existing ? existing->cookies : "");
    gtk_box_pack_start(GTK_BOX(cookie_box), td->cookies_entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), cookie_box, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);

    td->post_label = ui_label("POST body (optional)", "field-label");
    gtk_box_pack_start(GTK_BOX(box), td->post_label, FALSE, FALSE, 0);
    td->post_view = ui_text_view(TRUE, TRUE);
    gtk_widget_set_size_request(td->post_view, -1, 64);
    ui_text_view_set_text(td->post_view, existing ? existing->post_data : "");
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(td->post_view, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Extra headers (one per line, optional)", "field-label"), FALSE, FALSE, 0);
    td->headers_view = ui_text_view(TRUE, TRUE);
    gtk_widget_set_size_request(td->headers_view, -1, 64);
    ui_text_view_set_text(td->headers_view, existing ? existing->headers : "");
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(td->headers_view, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Description", "field-label"), FALSE, FALSE, 0);
    td->desc_entry = ui_entry("What is this target?", existing ? existing->description : "");
    gtk_box_pack_start(GTK_BOX(box), td->desc_entry, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Notes", "field-label"), FALSE, FALSE, 0);
    td->notes_view = ui_text_view(TRUE, FALSE);
    gtk_widget_set_size_request(td->notes_view, -1, 56);
    ui_text_view_set_text(td->notes_view, existing ? existing->notes : "");
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(td->notes_view, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);

    td->auth_check = gtk_check_button_new_with_label("I confirm I am explicitly authorized to test this target.");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(td->auth_check), existing ? existing->authorized : FALSE);
    gtk_box_pack_start(GTK_BOX(box), td->auth_check, FALSE, FALSE, 6);
    GtkWidget *auth_note = ui_muted("Saving the target adds its host to the Scope Guard allowlist. Only test systems you own or have written permission to assess.");
    gtk_box_pack_start(GTK_BOX(box), auth_note, FALSE, FALSE, 0);

    td->error_label = ui_label("", "error-text");
    gtk_box_pack_start(GTK_BOX(box), td->error_label, FALSE, FALSE, 0);
    g_signal_connect(td->method_combo, "changed", G_CALLBACK(on_method_changed), td);
    target_dialog_update_post_visibility(td);
    gtk_widget_show_all(dialog);

    gboolean accepted = FALSE;
    for (;;) {
        int resp = gtk_dialog_run(GTK_DIALOG(dialog));
        if (resp != GTK_RESPONSE_ACCEPT) break;
        char *url = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(td->url_entry))));
        char *scheme = NULL, *host = NULL;
        int port = 0;
        GError *err = NULL;
        if (!url_validate_http(url, &scheme, &host, &port, &err)) {
            char *msg = g_strdup_printf("Invalid target URL: %s", err ? err->message : "must be http:// or https://");
            gtk_label_set_text(GTK_LABEL(td->error_label), msg);
            g_free(msg); g_clear_error(&err); g_free(url); g_free(scheme); g_free(host);
            continue;
        }
        g_free(scheme);
        g_free(host);
        if (!gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(td->auth_check))) {
            gtk_label_set_text(GTK_LABEL(td->error_label), "You must confirm explicit authorization before saving this target.");
            g_free(url);
            continue;
        }
        char *method = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(td->method_combo));
        char *post = ui_text_view_get_text(td->post_view); g_strstrip(post);
        char *headers = ui_text_view_get_text(td->headers_view); g_strstrip(headers);
        char *cookies = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(td->cookies_entry))));
        char *desc = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(td->desc_entry))));
        char *notes = ui_text_view_get_text(td->notes_view); g_strstrip(notes);

        if (existing) {
            char *old_scheme = NULL, *old_host = NULL;
            int old_port = 0;
            url_validate_http(existing->url, &old_scheme, &old_host, &old_port, NULL);
            gboolean host_changed = g_strcmp0(old_host, host) != 0;
            g_free(old_scheme); g_free(old_host);
            if (host_changed) {
                err = NULL;
                if (!app_authorize_url_host(page->app, url, &err)) {
                    gtk_label_set_text(GTK_LABEL(td->error_label), err ? err->message : "Could not authorize new host.");
                    g_clear_error(&err);
                    g_free(url); g_free(method); g_free(post); g_free(headers); g_free(cookies); g_free(desc); g_free(notes);
                    continue;
                }
            }
            g_free(existing->url); existing->url = url;
            g_free(existing->method); existing->method = method;
            g_free(existing->post_data); existing->post_data = post;
            g_free(existing->headers); existing->headers = headers;
            g_free(existing->cookies); existing->cookies = cookies;
            g_free(existing->description); existing->description = desc;
            g_free(existing->notes); existing->notes = notes;
            existing->authorized = TRUE;
            app_state_save_projects(page->app);
            app_emit(page->app, APP_EVENT_DATA);
            app_refresh_chrome(page->app);
            app_notify(page->app, "success", "Target updated.");
            *saved = TRUE;
            accepted = TRUE;
            break;
        }
        Project *proj = app_current_project(page->app);
        if (!proj) {
            gtk_label_set_text(GTK_LABEL(td->error_label), "No active project. Create a project first.");
            g_free(url); g_free(method); g_free(post); g_free(headers); g_free(cookies); g_free(desc); g_free(notes);
            continue;
        }
        Target *t = target_new(proj->id, url);
        g_free(t->method); t->method = method;
        g_free(t->post_data); t->post_data = post;
        g_free(t->headers); t->headers = headers;
        g_free(t->cookies); t->cookies = cookies;
        g_free(t->description); t->description = desc;
        g_free(t->notes); t->notes = notes;
        t->authorized = TRUE;
        err = NULL;
        if (!app_add_target(page->app, proj, t, &err)) {
            gtk_label_set_text(GTK_LABEL(td->error_label), err ? err->message : "Could not add target.");
            g_clear_error(&err);
            target_free(t);
            g_free(url);
            continue;
        }
        app_notify(page->app, "success", "Target added and host added to Scope Guard allowlist.");
        *saved = TRUE;
        accepted = TRUE;
        break;
    }
    gtk_widget_destroy(dialog);
    g_free(td);
    return accepted;
}

static void on_add_target(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    if (!app_current_project(page->app)) {
        ui_message(page->app->window, GTK_MESSAGE_WARNING, "No active project", "Create a project in History & Projects first.");
        return;
    }
    gboolean saved = FALSE;
    run_target_dialog(page, NULL, &saved);
}

static void on_edit_target(GtkButton *button, gpointer user_data) {
    (void)button;
    TargetPage *page = user_data;
    Target *t = selected_target(page);
    if (!t) {
        app_notify(page->app, "warning", "Select a target to edit.");
        return;
    }
    gboolean saved = FALSE;
    run_target_dialog(page, t, &saved);
}

static void refresh_targets(AppState *app, gpointer user_data) {
    TargetPage *page = user_data;
    page->updating_projects = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->project_combo));
    int active = -1;
    for (guint i = 0; app->projects && i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->project_combo), p->name ? p->name : "Untitled");
        if (g_strcmp0(p->id, app->current_project_id) == 0) active = (int)i;
    }
    if (active >= 0) gtk_combo_box_set_active(GTK_COMBO_BOX(page->project_combo), active);
    page->updating_projects = FALSE;

    Project *proj = app_current_project(app);
    gtk_list_store_clear(page->target_store);
    guint count = 0;
    if (proj && proj->targets) {
        for (guint i = 0; i < proj->targets->len; i++) {
            Target *t = g_ptr_array_index(proj->targets, i);
            char *created = format_timestamp_iso(t->created_at);
            GtkTreeIter iter;
            gtk_list_store_append(page->target_store, &iter);
            gtk_list_store_set(page->target_store, &iter,
                               0, t->url ? t->url : "", 1, t->method && *t->method ? t->method : "GET",
                               2, t->description ? t->description : "", 3, t->authorized ? "Confirmed" : "Not confirmed",
                               4, created, 5, t->id ? t->id : "", -1);
            g_free(created);
            count++;
        }
    }
    gtk_widget_set_visible(page->target_tree, count > 0);
    gtk_widget_set_visible(page->empty_label, count == 0);
    char *summary = g_strdup_printf("Project '%s'  ·  %u authorized target%s", proj ? proj->name : "None", count, count == 1 ? "" : "s");
    gtk_label_set_text(GTK_LABEL(page->summary_label), summary);
    g_free(summary);
    gboolean auth = proj && proj->authorization_declared;
    ui_badge_set(page->authorization_note, auth ? "Project authorization recorded" : "Project authorization not recorded",
                 auth ? "success" : "warning");
}

GtkWidget *target_manager_page_new(AppState *app) {
    TargetPage *page = g_new0(TargetPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Target Manager",
        "Define authorized targets for the active project. Adding a target automatically allowlists its host in the Scope Guard."), FALSE, FALSE, 0);

    /* Project selector row */
    GtkWidget *proj_card_box = ui_vbox(8);
    GtkWidget *proj_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(proj_row), ui_label("Project", "field-label"), FALSE, FALSE, 0);
    page->project_combo = gtk_combo_box_text_new();
    gtk_widget_set_hexpand(page->project_combo, TRUE);
    g_signal_connect(page->project_combo, "changed", G_CALLBACK(on_project_changed), page);
    gtk_box_pack_start(GTK_BOX(proj_row), page->project_combo, TRUE, TRUE, 0);
    GtkWidget *new_proj = ui_button("New Project", "list-add-symbolic");
    g_signal_connect(new_proj, "clicked", G_CALLBACK(on_new_project), page);
    gtk_box_pack_start(GTK_BOX(proj_row), new_proj, FALSE, FALSE, 0);
    GtkWidget *edit_proj = ui_button("Edit Project", "document-edit-symbolic");
    g_signal_connect(edit_proj, "clicked", G_CALLBACK(on_edit_project), page);
    gtk_box_pack_start(GTK_BOX(proj_row), edit_proj, FALSE, FALSE, 0);
    GtkWidget *del_proj = ui_danger_button("Delete Project", "user-trash-symbolic");
    g_signal_connect(del_proj, "clicked", G_CALLBACK(on_delete_project), page);
    gtk_box_pack_start(GTK_BOX(proj_row), del_proj, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_card_box), proj_row, FALSE, FALSE, 0);
    page->authorization_note = ui_badge("Project authorization not recorded", "warning");
    gtk_box_pack_start(GTK_BOX(proj_card_box), page->authorization_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card(NULL, proj_card_box), FALSE, FALSE, 0);

    /* Target list card */
    GtkWidget *list_box = ui_vbox(8);
    GtkWidget *list_header = ui_hbox(8);
    page->summary_label = ui_section_title("");
    gtk_box_pack_start(GTK_BOX(list_header), page->summary_label, FALSE, FALSE, 0);
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(list_header), spacer, TRUE, TRUE, 0);
    GtkWidget *add_btn = ui_primary_button("Add Target", "list-add-symbolic");
    g_signal_connect(add_btn, "clicked", G_CALLBACK(on_add_target), page);
    gtk_box_pack_end(GTK_BOX(list_header), add_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(list_box), list_header, FALSE, FALSE, 0);

    page->target_store = gtk_list_store_new(6, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->target_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->target_store));
    g_object_unref(page->target_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->target_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *cols[5] = { "Target URL", "Method", "Description", "Authorization", "Added" };
    for (int i = 0; i < 5; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(cols[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i == 0);
        gtk_tree_view_column_set_min_width(c, i == 0 ? 280 : 90);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->target_tree), c);
    }
    g_signal_connect(page->target_tree, "row-activated", G_CALLBACK(on_row_activated), page);
    gtk_box_pack_start(GTK_BOX(list_box), ui_tree_scrolled(page->target_tree), TRUE, TRUE, 0);
    page->empty_label = ui_muted("No targets in this project yet. Click 'Add Target' to register an authorized URL with optional method, POST body, headers and cookies.");
    gtk_box_pack_start(GTK_BOX(list_box), page->empty_label, FALSE, FALSE, 8);

    GtkWidget *actions = ui_hbox(8);
    GtkWidget *edit_btn = ui_button("Edit", "document-edit-symbolic");
    g_signal_connect(edit_btn, "clicked", G_CALLBACK(on_edit_target), page);
    gtk_box_pack_start(GTK_BOX(actions), edit_btn, FALSE, FALSE, 0);
    GtkWidget *remove_btn = ui_danger_button("Remove", "user-trash-symbolic");
    g_signal_connect(remove_btn, "clicked", G_CALLBACK(on_remove_target), page);
    gtk_box_pack_start(GTK_BOX(actions), remove_btn, FALSE, FALSE, 0);
    GtkWidget *analyze_btn = ui_button("Open in Request Analyzer", "text-x-generic-symbolic");
    g_signal_connect(analyze_btn, "clicked", G_CALLBACK(on_open_analyzer), page);
    gtk_box_pack_start(GTK_BOX(actions), analyze_btn, FALSE, FALSE, 0);
    GtkWidget *load_btn = ui_primary_button("Load into Scan Configuration", "media-playback-start-symbolic");
    g_signal_connect(load_btn, "clicked", G_CALLBACK(on_load_scan), page);
    gtk_box_pack_end(GTK_BOX(actions), load_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(list_box), actions, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Authorized targets", list_box), TRUE, TRUE, 0);

    GtkWidget *tip = ui_label("Double-click a target to load it into Scan Configuration. Removing a target does not remove its host from the Scope Guard allowlist — manage that in Settings.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(tip), TRUE);
    gtk_box_pack_start(GTK_BOX(content), tip, FALSE, FALSE, 0);

    app_on(app, APP_EVENT_DATA, refresh_targets, page);
    refresh_targets(app, page);
    return outer;
}
