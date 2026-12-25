#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *project_tree;
    GtkListStore *project_store;
    GtkWidget *project_detail;
    GtkWidget *scan_tree;
    GtkListStore *scan_store;
    GtkWidget *scan_empty;
    GtkWidget *scan_info;
    gboolean refreshing;
} HistoryPage;

/* ------------------------------------------------------------------------- */
/* Selection helpers                                                         */
/* ------------------------------------------------------------------------- */

static char *selected_project_id(HistoryPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->project_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return NULL;
    char *id = NULL;
    gtk_tree_model_get(model, &iter, 5, &id, -1);
    return id;
}

static char *selected_scan_id(HistoryPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->scan_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return NULL;
    char *id = NULL;
    gtk_tree_model_get(model, &iter, 8, &id, -1);
    return id;
}

static void update_project_detail(HistoryPage *page) {
    char *id = selected_project_id(page);
    Project *p = id ? app_find_project(page->app, id) : NULL;
    if (!p) {
        ui_text_view_set_text(page->project_detail,
                              "Select a project to see its description, scope/authorization statement and targets.");
        g_free(id);
        return;
    }
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Project: %s\n", p->name ? p->name : "(untitled)");
    g_string_append_printf(s, "Description: %s\n", p->description && *p->description ? p->description : "(none)");
    g_string_append_printf(s, "Authorization declared: %s\n", p->authorization_declared ? "yes" : "no");
    g_string_append_printf(s, "Scope / authorization statement:\n%s\n",
                           p->scope_statement && *p->scope_statement ? p->scope_statement : "(none recorded — add one so reports and scan confirmations include it)");
    g_string_append_printf(s, "Targets: %u\n", p->targets ? p->targets->len : 0);
    for (guint i = 0; p->targets && i < p->targets->len; i++) {
        Target *t = g_ptr_array_index(p->targets, i);
        g_string_append_printf(s, "  • %s %s\n", t->method ? t->method : "GET", t->url ? t->url : "");
    }
    ui_text_view_set_text(page->project_detail, s->str);
    g_string_free(s, TRUE);
    g_free(id);
}

static void on_project_selection(GtkTreeSelection *sel, gpointer user_data) {
    (void)sel;
    update_project_detail(user_data);
}

/* ------------------------------------------------------------------------- */
/* Refresh                                                                   */
/* ------------------------------------------------------------------------- */

static void refresh_history(HistoryPage *page) {
    AppState *app = page->app;
    page->refreshing = TRUE;
    char *keep_project = selected_project_id(page);
    char *keep_scan = selected_scan_id(page);

    /* Projects */
    gtk_list_store_clear(page->project_store);
    GtkTreeIter keep_p_iter;
    gboolean restore_p = FALSE;
    for (guint i = 0; app->projects && i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        gboolean current = g_strcmp0(p->id, app->current_project_id) == 0;
        char *created = format_timestamp_iso(p->created_at);
        char *tcount = g_strdup_printf("%u", p->targets ? p->targets->len : 0);
        GtkTreeIter iter;
        gtk_list_store_append(page->project_store, &iter);
        gtk_list_store_set(page->project_store, &iter,
                           0, p->name ? p->name : "(untitled)",
                           1, tcount,
                           2, p->authorization_declared ? "declared" : "not declared",
                           3, current ? "● active" : "",
                           4, created ? created : "",
                           5, p->id ? p->id : "", -1);
        g_free(tcount);
        g_free(created);
        if (keep_project && g_strcmp0(keep_project, p->id) == 0) { keep_p_iter = iter; restore_p = TRUE; }
    }
    if (restore_p) {
        GtkTreePath *path = gtk_tree_model_get_path(GTK_TREE_MODEL(page->project_store), &keep_p_iter);
        gtk_tree_view_set_cursor(GTK_TREE_VIEW(page->project_tree), path, NULL, FALSE);
        gtk_tree_path_free(path);
    } else {
        /* Select current project by default. */
        GtkTreeIter iter;
        gboolean ok = gtk_tree_model_get_iter_first(GTK_TREE_MODEL(page->project_store), &iter);
        while (ok) {
            char *pid = NULL;
            gtk_tree_model_get(GTK_TREE_MODEL(page->project_store), &iter, 5, &pid, -1);
            if (g_strcmp0(pid, app->current_project_id) == 0) {
                GtkTreePath *path = gtk_tree_model_get_path(GTK_TREE_MODEL(page->project_store), &iter);
                gtk_tree_view_set_cursor(GTK_TREE_VIEW(page->project_tree), path, NULL, FALSE);
                gtk_tree_path_free(path);
                g_free(pid);
                break;
            }
            g_free(pid);
            ok = gtk_tree_model_iter_next(GTK_TREE_MODEL(page->project_store), &iter);
        }
    }
    update_project_detail(page);

    /* Scans */
    gtk_list_store_clear(page->scan_store);
    GtkTreeIter keep_s_iter;
    gboolean restore_s = FALSE;
    for (guint i = 0; app->scans && i < app->scans->len; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        char *when = format_timestamp_iso(r->started_at);
        char *dur = format_duration(r->duration_ms);
        guint confirmed = 0, potential = 0;
        if (r->result && r->result->findings) {
            for (guint k = 0; k < r->result->findings->len; k++) {
                InjectionFinding *f = g_ptr_array_index(r->result->findings, k);
                if (f->confirmed) confirmed++;
                else potential++;
            }
        }
        char *findings = g_strdup_printf("%u confirmed / %u potential", confirmed, potential);
        Project *p = r->project_id ? app_find_project(app, r->project_id) : NULL;
        const char *risk = r->result && r->result->risk_level ? r->result->risk_level : "—";
        char *exit_txt = r->status && g_strcmp0(r->status, "running") == 0 ? "—" :
                         r->exit_code_valid ? g_strdup_printf("%d", r->exit_code) : g_strdup("n/a");
        GtkTreeIter iter;
        gtk_list_store_append(page->scan_store, &iter);
        gtk_list_store_set(page->scan_store, &iter,
                           0, when ? when : "",
                           1, r->status ? r->status : "",
                           2, r->target_url && *r->target_url ? r->target_url : "(no target)",
                           3, p && p->name ? p->name : "(deleted project)",
                           4, findings,
                           5, risk,
                           6, dur ? dur : "",
                           7, exit_txt,
                           8, r->id ? r->id : "", -1);
        g_free(exit_txt);
        g_free(findings);
        g_free(dur);
        g_free(when);
        if (keep_scan && g_strcmp0(keep_scan, r->id) == 0) { keep_s_iter = iter; restore_s = TRUE; }
    }
    if (restore_s) {
        GtkTreePath *path = gtk_tree_model_get_path(GTK_TREE_MODEL(page->scan_store), &keep_s_iter);
        gtk_tree_view_set_cursor(GTK_TREE_VIEW(page->scan_tree), path, NULL, FALSE);
        gtk_tree_path_free(path);
    }
    guint n_scans = app->scans ? app->scans->len : 0;
    gtk_widget_set_visible(page->scan_tree, n_scans > 0);
    gtk_widget_set_visible(page->scan_empty, n_scans == 0);
    char *dir = path_join(app->config->data_dir, "scans");
    char *info = g_strdup_printf("%u saved scan record%s  ·  stored under %s  ·  deleting a scan removes its local record, logs and parsed result", n_scans, n_scans == 1 ? "" : "s", dir ? dir : "");
    gtk_label_set_text(GTK_LABEL(page->scan_info), info);
    g_free(info);
    g_free(dir);

    g_free(keep_project);
    g_free(keep_scan);
    page->refreshing = FALSE;
}

/* ------------------------------------------------------------------------- */
/* Project actions                                                           */
/* ------------------------------------------------------------------------- */

static void on_new_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    Project *p = ui_project_dialog(GTK_WINDOW(page->app->window), NULL);
    if (!p) return;
    g_ptr_array_add(page->app->projects, p);
    g_free(page->app->current_project_id);
    page->app->current_project_id = g_strdup(p->id);
    app_state_save_projects(page->app);
    app_refresh_chrome(page->app);
    app_notify(page->app, "success", "Project '%s' created and activated.", p->name ? p->name : "");
    app_emit(page->app, APP_EVENT_DATA);
}

static void on_edit_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_project_id(page);
    Project *p = id ? app_find_project(page->app, id) : NULL;
    g_free(id);
    if (!p) {
        app_notify(page->app, "warning", "Select a project to edit.");
        return;
    }
    if (ui_project_dialog(GTK_WINDOW(page->app->window), p)) {
        app_state_save_projects(page->app);
        app_refresh_chrome(page->app);
        app_notify(page->app, "success", "Project updated.");
        app_emit(page->app, APP_EVENT_DATA);
    }
}

static void on_delete_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_project_id(page);
    Project *p = id ? app_find_project(page->app, id) : NULL;
    if (!p) {
        g_free(id);
        app_notify(page->app, "warning", "Select a project to delete.");
        return;
    }
    char *name = g_strdup(p->name);
    char *msg = g_strdup_printf("Delete project '%s' and its %u saved target%s?\n\nExisting scan history and reports are kept, but they will no longer be associated with a project.",
                                name ? name : "", p->targets ? p->targets->len : 0, (p->targets && p->targets->len == 1) ? "" : "s");
    gboolean ok = ui_confirm(page->app->window, "Delete project", msg, "Delete Project", TRUE);
    g_free(msg);
    if (ok) {
        app_delete_project(page->app, id);
        app_notify(page->app, "info", "Project '%s' deleted.", name ? name : "");
    }
    g_free(name);
    g_free(id);
}

static void on_switch_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_project_id(page);
    Project *p = id ? app_find_project(page->app, id) : NULL;
    if (!p) {
        g_free(id);
        app_notify(page->app, "warning", "Select a project to switch to.");
        return;
    }
    if (g_strcmp0(id, page->app->current_project_id) != 0) {
        app_set_current_project(page->app, id);
        app_notify(page->app, "info", "Active project is now '%s'.", p->name ? p->name : "");
    }
    g_free(id);
}

static void on_project_activated(GtkTreeView *tree, GtkTreePath *path, GtkTreeViewColumn *col, gpointer user_data) {
    (void)tree; (void)path; (void)col;
    on_switch_project(NULL, user_data);
}

static void on_export_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_project_id(page);
    Project *p = id ? app_find_project(page->app, id) : NULL;
    if (!p) {
        g_free(id);
        app_notify(page->app, "warning", "Select a project to export.");
        return;
    }
    const char *patterns[] = { "*.json", "*", NULL };
    char *safe = g_strdup(p->name ? p->name : "project");
    for (char *c = safe; *c; c++) {
        if (!(g_ascii_isalnum(*c) || *c == '-' || *c == '_')) *c = '-';
    }
    char *suggested = g_strdup_printf("sqlhelm-project-%s.json", safe);
    char *path = ui_choose_save_file(page->app->window, "Export project", suggested, "JSON project files", patterns);
    g_free(suggested);
    g_free(safe);
    if (path) {
        GError *err = NULL;
        if (config_export_project(path, p, &err)) {
            app_notify(page->app, "success", "Project exported to %s (includes targets and scope; no credentials are stored in projects).", path);
        } else {
            ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not export project", err ? err->message : "Write failed");
            g_clear_error(&err);
        }
        g_free(path);
    }
    g_free(id);
}

static void on_import_project(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    const char *patterns[] = { "*.json", "*", NULL };
    char *path = ui_choose_open_file(page->app->window, "Import project", "JSON project files", patterns);
    if (!path) return;
    GError *err = NULL;
    Project *p = config_import_project(path, &err);
    if (!p) {
        ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not import project",
                   err ? err->message : "The selected file is not a valid exported SQLHelm project.");
        g_clear_error(&err);
        g_free(path);
        return;
    }
    g_ptr_array_add(page->app->projects, p);
    g_free(page->app->current_project_id);
    page->app->current_project_id = g_strdup(p->id);
    app_state_save_projects(page->app);
    app_refresh_chrome(page->app);
    app_notify(page->app, "success", "Project '%s' imported with %u target%s. Targets were not automatically allowlisted — authorize hosts in Target Manager before scanning.",
               p->name ? p->name : "", p->targets ? p->targets->len : 0, (p->targets && p->targets->len == 1) ? "" : "s");
    app_emit(page->app, APP_EVENT_DATA);
    g_free(path);
}

/* ------------------------------------------------------------------------- */
/* Scan history actions                                                      */
/* ------------------------------------------------------------------------- */

static void on_view_results(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_scan_id(page);
    if (!id) {
        app_notify(page->app, "warning", "Select a scan in the history table first.");
        return;
    }
    results_select_scan(page->app, id);
    g_free(id);
}

static void on_open_report(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_scan_id(page);
    if (!id) {
        app_notify(page->app, "warning", "Select a scan in the history table first.");
        return;
    }
    reports_select_scan(page->app, id);
    g_free(id);
}

static void on_scan_activated(GtkTreeView *tree, GtkTreePath *path, GtkTreeViewColumn *col, gpointer user_data) {
    (void)tree; (void)path; (void)col;
    on_view_results(NULL, user_data);
}

static void on_delete_scan(GtkButton *button, gpointer user_data) {
    (void)button;
    HistoryPage *page = user_data;
    char *id = selected_scan_id(page);
    if (!id) {
        app_notify(page->app, "warning", "Select a scan to delete.");
        return;
    }
    ScanRun *r = app_find_scan(page->app, id);
    if (!r) { g_free(id); return; }
    if (page->app->active_run && g_strcmp0(page->app->active_run->id, id) == 0) {
        app_notify(page->app, "warning", "Cannot delete a scan while it is running. Stop it first.");
        g_free(id);
        return;
    }
    char *when = format_timestamp_iso(r->started_at);
    char *msg = g_strdup_printf("Delete the scan from %s against %s?\n\nThis removes the saved scan record, output log and parsed result from local storage. Exported reports are not affected.",
                                when ? when : "unknown time", r->target_url && *r->target_url ? r->target_url : "(no target)");
    gboolean ok = ui_confirm(page->app->window, "Delete scan record", msg, "Delete Scan", TRUE);
    g_free(msg);
    g_free(when);
    if (ok) {
        app_remove_scan(page->app, id, TRUE);
        app_notify(page->app, "info", "Scan record deleted.");
    }
    g_free(id);
}

static void on_refresh(GtkButton *button, gpointer user_data) {
    (void)button;
    refresh_history(user_data);
}

static void on_data_event(AppState *app, gpointer user_data) {
    (void)app;
    HistoryPage *page = user_data;
    if (page->refreshing) return;
    refresh_history(page);
}

/* ------------------------------------------------------------------------- */
/* Page construction                                                         */
/* ------------------------------------------------------------------------- */

GtkWidget *history_page_new(AppState *app) {
    HistoryPage *page = g_new0(HistoryPage, 1);
    page->app = app;

    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("History & Projects",
        "Manage engagement projects (targets, scope/authorization statements, import/export) and browse, reopen or delete saved scan records."), FALSE, FALSE, 0);

    /* Projects card */
    GtkWidget *proj_box = ui_vbox(8);
    GtkWidget *proj_actions = ui_hbox(6);
    GtkWidget *new_btn = ui_primary_button("New Project", "list-add-symbolic");
    g_signal_connect(new_btn, "clicked", G_CALLBACK(on_new_project), page);
    gtk_box_pack_start(GTK_BOX(proj_actions), new_btn, FALSE, FALSE, 0);
    GtkWidget *edit_btn = ui_button("Edit", "document-edit-symbolic");
    g_signal_connect(edit_btn, "clicked", G_CALLBACK(on_edit_project), page);
    gtk_box_pack_start(GTK_BOX(proj_actions), edit_btn, FALSE, FALSE, 0);
    GtkWidget *switch_btn = ui_button("Set Active", "emblem-default-symbolic");
    gtk_widget_set_tooltip_text(switch_btn, "Make the selected project the active project for targets, scans and reports");
    g_signal_connect(switch_btn, "clicked", G_CALLBACK(on_switch_project), page);
    gtk_box_pack_start(GTK_BOX(proj_actions), switch_btn, FALSE, FALSE, 0);
    GtkWidget *del_btn = ui_danger_button("Delete", "user-trash-symbolic");
    g_signal_connect(del_btn, "clicked", G_CALLBACK(on_delete_project), page);
    gtk_box_pack_start(GTK_BOX(proj_actions), del_btn, FALSE, FALSE, 0);
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(proj_actions), spacer, TRUE, TRUE, 0);
    GtkWidget *import_btn = ui_button("Import Project...", "document-open-symbolic");
    g_signal_connect(import_btn, "clicked", G_CALLBACK(on_import_project), page);
    gtk_box_pack_end(GTK_BOX(proj_actions), import_btn, FALSE, FALSE, 0);
    GtkWidget *export_btn = ui_button("Export Project...", "document-save-symbolic");
    g_signal_connect(export_btn, "clicked", G_CALLBACK(on_export_project), page);
    gtk_box_pack_end(GTK_BOX(proj_actions), export_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_box), proj_actions, FALSE, FALSE, 0);

    page->project_store = gtk_list_store_new(6, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->project_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->project_store));
    g_object_unref(page->project_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->project_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *ptitles[5] = { "Project", "Targets", "Authorization", "Active", "Created" };
    const int pwidths[5] = { 220, 70, 110, 80, 170 };
    for (int i = 0; i < 5; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(ptitles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, pwidths[i]);
        gtk_tree_view_column_set_expand(c, i == 0);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->project_tree), c);
    }
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->project_tree)), "changed", G_CALLBACK(on_project_selection), page);
    g_signal_connect(page->project_tree, "row-activated", G_CALLBACK(on_project_activated), page);
    GtkWidget *proj_tree_scroll = ui_tree_scrolled(page->project_tree);
    gtk_widget_set_size_request(proj_tree_scroll, -1, 130);
    gtk_box_pack_start(GTK_BOX(proj_box), proj_tree_scroll, FALSE, FALSE, 0);

    page->project_detail = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->project_detail, -1, 110);
    gtk_box_pack_start(GTK_BOX(proj_box), ui_scrolled(page->project_detail, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Projects", proj_box), FALSE, FALSE, 0);

    /* Scan history card */
    GtkWidget *scan_box = ui_vbox(8);
    GtkWidget *scan_actions = ui_hbox(6);
    GtkWidget *view_btn = ui_primary_button("View Results", "x-office-spreadsheet-symbolic");
    g_signal_connect(view_btn, "clicked", G_CALLBACK(on_view_results), page);
    gtk_box_pack_start(GTK_BOX(scan_actions), view_btn, FALSE, FALSE, 0);
    GtkWidget *report_btn = ui_button("Open Report", "x-office-document-symbolic");
    g_signal_connect(report_btn, "clicked", G_CALLBACK(on_open_report), page);
    gtk_box_pack_start(GTK_BOX(scan_actions), report_btn, FALSE, FALSE, 0);
    GtkWidget *refresh_btn = ui_button("Refresh", "view-refresh-symbolic");
    g_signal_connect(refresh_btn, "clicked", G_CALLBACK(on_refresh), page);
    gtk_box_pack_start(GTK_BOX(scan_actions), refresh_btn, FALSE, FALSE, 0);
    GtkWidget *delete_btn = ui_danger_button("Delete Scan", "user-trash-symbolic");
    g_signal_connect(delete_btn, "clicked", G_CALLBACK(on_delete_scan), page);
    gtk_box_pack_end(GTK_BOX(scan_actions), delete_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(scan_box), scan_actions, FALSE, FALSE, 0);

    page->scan_store = gtk_list_store_new(9, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                          G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->scan_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->scan_store));
    g_object_unref(page->scan_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->scan_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *stitles[8] = { "Started", "Status", "Target", "Project", "Findings", "Risk", "Duration", "Exit" };
    const int swidths[8] = { 170, 90, 240, 130, 170, 80, 80, 55 };
    for (int i = 0; i < 8; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(stitles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, swidths[i]);
        gtk_tree_view_column_set_expand(c, i == 2);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->scan_tree), c);
    }
    g_signal_connect(page->scan_tree, "row-activated", G_CALLBACK(on_scan_activated), page);
    GtkWidget *scan_scroll = ui_tree_scrolled(page->scan_tree);
    gtk_widget_set_size_request(scan_scroll, -1, 260);
    gtk_box_pack_start(GTK_BOX(scan_box), scan_scroll, TRUE, TRUE, 0);
    page->scan_empty = ui_muted("No scans saved yet. Configure an authorized target and start a scan; completed and cancelled scans are saved here with their logs and parsed results.");
    gtk_label_set_line_wrap(GTK_LABEL(page->scan_empty), TRUE);
    gtk_box_pack_start(GTK_BOX(scan_box), page->scan_empty, FALSE, FALSE, 4);
    page->scan_info = ui_label("", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(page->scan_info), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->scan_info), TRUE);
    gtk_box_pack_start(GTK_BOX(scan_box), page->scan_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Scan history", scan_box), TRUE, TRUE, 0);

    app_on(app, APP_EVENT_DATA, on_data_event, page);
    refresh_history(page);
    return outer;
}
