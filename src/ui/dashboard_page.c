#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *stat_values[6];
    GtkWidget *project_name;
    GtkWidget *project_meta;
    GtkWidget *tool_label;
    GtkWidget *scope_label;
    GtkWidget *recent_tree;
    GtkListStore *recent_store;
    GtkWidget *recent_empty;
    GtkWidget *recent_scroll;
} DashboardPage;

static void nav_clicked(GtkButton *button, gpointer user_data) {
    AppState *app = user_data;
    AppPage page = (AppPage)GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "page"));
    app_navigate(app, page);
}

static GtkWidget *nav_button(const char *label, const char *icon, AppPage page, gboolean primary, AppState *app) {
    GtkWidget *b = primary ? ui_primary_button(label, icon) : ui_button(label, icon);
    g_object_set_data(G_OBJECT(b), "page", GINT_TO_POINTER(page));
    g_signal_connect(b, "clicked", G_CALLBACK(nav_clicked), app);
    return b;
}

static GtkWidget *make_stat_tile(const char *label, const char *extra_class, GtkWidget **value_out) {
    GtkWidget *box = ui_vbox(2);
    ui_add_class(box, "stat-tile");
    if (extra_class) ui_add_class(box, extra_class);
    GtkWidget *value = ui_label("0", "stat-value");
    gtk_label_set_xalign(GTK_LABEL(value), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), value, FALSE, FALSE, 0);
    GtkWidget *lbl = ui_label(label, "stat-label");
    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);
    *value_out = value;
    return box;
}

static void refresh_dashboard(AppState *app, gpointer user_data) {
    DashboardPage *page = user_data;
    Project *proj = app_current_project(app);
    guint target_count = proj && proj->targets ? proj->targets->len : 0;
    guint scan_count = app->scans ? app->scans->len : 0;
    guint confirmed = 0, potential = 0, failed_scans = 0;
    for (guint i = 0; app->scans && i < app->scans->len; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        if (r->status && g_strcmp0(r->status, "failed") == 0) failed_scans++;
        if (r->result && r->result->findings) {
            for (guint k = 0; k < r->result->findings->len; k++) {
                InjectionFinding *f = g_ptr_array_index(r->result->findings, k);
                if (f->confirmed) confirmed++;
                else potential++;
            }
        }
    }
    guint hosts = app->config && app->config->scope ? app->config->scope->hosts->len : 0;
    guint tampers = app->tampers ? app->tampers->len : 0;
    char buf[64];
    g_snprintf(buf, sizeof(buf), "%u", target_count);
    gtk_label_set_text(GTK_LABEL(page->stat_values[0]), buf);
    g_snprintf(buf, sizeof(buf), "%u", scan_count);
    gtk_label_set_text(GTK_LABEL(page->stat_values[1]), buf);
    g_snprintf(buf, sizeof(buf), "%u", confirmed);
    gtk_label_set_text(GTK_LABEL(page->stat_values[2]), buf);
    g_snprintf(buf, sizeof(buf), "%u", potential);
    gtk_label_set_text(GTK_LABEL(page->stat_values[3]), buf);
    g_snprintf(buf, sizeof(buf), "%u", hosts);
    gtk_label_set_text(GTK_LABEL(page->stat_values[4]), buf);
    g_snprintf(buf, sizeof(buf), "%u", tampers);
    gtk_label_set_text(GTK_LABEL(page->stat_values[5]), buf);

    if (proj) {
        gtk_label_set_text(GTK_LABEL(page->project_name), proj->name ? proj->name : "Untitled project");
        char *meta = g_strdup_printf("%s  ·  %u target%s  ·  authorization %s", proj->description && *proj->description ? proj->description : "No description",
                                     target_count, target_count == 1 ? "" : "s",
                                     proj->authorization_declared ? "declared" : "not declared");
        gtk_label_set_text(GTK_LABEL(page->project_meta), meta);
        g_free(meta);
    } else {
        gtk_label_set_text(GTK_LABEL(page->project_name), "No active project");
        gtk_label_set_text(GTK_LABEL(page->project_meta), "Create a project in History & Projects.");
    }

    if (app->sqlmap && app->sqlmap->installed) {
        char *txt = g_strdup_printf("sqlmap %s detected at %s%s%s", app->sqlmap->version ? app->sqlmap->version : "?",
                                    app->sqlmap->executable_path ? app->sqlmap->executable_path : "?",
                                    app->sqlmap->python_version ? "  ·  Python " : "",
                                    app->sqlmap->python_version ? app->sqlmap->python_version : "");
        gtk_label_set_text(GTK_LABEL(page->tool_label), txt);
        g_free(txt);
    } else {
        char *txt = g_strdup_printf("sqlmap is not available: %s",
                                    app->sqlmap && app->sqlmap->error ? app->sqlmap->error : "not detected yet");
        gtk_label_set_text(GTK_LABEL(page->tool_label), txt);
        g_free(txt);
    }

    if (app->config) {
        char *scope = g_strdup_printf("%u host%s allowlisted  ·  Safe Mode %s  ·  decode depth %d",
                                      hosts, hosts == 1 ? "" : "s", app->config->safe_mode ? "ON" : "OFF", app->config->decode_depth);
        gtk_label_set_text(GTK_LABEL(page->scope_label), scope);
        g_free(scope);
    }

    gtk_list_store_clear(page->recent_store);
    guint shown = 0;
    for (guint i = 0; app->scans && i < app->scans->len && shown < 8; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        char *when = format_timestamp_iso(r->started_at);
        const char *risk = r->result && r->result->risk_level ? r->result->risk_level : "None";
        guint fcount = r->result && r->result->findings ? r->result->findings->len : 0;
        char *fc = g_strdup_printf("%u", fcount);
        char *dur = format_duration(r->duration_ms);
        GtkTreeIter iter;
        gtk_list_store_append(page->recent_store, &iter);
        gtk_list_store_set(page->recent_store, &iter,
                           0, when, 1, r->target_url ? r->target_url : "", 2, r->status ? r->status : "",
                           3, risk, 4, fc, 5, dur, 6, r->id, -1);
        g_free(when); g_free(fc); g_free(dur);
        shown++;
    }
    gboolean has = shown > 0;
    gtk_widget_set_visible(page->recent_tree, has);
    gtk_widget_set_visible(page->recent_scroll, has);
    gtk_widget_set_visible(page->recent_empty, !has);
}

static void recent_row_activated(GtkTreeView *tree, GtkTreePath *path, GtkTreeViewColumn *col, gpointer user_data) {
    (void)col;
    DashboardPage *page = user_data;
    GtkTreeModel *model = gtk_tree_view_get_model(tree);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter(model, &iter, path)) {
        char *id = NULL;
        gtk_tree_model_get(model, &iter, 6, &id, -1);
        if (id) results_select_scan(page->app, id);
        g_free(id);
    }
}

GtkWidget *dashboard_page_new(AppState *app) {
    DashboardPage *page = g_new0(DashboardPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(14);
    ui_add_class(content, "page-content");
    GtkWidget *scroll = ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_box_pack_start(GTK_BOX(outer), scroll, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Dashboard",
        "A local console for the official sqlmap CLI. Every scan requires explicit authorization and is checked by the Scope Guard."), FALSE, FALSE, 0);

    /* Project summary card */
    GtkWidget *proj_box = ui_vbox(6);
    page->project_name = ui_section_title("No active project");
    page->project_meta = ui_muted("");
    gtk_box_pack_start(GTK_BOX(proj_box), page->project_name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_box), page->project_meta, FALSE, FALSE, 0);
    GtkWidget *proj_actions = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Start New Scan", "media-playback-start-symbolic", PAGE_SCAN_CONFIG, TRUE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Add Target", "list-add-symbolic", PAGE_TARGETS, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Analyze Request", "text-x-generic-symbolic", PAGE_ANALYZER, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Discover Forms", "view-list-symbolic", PAGE_FORMS, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Generate Report", "document-save-symbolic", PAGE_REPORTS, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_actions), nav_button("Manage Projects", "document-open-recent-symbolic", PAGE_HISTORY, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(proj_box), proj_actions, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card(NULL, proj_box), FALSE, FALSE, 0);

    /* Stats row */
    GtkWidget *stats = gtk_grid_new();
    gtk_grid_set_column_spacing(GTK_GRID(stats), 10);
    gtk_grid_set_row_spacing(GTK_GRID(stats), 10);
    gtk_grid_set_column_homogeneous(GTK_GRID(stats), TRUE);
    const char *labels[6] = { "Project targets", "Recorded scans", "Confirmed findings", "Potential findings", "Allowlisted hosts", "Tamper scripts" };
    const char *classes[6] = { NULL, NULL, "bad", "warn", NULL, NULL };
    for (int i = 0; i < 6; i++) {
        GtkWidget *tile = make_stat_tile(labels[i], classes[i], &page->stat_values[i]);
        gtk_grid_attach(GTK_GRID(stats), tile, i, 0, 1, 1);
    }
    gtk_box_pack_start(GTK_BOX(content), stats, FALSE, FALSE, 0);

    /* Two columns: recent scans and environment */
    GtkWidget *cols = ui_hbox(12);
    gtk_box_pack_start(GTK_BOX(content), cols, TRUE, TRUE, 0);

    /* Recent scans */
    GtkWidget *recent_box = ui_vbox(8);
    GtkWidget *recent_header = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(recent_header), ui_section_title("Recent scans"), FALSE, FALSE, 0);
    GtkWidget *recent_actions = ui_hbox(6);
    gtk_box_pack_end(GTK_BOX(recent_actions), nav_button("Results", NULL, PAGE_RESULTS, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(recent_actions), nav_button("History", NULL, PAGE_HISTORY, FALSE, app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(recent_header), recent_actions, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(recent_box), recent_header, FALSE, FALSE, 0);

    page->recent_store = gtk_list_store_new(7, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->recent_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->recent_store));
    g_object_unref(page->recent_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->recent_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *titles[6] = { "Started", "Target", "Status", "Risk", "Findings", "Duration" };
    for (int i = 0; i < 6; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i == 1);
        gtk_tree_view_column_set_min_width(c, i == 1 ? 180 : 78);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->recent_tree), c);
    }
    g_signal_connect(page->recent_tree, "row-activated", G_CALLBACK(recent_row_activated), page);
    page->recent_scroll = ui_tree_scrolled(page->recent_tree);
    gtk_widget_set_size_request(page->recent_scroll, -1, 190);
    gtk_box_pack_start(GTK_BOX(recent_box), page->recent_scroll, TRUE, TRUE, 0);
    page->recent_empty = ui_muted("No scans yet. Configure options in Scan Configuration, then start a scan with explicit authorization.");
    gtk_box_pack_start(GTK_BOX(recent_box), page->recent_empty, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(cols), ui_card("Recent scan activity", recent_box), TRUE, TRUE, 0);

    /* Environment / safety column */
    GtkWidget *env_box = ui_vbox(10);
    GtkWidget *tool_title = ui_label("sqlmap engine", "field-label");
    gtk_box_pack_start(GTK_BOX(env_box), tool_title, FALSE, FALSE, 0);
    page->tool_label = ui_muted("Detecting sqlmap...");
    gtk_box_pack_start(GTK_BOX(env_box), page->tool_label, FALSE, FALSE, 0);
    GtkWidget *scope_title = ui_label("Protection status", "field-label");
    gtk_box_pack_start(GTK_BOX(env_box), scope_title, FALSE, FALSE, 6);
    page->scope_label = ui_muted("");
    gtk_box_pack_start(GTK_BOX(env_box), page->scope_label, FALSE, FALSE, 0);
    GtkWidget *callout = ui_label("Scans only run after you confirm authorization. The Scope Guard blocks non-allowlisted hosts, restricted IP ranges and unapproved redirects. Safe Mode blocks dangerous options.", "callout info");
    gtk_label_set_line_wrap(GTK_LABEL(callout), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(callout), 60);
    gtk_box_pack_start(GTK_BOX(env_box), callout, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(env_box), nav_button("Configure Engine & Scope", "emblem-system-symbolic", PAGE_SETTINGS, FALSE, app), FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(cols), ui_card("Environment", env_box), FALSE, FALSE, 0);

    app_on(app, APP_EVENT_DATA, refresh_dashboard, page);
    app_on(app, APP_EVENT_CONFIG, refresh_dashboard, page);
    refresh_dashboard(app, page);
    return outer;
}
