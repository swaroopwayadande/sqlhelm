#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    AppState *app;
    GtkWidget *scan_combo;
    gboolean updating_combo;
    GtkWidget *risk_badge;
    GtkWidget *status_badge;
    GtkWidget *summary_label;
    GtkWidget *meta_label;
    GtkWidget *notice_label;
    GtkWidget *notebook;
    GtkWidget *open_report_button;

    GtkWidget *findings_tree;
    GtkListStore *findings_store;
    GtkWidget *findings_empty;
    GtkWidget *finding_detail;

    GtkWidget *info_view;
    GtkWidget *failures_view;

    GtkWidget *enum_tree;
    GtkListStore *enum_store;
    GtkWidget *enum_empty;
    GtkWidget *enum_summary;

    GtkWidget *evidence_tree;
    GtkListStore *evidence_store;
    GtkWidget *evidence_view;
    GtkWidget *evidence_empty;

    GtkWidget *raw_view;
    ScanRun *shown_run;
    gboolean refreshing;
} ResultsPage;

static const char *status_kind(const char *status) {
    if (!status) return "neutral";
    if (g_strcmp0(status, "finished") == 0) return "success";
    if (g_strcmp0(status, "running") == 0) return "info";
    if (g_strcmp0(status, "cancelled") == 0) return "warning";
    if (g_strcmp0(status, "failed") == 0) return "danger";
    return "neutral";
}

static const char *risk_kind(const char *risk) {
    if (!risk) return "neutral";
    if (g_strcmp0(risk, "Critical") == 0 || g_strcmp0(risk, "High") == 0) return "danger";
    if (g_strcmp0(risk, "Medium") == 0) return "warning";
    if (g_strcmp0(risk, "Low") == 0) return "info";
    return "neutral";
}

static void set_view_if_changed(GtkWidget *view, const char *text) {
    char *current = ui_text_view_get_text(view);
    if (g_strcmp0(current, text ? text : "") != 0) ui_text_view_set_text(view, text ? text : "");
    g_free(current);
}

/* ------------------------------------------------------------------------- */
/* Detail panes                                                              */
/* ------------------------------------------------------------------------- */

static void update_finding_detail(ResultsPage *page) {
    ScanRun *run = page->shown_run;
    ScanResult *res = run ? run->result : NULL;
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->findings_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!res || !gtk_tree_selection_get_selected(sel, &model, &iter)) {
        ui_text_view_set_text(page->finding_detail,
                              "Select a finding to see its parameter, technique, payload and evidence as captured from sqlmap output.");
        return;
    }
    char *idx_str = NULL;
    gtk_tree_model_get(model, &iter, 6, &idx_str, -1);
    int idx = idx_str ? atoi(idx_str) : -1;
    g_free(idx_str);
    if (idx < 0 || !res->findings || (guint)idx >= res->findings->len) return;
    InjectionFinding *f = g_ptr_array_index(res->findings, idx);
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Status:    %s\n", f->confirmed ? "CONFIRMED by sqlmap's final injection summary" : "POTENTIAL (reported during testing, not confirmed in a final summary)");
    g_string_append_printf(s, "Parameter: %s\n", f->parameter ? f->parameter : "(unknown)");
    g_string_append_printf(s, "Location:  %s\n", f->location ? f->location : "(unknown)");
    g_string_append_printf(s, "Technique: %s\n", f->technique && *f->technique ? f->technique : "(not captured)");
    g_string_append_printf(s, "Title:     %s\n", f->title ? f->title : "(none)");
    g_string_append_printf(s, "Payload:   %s\n", f->payload && *f->payload ? f->payload : "(not captured)");
    g_string_append(s, "\nEvidence:\n");
    g_string_append(s, f->evidence && *f->evidence ? f->evidence : "(no evidence captured)");
    g_string_append_c(s, '\n');
    ui_text_view_set_text(page->finding_detail, s->str);
    g_string_free(s, TRUE);
}

static void update_evidence_view(ResultsPage *page) {
    ScanRun *run = page->shown_run;
    ScanResult *res = run ? run->result : NULL;
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->evidence_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!res || !gtk_tree_selection_get_selected(sel, &model, &iter)) {
        ui_text_view_set_text(page->evidence_view, "Select an evidence item to view its content.");
        return;
    }
    char *idx_str = NULL;
    gtk_tree_model_get(model, &iter, 1, &idx_str, -1);
    int idx = idx_str ? atoi(idx_str) : -1;
    g_free(idx_str);
    if (idx < 0 || !res->evidence || (guint)idx >= res->evidence->len) return;
    EvidenceItem *e = g_ptr_array_index(res->evidence, idx);
    ui_text_view_set_text(page->evidence_view, e->content ? e->content : "");
}

static void on_finding_selection(GtkTreeSelection *sel, gpointer user_data) {
    (void)sel;
    update_finding_detail(user_data);
}

static void on_evidence_selection(GtkTreeSelection *sel, gpointer user_data) {
    (void)sel;
    update_evidence_view(user_data);
}

/* ------------------------------------------------------------------------- */
/* Population                                                                */
/* ------------------------------------------------------------------------- */

static void clear_results_view(ResultsPage *page, const char *message) {
    page->shown_run = NULL;
    gtk_list_store_clear(page->findings_store);
    gtk_list_store_clear(page->enum_store);
    gtk_list_store_clear(page->evidence_store);
    gtk_widget_set_visible(page->findings_tree, FALSE);
    gtk_widget_set_visible(page->findings_empty, TRUE);
    gtk_label_set_text(GTK_LABEL(page->findings_empty), message ? message : "No findings.");
    gtk_widget_set_visible(page->enum_tree, FALSE);
    gtk_widget_set_visible(page->enum_empty, TRUE);
    gtk_label_set_text(GTK_LABEL(page->enum_empty), message ? message : "No enumeration data.");
    gtk_widget_set_visible(page->evidence_tree, FALSE);
    gtk_widget_set_visible(page->evidence_empty, TRUE);
    gtk_label_set_text(GTK_LABEL(page->evidence_empty), message ? message : "No evidence captured.");
    set_view_if_changed(page->info_view, "");
    set_view_if_changed(page->failures_view, "");
    set_view_if_changed(page->raw_view, "");
    gtk_label_set_text(GTK_LABEL(page->enum_summary), "");
    gtk_label_set_text(GTK_LABEL(page->meta_label), "");
    gtk_widget_set_sensitive(page->open_report_button, FALSE);
    update_finding_detail(page);
    update_evidence_view(page);
}

static void populate_results(ResultsPage *page, ScanRun *run) {
    ScanResult *res = run->result;
    if (!res) {
        clear_results_view(page, run->status && g_strcmp0(run->status, "running") == 0
                                     ? "This scan is still running. Findings will be parsed from the real output when it finishes."
                                     : "No parsed result is available for this scan.");
        page->shown_run = run;
        gtk_widget_set_sensitive(page->open_report_button, FALSE);
        char *raw = scan_run_load_output(run, page->app->config->data_dir, NULL);
        if (raw) {
            set_view_if_changed(page->raw_view, raw);
            g_free(raw);
        }
        return;
    }
    page->shown_run = run;
    gtk_widget_set_sensitive(page->open_report_button, TRUE);

    guint confirmed = 0, potential = 0;
    for (guint i = 0; res->findings && i < res->findings->len; i++) {
        InjectionFinding *f = g_ptr_array_index(res->findings, i);
        GtkTreeIter iter;
        char *idx = g_strdup_printf("%u", i);
        gtk_list_store_append(page->findings_store, &iter);
        gtk_list_store_set(page->findings_store, &iter,
                           0, f->confirmed ? "CONFIRMED" : "POTENTIAL",
                           1, f->parameter ? f->parameter : "",
                           2, f->location ? f->location : "",
                           3, f->technique && *f->technique ? f->technique : "—",
                           4, f->title ? f->title : "",
                           5, f->payload ? f->payload : "",
                           6, idx, -1);
        g_free(idx);
        if (f->confirmed) confirmed++;
        else potential++;
    }
    gboolean has_findings = res->findings && res->findings->len > 0;
    gtk_widget_set_visible(page->findings_tree, has_findings);
    gtk_widget_set_visible(page->findings_empty, !has_findings);
    gtk_label_set_text(GTK_LABEL(page->findings_empty),
                       "sqlmap did not report any injection point for this scan. Review the raw output and failed checks; absence of a finding is not proof of safety.");
    if (has_findings) {
        GtkTreePath *path = gtk_tree_path_new_first();
        gtk_tree_selection_select_path(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->findings_tree)), path);
        gtk_tree_path_free(path);
    }
    update_finding_detail(page);

    /* Info lines */
    GString *info = g_string_new(NULL);
    for (guint i = 0; res->info_lines && i < res->info_lines->len; i++) {
        g_string_append_printf(info, "• %s\n", (char *)g_ptr_array_index(res->info_lines, i));
    }
    set_view_if_changed(page->info_view, info->len ? info->str : "No informational notes were extracted from this scan.");

    /* Failures */
    GString *fail = g_string_new(NULL);
    for (guint i = 0; res->failures && i < res->failures->len; i++) {
        g_string_append_printf(fail, "• %s\n", (char *)g_ptr_array_index(res->failures, i));
    }
    set_view_if_changed(page->failures_view, fail->len ? fail->str : "No failed checks were recorded in the sqlmap output.");
    g_string_free(fail, TRUE);

    /* Enumeration */
    guint db_count = res->databases ? res->databases->len : 0;
    guint table_count = res->tables ? res->tables->len : 0;
    guint col_count = res->columns ? res->columns->len : 0;
    for (guint i = 0; res->databases && i < res->databases->len; i++) {
        GtkTreeIter iter;
        gtk_list_store_append(page->enum_store, &iter);
        gtk_list_store_set(page->enum_store, &iter, 0, "Database", 1, (char *)g_ptr_array_index(res->databases, i),
                           2, "", 3, "", 4, "", -1);
    }
    for (guint i = 0; res->tables && i < res->tables->len; i++) {
        TableRef *t = g_ptr_array_index(res->tables, i);
        GtkTreeIter iter;
        gtk_list_store_append(page->enum_store, &iter);
        gtk_list_store_set(page->enum_store, &iter, 0, "Table", 1, t->database ? t->database : "",
                           2, t->table ? t->table : "", 3, "", 4, "", -1);
    }
    for (guint i = 0; res->columns && i < res->columns->len; i++) {
        ColumnRef *c = g_ptr_array_index(res->columns, i);
        GtkTreeIter iter;
        gtk_list_store_append(page->enum_store, &iter);
        gtk_list_store_set(page->enum_store, &iter, 0, "Column", 1, c->database ? c->database : "",
                           2, c->table ? c->table : "", 3, c->column ? c->column : "", 4, c->type ? c->type : "", -1);
    }
    gboolean has_enum = db_count + table_count + col_count > 0;
    gtk_widget_set_visible(page->enum_tree, has_enum);
    gtk_widget_set_visible(page->enum_empty, !has_enum);
    gtk_label_set_text(GTK_LABEL(page->enum_empty),
                       "No database, table or column enumeration was extracted. Enable enumeration options in Scan Configuration (e.g. --dbs, --tables, --columns) and re-run an authorized scan.");
    char *esum = g_strdup_printf("%u database%s  ·  %u table%s  ·  %u column%s extracted from sqlmap output",
                                 db_count, db_count == 1 ? "" : "s", table_count, table_count == 1 ? "" : "s",
                                 col_count, col_count == 1 ? "" : "s");
    gtk_label_set_text(GTK_LABEL(page->enum_summary), esum);
    g_free(esum);

    /* Evidence */
    for (guint i = 0; res->evidence && i < res->evidence->len; i++) {
        EvidenceItem *e = g_ptr_array_index(res->evidence, i);
        GtkTreeIter iter;
        char *idx = g_strdup_printf("%u", i);
        gtk_list_store_append(page->evidence_store, &iter);
        gtk_list_store_set(page->evidence_store, &iter, 0, e->label ? e->label : "Evidence", 1, idx, -1);
        g_free(idx);
    }
    gboolean has_ev = res->evidence && res->evidence->len > 0;
    gtk_widget_set_visible(page->evidence_tree, has_ev);
    gtk_widget_set_visible(page->evidence_empty, !has_ev);
    if (has_ev) {
        GtkTreePath *path = gtk_tree_path_new_first();
        gtk_tree_selection_select_path(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->evidence_tree)), path);
        gtk_tree_path_free(path);
    }
    update_evidence_view(page);

    /* Raw output */
    char *raw = scan_run_load_output(run, page->app->config->data_dir, NULL);
    set_view_if_changed(page->raw_view, raw ? raw : "");
    g_free(raw);

    /* Header summary */
    char *sum = g_strdup_printf("%u confirmed finding%s  ·  %u potential  ·  %u informational line%s  ·  %u failed check%s  ·  %s",
                                confirmed, confirmed == 1 ? "" : "s", potential,
                                res->info_lines ? res->info_lines->len : 0, (res->info_lines ? res->info_lines->len : 0) == 1 ? "" : "s",
                                res->failures ? res->failures->len : 0, (res->failures ? res->failures->len : 0) == 1 ? "" : "s",
                                res->http_requests > 0 ? "" : "no HTTP request count captured");
    if (res->http_requests > 0) {
        char *sum2 = g_strdup_printf("%u confirmed finding%s  ·  %u potential  ·  %u informational line%s  ·  %u failed check%s  ·  %d HTTP request%s reported by sqlmap",
                                     confirmed, confirmed == 1 ? "" : "s", potential,
                                     res->info_lines ? res->info_lines->len : 0, (res->info_lines ? res->info_lines->len : 0) == 1 ? "" : "s",
                                     res->failures ? res->failures->len : 0, (res->failures ? res->failures->len : 0) == 1 ? "" : "s",
                                     res->http_requests, res->http_requests == 1 ? "" : "s");
        g_free(sum);
        sum = sum2;
    }
    gtk_label_set_text(GTK_LABEL(page->summary_label), sum);
    g_free(sum);

    GString *meta = g_string_new(NULL);
    g_string_append_printf(meta, "Target: %s\n", run->target_url && *run->target_url ? run->target_url : (res->target_url ? res->target_url : "(unknown)"));
    g_string_append_printf(meta, "DBMS: %s  ·  Web server OS: %s  ·  Current DB: %s  ·  Current user: %s\n",
                           res->dbms ? res->dbms : "—", res->web_server ? res->web_server : "—",
                           res->current_db ? res->current_db : "—", res->current_user ? res->current_user : "—");
    if (res->banner && *res->banner) g_string_append_printf(meta, "Banner: %s\n", res->banner);
    if (run->error_message && *run->error_message) g_string_append_printf(meta, "Run message: %s\n", run->error_message);
    if (run->output_dir && *run->output_dir) g_string_append_printf(meta, "sqlmap output directory: %s\n", run->output_dir);
    gtk_label_set_text(GTK_LABEL(page->meta_label), meta->str);
    g_string_free(meta, TRUE);
}

/* ------------------------------------------------------------------------- */
/* Scan selection                                                            */
/* ------------------------------------------------------------------------- */

static ScanRun *selected_run(ResultsPage *page) {
    AppState *app = page->app;
    if (!app->scans || app->scans->len == 0) return NULL;
    if (app->results_scan_id) {
        ScanRun *r = app_find_scan(app, app->results_scan_id);
        if (r) return r;
    }
    return NULL;
}

static void refresh_results(ResultsPage *page, gboolean rebuild_combo) {
    AppState *app = page->app;
    page->refreshing = TRUE;

    if (rebuild_combo) {
        page->updating_combo = TRUE;
        gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->scan_combo));
        for (guint i = 0; app->scans && i < app->scans->len; i++) {
            ScanRun *r = g_ptr_array_index(app->scans, i);
            char *when = format_timestamp_iso(r->started_at);
            char *label = g_strdup_printf("%s  ·  %s  ·  %s", when ? when : "", r->status ? r->status : "?",
                                          r->target_url && *r->target_url ? r->target_url : "(no target)");
            gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->scan_combo), label);
            g_free(label);
            g_free(when);
        }
        page->updating_combo = FALSE;
    }

    ScanRun *run = selected_run(page);
    if (!run && app->scans && app->scans->len > 0) {
        run = g_ptr_array_index(app->scans, 0);
        g_free(app->results_scan_id);
        app->results_scan_id = g_strdup(run->id);
    }
    if (rebuild_combo && app->scans) {
        page->updating_combo = TRUE;
        int active = -1;
        for (guint i = 0; i < app->scans->len; i++) {
            ScanRun *r = g_ptr_array_index(app->scans, i);
            if (run && g_strcmp0(r->id, run->id) == 0) { active = (int)i; break; }
        }
        gtk_combo_box_set_active(GTK_COMBO_BOX(page->scan_combo), active);
        page->updating_combo = FALSE;
    }

    if (!run) {
        ui_badge_set(page->risk_badge, "RISK: —", "neutral");
        ui_badge_set(page->status_badge, "NO SCANS", "neutral");
        gtk_label_set_text(GTK_LABEL(page->summary_label), "No scans recorded yet. Configure and start a scan from Scan Configuration or Scan Execution.");
        gtk_label_set_text(GTK_LABEL(page->notice_label), "Findings are parsed only from actual sqlmap stdout/stderr and artifacts. Nothing is inferred or invented.");
        clear_results_view(page, "No scan selected.");
        page->refreshing = FALSE;
        return;
    }

    char *when = format_timestamp_iso(run->started_at);
    char *dur = format_duration(run->duration_ms);
    char *notice = g_strdup_printf("Started %s  ·  Duration %s  ·  Exit %s  ·  Scan ID %s",
                                   when ? when : "?", dur ? dur : "?",
                                   run->exit_code_valid ? (run->exit_code == 0 ? "0 (success)" : "non-zero") : "not recorded",
                                   run->id ? run->id : "?");
    gtk_label_set_text(GTK_LABEL(page->notice_label), notice);
    g_free(notice);
    g_free(when);
    g_free(dur);

    if (run->status) {
        char *up = g_ascii_strup(run->status, -1);
        ui_badge_set(page->status_badge, up, status_kind(run->status));
        g_free(up);
    } else {
        ui_badge_set(page->status_badge, "UNKNOWN", "neutral");
    }

    if (!run->result && run->status && g_strcmp0(run->status, "running") != 0) {
        char *raw = scan_run_load_output(run, app->config->data_dir, NULL);
        if (raw) {
            run->result = results_parse(raw, run->output_dir);
            g_free(raw);
            if (run->id && app->config->data_dir) scan_run_save(run, app->config->data_dir, NULL);
        }
    }

    if (run->result) {
        const char *risk = run->result->risk_level ? run->result->risk_level : "None";
        char *rtext = g_strdup_printf("RISK: %s", risk);
        ui_badge_set(page->risk_badge, rtext, risk_kind(risk));
        g_free(rtext);
    } else {
        ui_badge_set(page->risk_badge, "RISK: —", "neutral");
    }

    if (!run->result) {
        char *sum = NULL;
        if (run->status && g_strcmp0(run->status, "running") == 0) {
            sum = g_strdup("Scan in progress — live output is streaming in Scan Execution. Parsed results will appear here when the scan finishes.");
        } else {
            sum = g_strdup("No parsed result is available for this scan.");
        }
        gtk_label_set_text(GTK_LABEL(page->summary_label), sum);
        g_free(sum);
        clear_results_view(page, NULL);
        page->shown_run = run;
        char *raw = scan_run_load_output(run, app->config->data_dir, NULL);
        if (raw) {
            set_view_if_changed(page->raw_view, raw);
            g_free(raw);
        }
        GString *meta = g_string_new(NULL);
        g_string_append_printf(meta, "Target: %s\n", run->target_url && *run->target_url ? run->target_url : "(unknown)");
        if (run->error_message && *run->error_message) g_string_append_printf(meta, "Run message: %s\n", run->error_message);
        gtk_label_set_text(GTK_LABEL(page->meta_label), meta->str);
        g_string_free(meta, TRUE);
        page->refreshing = FALSE;
        return;
    }

    populate_results(page, run);
    page->refreshing = FALSE;
}

static void on_scan_combo_changed(GtkComboBox *combo, gpointer user_data) {
    ResultsPage *page = user_data;
    if (page->updating_combo) return;
    int idx = gtk_combo_box_get_active(combo);
    AppState *app = page->app;
    if (idx < 0 || !app->scans || (guint)idx >= app->scans->len) return;
    ScanRun *run = g_ptr_array_index(app->scans, idx);
    g_free(app->results_scan_id);
    app->results_scan_id = g_strdup(run->id);
    refresh_results(page, FALSE);
}

static void on_refresh_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    refresh_results(user_data, TRUE);
}

static void on_data_event(AppState *app, gpointer user_data) {
    (void)app;
    ResultsPage *page = user_data;
    if (page->refreshing) return;
    refresh_results(page, TRUE);
}

static void on_open_report_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ResultsPage *page = user_data;
    ScanRun *run = page->shown_run;
    if (!run) {
        app_notify(page->app, "warning", "Select a scan first.");
        return;
    }
    reports_select_scan(page->app, run->id);
}

static void on_copy_raw_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ResultsPage *page = user_data;
    char *raw = ui_text_view_get_text(page->raw_view);
    if (!*raw) {
        app_notify(page->app, "warning", "No raw output to copy.");
        g_free(raw);
        return;
    }
    ui_copy_text(page->app->window, raw);
    app_notify(page->app, "info", "Raw sqlmap output copied to clipboard.");
    g_free(raw);
}

static void on_export_raw_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ResultsPage *page = user_data;
    ScanRun *run = page->shown_run;
    if (!run) {
        app_notify(page->app, "warning", "Select a scan first.");
        return;
    }
    char *raw = scan_run_load_output(run, page->app->config->data_dir, NULL);
    if (!raw) raw = g_strdup("");
    const char *patterns[] = { "*.log", "*.txt", "*", NULL };
    char *suggested = g_strdup_printf("sqlmap-output-%s.log", run->id ? run->id : "scan");
    char *path = ui_choose_save_file(page->app->window, "Save raw sqlmap output", suggested, "Log files", patterns);
    g_free(suggested);
    if (!path) {
        g_free(raw);
        return;
    }
    GError *err = NULL;
    if (file_write_all(path, raw, strlen(raw), &err)) {
        app_notify(page->app, "success", "Raw output saved to %s", path);
    } else {
        ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not save output", err ? err->message : "Write failed");
        g_clear_error(&err);
    }
    g_free(raw);
    g_free(path);
}

static void on_notebook_switch(GtkNotebook *nb, GtkWidget *widget, guint num, gpointer user_data) {
    (void)nb; (void)widget;
    ResultsPage *page = user_data;
    /* Raw tab index is 5: refresh on demand in case the log was updated. */
    if (num == 5 && page->shown_run) {
        char *raw = scan_run_load_output(page->shown_run, page->app->config->data_dir, NULL);
        if (raw) {
            set_view_if_changed(page->raw_view, raw);
            g_free(raw);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Cross-page entry                                                          */
/* ------------------------------------------------------------------------- */

void results_select_scan(AppState *app, const char *scan_id) {
    if (!app) return;
    g_free(app->results_scan_id);
    app->results_scan_id = scan_id ? g_strdup(scan_id) : NULL;
    app_navigate(app, PAGE_RESULTS);
}

/* ------------------------------------------------------------------------- */
/* Page construction                                                         */
/* ------------------------------------------------------------------------- */

static GtkWidget *build_findings_tab(ResultsPage *page) {
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 12, 12, 12, 12);
    page->findings_store = gtk_list_store_new(7, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                              G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->findings_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->findings_store));
    g_object_unref(page->findings_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->findings_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *titles[6] = { "Status", "Parameter", "Location", "Technique", "Title", "Payload" };
    const int widths[6] = { 100, 120, 110, 130, 200, 260 };
    for (int i = 0; i < 6; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, widths[i]);
        gtk_tree_view_column_set_expand(c, i == 4 || i == 5);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->findings_tree), c);
    }
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->findings_tree)), "changed", G_CALLBACK(on_finding_selection), page);
    GtkWidget *tree_scroll = ui_tree_scrolled(page->findings_tree);
    gtk_widget_set_size_request(tree_scroll, -1, 190);
    gtk_box_pack_start(GTK_BOX(box), tree_scroll, TRUE, TRUE, 0);
    page->findings_empty = ui_muted("No findings.");
    gtk_label_set_line_wrap(GTK_LABEL(page->findings_empty), TRUE);
    gtk_box_pack_start(GTK_BOX(box), page->findings_empty, FALSE, FALSE, 4);
    GtkWidget *legend = ui_muted("CONFIRMED = listed in sqlmap's final injection summary.  POTENTIAL = reported injectable during testing without a final summary confirming it. Only real sqlmap output is shown.");
    gtk_label_set_line_wrap(GTK_LABEL(legend), TRUE);
    gtk_box_pack_start(GTK_BOX(box), legend, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Finding detail & evidence", "field-label"), FALSE, FALSE, 4);
    page->finding_detail = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->finding_detail, -1, 170);
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(page->finding_detail, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    return box;
}

static GtkWidget *build_text_tab(ResultsPage *page, GtkWidget **view_out) {
    (void)page;
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 12, 12, 12, 12);
    GtkWidget *view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(view, -1, 300);
    *view_out = view;
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    return box;
}

static GtkWidget *build_enum_tab(ResultsPage *page) {
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 12, 12, 12, 12);
    page->enum_summary = ui_label("", "muted");
    gtk_box_pack_start(GTK_BOX(box), page->enum_summary, FALSE, FALSE, 0);
    page->enum_store = gtk_list_store_new(5, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->enum_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->enum_store));
    g_object_unref(page->enum_store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->enum_tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *titles[5] = { "Kind", "Database", "Table", "Column", "Type" };
    const int widths[5] = { 90, 150, 170, 180, 140 };
    for (int i = 0; i < 5; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, widths[i]);
        gtk_tree_view_column_set_expand(c, i == 3);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->enum_tree), c);
    }
    GtkWidget *tree_scroll = ui_tree_scrolled(page->enum_tree);
    gtk_widget_set_size_request(tree_scroll, -1, 300);
    gtk_box_pack_start(GTK_BOX(box), tree_scroll, TRUE, TRUE, 0);
    page->enum_empty = ui_muted("No enumeration data.");
    gtk_label_set_line_wrap(GTK_LABEL(page->enum_empty), TRUE);
    gtk_box_pack_start(GTK_BOX(box), page->enum_empty, FALSE, FALSE, 4);
    return box;
}

static GtkWidget *build_evidence_tab(ResultsPage *page) {
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 12, 12, 12, 12);
    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    page->evidence_store = gtk_list_store_new(2, G_TYPE_STRING, G_TYPE_STRING);
    page->evidence_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->evidence_store));
    g_object_unref(page->evidence_store);
    GtkCellRenderer *r = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes("Evidence item", r, "text", 0, NULL);
    gtk_tree_view_column_set_expand(c, TRUE);
    gtk_tree_view_append_column(GTK_TREE_VIEW(page->evidence_tree), c);
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->evidence_tree)), "changed", G_CALLBACK(on_evidence_selection), page);
    gtk_paned_pack1(GTK_PANED(paned), ui_tree_scrolled(page->evidence_tree), FALSE, TRUE);
    gtk_widget_set_size_request(paned, -1, 320);
    page->evidence_view = ui_text_view(FALSE, TRUE);
    gtk_paned_pack2(GTK_PANED(paned), ui_scrolled(page->evidence_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE);
    gtk_box_pack_start(GTK_BOX(box), paned, TRUE, TRUE, 0);
    page->evidence_empty = ui_muted("No evidence captured.");
    gtk_label_set_line_wrap(GTK_LABEL(page->evidence_empty), TRUE);
    gtk_box_pack_start(GTK_BOX(box), page->evidence_empty, FALSE, FALSE, 4);
    return box;
}

static GtkWidget *build_raw_tab(ResultsPage *page) {
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 12, 12, 12, 12);
    GtkWidget *row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(row), ui_label("Raw sqlmap output (stdout + stderr as captured, saved in the scan record)", "field-label"), FALSE, FALSE, 0);
    GtkWidget *copy_btn = ui_button("Copy", "edit-copy-symbolic");
    g_signal_connect(copy_btn, "clicked", G_CALLBACK(on_copy_raw_clicked), page);
    gtk_box_pack_end(GTK_BOX(row), copy_btn, FALSE, FALSE, 0);
    GtkWidget *export_btn = ui_button("Save As...", "document-save-symbolic");
    g_signal_connect(export_btn, "clicked", G_CALLBACK(on_export_raw_clicked), page);
    gtk_box_pack_end(GTK_BOX(row), export_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
    page->raw_view = ui_text_view(FALSE, TRUE);
    ui_add_class(page->raw_view, "output-view");
    gtk_widget_set_size_request(page->raw_view, -1, 330);
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(page->raw_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    return box;
}

GtkWidget *results_view_page_new(AppState *app) {
    ResultsPage *page = g_new0(ResultsPage, 1);
    page->app = app;

    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Results Explorer",
        "Every finding, database, table, column and evidence item shown here is parsed from the real output and artifacts of a sqlmap scan. Confirmed and potential findings are kept distinct."), FALSE, FALSE, 0);

    GtkWidget *top = ui_vbox(8);
    GtkWidget *row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(row), ui_label("Scan", "field-label"), FALSE, FALSE, 0);
    page->scan_combo = gtk_combo_box_text_new();
    gtk_widget_set_hexpand(page->scan_combo, TRUE);
    g_signal_connect(page->scan_combo, "changed", G_CALLBACK(on_scan_combo_changed), page);
    gtk_box_pack_start(GTK_BOX(row), page->scan_combo, TRUE, TRUE, 0);
    page->status_badge = ui_badge("NO SCANS", "neutral");
    gtk_box_pack_start(GTK_BOX(row), page->status_badge, FALSE, FALSE, 0);
    page->risk_badge = ui_badge("RISK: —", "neutral");
    gtk_box_pack_start(GTK_BOX(row), page->risk_badge, FALSE, FALSE, 0);
    GtkWidget *refresh_btn = ui_button("Refresh", "view-refresh-symbolic");
    g_signal_connect(refresh_btn, "clicked", G_CALLBACK(on_refresh_clicked), page);
    gtk_box_pack_start(GTK_BOX(row), refresh_btn, FALSE, FALSE, 0);
    page->open_report_button = ui_primary_button("Open Report", "x-office-document-symbolic");
    g_signal_connect(page->open_report_button, "clicked", G_CALLBACK(on_open_report_clicked), page);
    gtk_box_pack_start(GTK_BOX(row), page->open_report_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), row, FALSE, FALSE, 0);

    page->summary_label = ui_label("No scans recorded yet.", NULL);
    gtk_label_set_line_wrap(GTK_LABEL(page->summary_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->summary_label), TRUE);
    gtk_box_pack_start(GTK_BOX(top), page->summary_label, FALSE, FALSE, 0);
    page->meta_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->meta_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->meta_label), TRUE);
    gtk_box_pack_start(GTK_BOX(top), page->meta_label, FALSE, FALSE, 0);
    page->notice_label = ui_label("", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(page->notice_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->notice_label), TRUE);
    gtk_box_pack_start(GTK_BOX(top), page->notice_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Selected scan", top), FALSE, FALSE, 0);

    GtkWidget *nb_box = ui_vbox(0);
    page->notebook = ui_notebook();
    ui_notebook_append(page->notebook, build_findings_tab(page), "Findings");
    ui_notebook_append(page->notebook, build_text_tab(page, &page->info_view), "Informational");
    ui_notebook_append(page->notebook, build_enum_tab(page), "Enumeration");
    ui_notebook_append(page->notebook, build_evidence_tab(page), "Evidence");
    ui_notebook_append(page->notebook, build_text_tab(page, &page->failures_view), "Failed checks");
    ui_notebook_append(page->notebook, build_raw_tab(page), "Raw output");
    g_signal_connect(page->notebook, "switch-page", G_CALLBACK(on_notebook_switch), page);
    gtk_widget_set_size_request(page->notebook, -1, 470);
    gtk_box_pack_start(GTK_BOX(nb_box), page->notebook, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), nb_box, TRUE, TRUE, 0);

    app_on(app, APP_EVENT_DATA, on_data_event, page);
    refresh_results(page, TRUE);
    return outer;
}
