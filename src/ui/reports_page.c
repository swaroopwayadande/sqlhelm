#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *scan_combo;
    gboolean updating_combo;
    GtkWidget *format_combo;
    GtkWidget *opt_raw;
    GtkWidget *opt_evidence;
    GtkWidget *opt_remediation;
    GtkWidget *opt_config;
    GtkWidget *save_button;
    GtkWidget *copy_button;
    GtkWidget *refresh_button;
    GtkWidget *info_label;
    GtkWidget *preview_label;
    GtkWidget *preview_view;
    gboolean refreshing;
    ReportFormat current_format;
} ReportsPage;

static const char *format_short(ReportFormat f) {
    switch (f) {
        case REPORT_HTML: return "HTML";
        case REPORT_TXT: return "Plain Text";
        case REPORT_JSON: return "JSON";
        case REPORT_CSV: return "CSV";
    }
    return "Report";
}

static ScanRun *report_scan(ReportsPage *page) {
    AppState *app = page->app;
    if (!app->scans || app->scans->len == 0) return NULL;
    if (app->report_scan_id) {
        ScanRun *r = app_find_scan(app, app->report_scan_id);
        if (r) return r;
    }
    return NULL;
}

static Project *project_for_scan(ReportsPage *page, ScanRun *run) {
    AppState *app = page->app;
    Project *proj = run && run->project_id ? app_find_project(app, run->project_id) : NULL;
    if (!proj) proj = app_current_project(app);
    return proj;
}

static void read_options(ReportsPage *page, ReportOptions *opt) {
    report_options_default(opt);
    opt->include_raw_output = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->opt_raw));
    opt->include_evidence = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->opt_evidence));
    opt->include_remediation = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->opt_remediation));
    opt->include_configuration = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->opt_config));
}

static void update_preview(ReportsPage *page) {
    ScanRun *run = report_scan(page);
    int fmt_idx = gtk_combo_box_get_active(GTK_COMBO_BOX(page->format_combo));
    if (fmt_idx < 0) fmt_idx = 0;
    page->current_format = (ReportFormat)fmt_idx;

    if (!run) {
        gtk_label_set_text(GTK_LABEL(page->info_label),
                           "No scans recorded yet. Run an authorized scan first, then generate reports from its real output.");
        gtk_label_set_text(GTK_LABEL(page->preview_label), "Preview");
        ui_text_view_set_text(page->preview_view,
                              "Nothing to preview yet.\n\nReports are built only from saved scan records: target, scope statement, configuration snapshot, parsed findings, evidence, risk and remediation guidance. No findings are invented.");
        gtk_widget_set_sensitive(page->save_button, FALSE);
        gtk_widget_set_sensitive(page->copy_button, FALSE);
        return;
    }

    Project *proj = project_for_scan(page, run);
    ReportOptions opt;
    read_options(page, &opt);
    char *text = report_generate(run, proj, page->current_format, &opt);
    ui_text_view_set_text(page->preview_view, text ? text : "");

    char *when = format_timestamp_iso(run->started_at);
    const char *risk = run->result && run->result->risk_level ? run->result->risk_level : "None";
    char *info = g_strdup_printf("%s preview  ·  %s report  ·  %s  ·  Scan %s  ·  Project: %s  ·  Target: %s  ·  Risk: %s",
                                 format_short(page->current_format), report_format_name(page->current_format),
                                 when ? when : "unknown time", run->id ? run->id : "?",
                                 proj && proj->name ? proj->name : "(no project)", run->target_url && *run->target_url ? run->target_url : "(no target)",
                                 risk);
    gtk_label_set_text(GTK_LABEL(page->info_label), info);
    g_free(info);
    g_free(when);

    char *label = g_strdup_printf("%s preview%s", format_short(page->current_format),
                                  page->current_format == REPORT_HTML ? " (HTML source — open the saved file in a browser for the styled report)" : "");
    gtk_label_set_text(GTK_LABEL(page->preview_label), label);
    g_free(label);

    gtk_widget_set_sensitive(page->save_button, TRUE);
    gtk_widget_set_sensitive(page->copy_button, TRUE);
    g_free(text);
}

static void refresh_combo(ReportsPage *page) {
    AppState *app = page->app;
    page->updating_combo = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->scan_combo));
    ScanRun *selected = report_scan(page);
    if (!selected && app->scans && app->scans->len > 0) {
        selected = g_ptr_array_index(app->scans, 0);
        g_free(app->report_scan_id);
        app->report_scan_id = g_strdup(selected->id);
    }
    int active = -1;
    for (guint i = 0; app->scans && i < app->scans->len; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        char *when = format_timestamp_iso(r->started_at);
        guint findings = r->result && r->result->findings ? r->result->findings->len : 0;
        char *label = g_strdup_printf("%s  ·  %s  ·  %s  ·  %u finding%s", when ? when : "", r->status ? r->status : "?",
                                      r->target_url && *r->target_url ? r->target_url : "(no target)",
                                      findings, findings == 1 ? "" : "s");
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->scan_combo), label);
        g_free(label);
        g_free(when);
        if (selected && g_strcmp0(r->id, selected->id) == 0) active = (int)i;
    }
    gtk_combo_box_set_active(GTK_COMBO_BOX(page->scan_combo), active);
    page->updating_combo = FALSE;
}

static void refresh_all(ReportsPage *page) {
    if (page->refreshing) return;
    page->refreshing = TRUE;
    refresh_combo(page);
    update_preview(page);
    page->refreshing = FALSE;
}

static void on_scan_changed(GtkComboBox *combo, gpointer user_data) {
    ReportsPage *page = user_data;
    if (page->updating_combo) return;
    int idx = gtk_combo_box_get_active(combo);
    AppState *app = page->app;
    if (idx < 0 || !app->scans || (guint)idx >= app->scans->len) return;
    ScanRun *run = g_ptr_array_index(app->scans, idx);
    g_free(app->report_scan_id);
    app->report_scan_id = g_strdup(run->id);
    update_preview(page);
}

static void on_format_changed(GtkComboBox *combo, gpointer user_data) {
    (void)combo;
    update_preview(user_data);
}

static void on_option_toggled(GtkToggleButton *button, gpointer user_data) {
    (void)button;
    update_preview(user_data);
}

static void on_refresh(GtkButton *button, gpointer user_data) {
    (void)button;
    refresh_all(user_data);
}

static void on_copy(GtkButton *button, gpointer user_data) {
    (void)button;
    ReportsPage *page = user_data;
    char *text = ui_text_view_get_text(page->preview_view);
    if (!*text) {
        g_free(text);
        app_notify(page->app, "warning", "Nothing to copy yet. Select a scan to generate a preview.");
        return;
    }
    ui_copy_text(page->app->window, text);
    app_notify(page->app, "info", "%s report copied to clipboard.", format_short(page->current_format));
    g_free(text);
}

static void on_save(GtkButton *button, gpointer user_data) {
    (void)button;
    ReportsPage *page = user_data;
    AppState *app = page->app;
    ScanRun *run = report_scan(page);
    if (!run) {
        app_notify(app, "warning", "Select a scan first.");
        return;
    }
    int fmt_idx = gtk_combo_box_get_active(GTK_COMBO_BOX(page->format_combo));
    if (fmt_idx < 0) fmt_idx = 0;
    ReportFormat format = (ReportFormat)fmt_idx;
    const char *ext = report_format_extension(format);
    char *pattern = g_strdup_printf("*.%s", ext);
    const char *patterns[] = { pattern, "*", NULL };
    const char *filter_names[] = { "HTML files", "Plain text files", "JSON files", "CSV files" };
    char *when = format_timestamp_iso(run->started_at);
    char *date_part = g_strndup(when ? when : "scan", 10);
    char *suggested = g_strdup_printf("sqlhelm-report-%s.%s", date_part, ext);
    char *path = ui_choose_save_file(app->window, "Save report", suggested, filter_names[fmt_idx], patterns);
    g_free(suggested);
    g_free(date_part);
    g_free(when);
    g_free(pattern);
    if (!path) return;

    Project *proj = project_for_scan(page, run);
    ReportOptions opt;
    read_options(page, &opt);
    char *text = report_generate(run, proj, format, &opt);
    GError *err = NULL;
    if (!text) {
        ui_message(app->window, GTK_MESSAGE_ERROR, "Report generation failed", "The report generator returned no content.");
        g_free(path);
        return;
    }
    if (file_write_all(path, text, strlen(text), &err)) {
        app_notify(app, "success", "%s saved to %s", report_format_name(format), path);
        if (format == REPORT_HTML) {
            /* The preview shows source; keep the saved path visible. */
            char *info = g_strdup_printf("%s saved to %s — open it in a browser to view the styled report.", report_format_name(format), path);
            gtk_label_set_text(GTK_LABEL(page->info_label), info);
            g_free(info);
        }
    } else {
        ui_message(app->window, GTK_MESSAGE_ERROR, "Could not save report", err ? err->message : "Write failed");
        g_clear_error(&err);
    }
    g_free(text);
    g_free(path);
}

static void on_data_event(AppState *app, gpointer user_data) {
    (void)app;
    refresh_all(user_data);
}

void reports_select_scan(AppState *app, const char *scan_id) {
    if (!app) return;
    g_free(app->report_scan_id);
    app->report_scan_id = scan_id ? g_strdup(scan_id) : NULL;
    app_navigate(app, PAGE_REPORTS);
}

GtkWidget *reports_page_new(AppState *app) {
    ReportsPage *page = g_new0(ReportsPage, 1);
    page->app = app;

    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Reports",
        "Generate engagement reports in HTML, plain text, JSON and CSV from real scan records — project, target, scope/authorization, configuration, findings, evidence, risk, remediation and timestamps."), FALSE, FALSE, 0);

    GtkWidget *config_box = ui_vbox(8);
    GtkWidget *row1 = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(row1), ui_label("Scan", "field-label"), FALSE, FALSE, 0);
    page->scan_combo = gtk_combo_box_text_new();
    gtk_widget_set_hexpand(page->scan_combo, TRUE);
    g_signal_connect(page->scan_combo, "changed", G_CALLBACK(on_scan_changed), page);
    gtk_box_pack_start(GTK_BOX(row1), page->scan_combo, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row1), ui_label("Format", "field-label"), FALSE, FALSE, 0);
    page->format_combo = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->format_combo), "HTML Report (.html)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->format_combo), "Plain Text Report (.txt)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->format_combo), "JSON Report (.json)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->format_combo), "CSV Summary (.csv)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(page->format_combo), 0);
    g_signal_connect(page->format_combo, "changed", G_CALLBACK(on_format_changed), page);
    gtk_box_pack_start(GTK_BOX(row1), page->format_combo, FALSE, FALSE, 0);
    GtkWidget *refresh_btn = ui_button("Refresh", "view-refresh-symbolic");
    g_signal_connect(refresh_btn, "clicked", G_CALLBACK(on_refresh), page);
    gtk_box_pack_start(GTK_BOX(row1), refresh_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(config_box), row1, FALSE, FALSE, 0);

    GtkWidget *row2 = ui_hbox(12);
    page->opt_config = gtk_check_button_new_with_label("Include configuration snapshot");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->opt_config), TRUE);
    g_signal_connect(page->opt_config, "toggled", G_CALLBACK(on_option_toggled), page);
    gtk_box_pack_start(GTK_BOX(row2), page->opt_config, FALSE, FALSE, 0);
    page->opt_evidence = gtk_check_button_new_with_label("Include evidence");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->opt_evidence), TRUE);
    g_signal_connect(page->opt_evidence, "toggled", G_CALLBACK(on_option_toggled), page);
    gtk_box_pack_start(GTK_BOX(row2), page->opt_evidence, FALSE, FALSE, 0);
    page->opt_remediation = gtk_check_button_new_with_label("Include remediation guidance");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->opt_remediation), TRUE);
    g_signal_connect(page->opt_remediation, "toggled", G_CALLBACK(on_option_toggled), page);
    gtk_box_pack_start(GTK_BOX(row2), page->opt_remediation, FALSE, FALSE, 0);
    page->opt_raw = gtk_check_button_new_with_label("Include raw sqlmap output");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->opt_raw), FALSE);
    g_signal_connect(page->opt_raw, "toggled", G_CALLBACK(on_option_toggled), page);
    gtk_box_pack_start(GTK_BOX(row2), page->opt_raw, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(config_box), row2, FALSE, FALSE, 0);

    page->info_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->info_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->info_label), TRUE);
    gtk_box_pack_start(GTK_BOX(config_box), page->info_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Report options", config_box), FALSE, FALSE, 0);

    GtkWidget *preview_box = ui_vbox(8);
    GtkWidget *prow = ui_hbox(8);
    page->preview_label = ui_label("Preview", "field-label");
    gtk_box_pack_start(GTK_BOX(prow), page->preview_label, FALSE, FALSE, 0);
    page->copy_button = ui_button("Copy Preview", "edit-copy-symbolic");
    g_signal_connect(page->copy_button, "clicked", G_CALLBACK(on_copy), page);
    gtk_box_pack_end(GTK_BOX(prow), page->copy_button, FALSE, FALSE, 0);
    page->save_button = ui_primary_button("Save Report...", "document-save-symbolic");
    g_signal_connect(page->save_button, "clicked", G_CALLBACK(on_save), page);
    gtk_box_pack_end(GTK_BOX(prow), page->save_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(preview_box), prow, FALSE, FALSE, 0);
    GtkWidget *note = ui_muted("Reports include the project name, target, scope/authorization statement, masked configuration, findings classified as confirmed or potential, evidence, risk rating, remediation guidance and generation timestamp. Secrets in the command snapshot are masked.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_box_pack_start(GTK_BOX(preview_box), note, FALSE, FALSE, 0);
    page->preview_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->preview_view, -1, 360);
    gtk_box_pack_start(GTK_BOX(preview_box), ui_scrolled(page->preview_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Report preview", preview_box), TRUE, TRUE, 0);

    app_on(app, APP_EVENT_DATA, on_data_event, page);
    refresh_all(page);
    return outer;
}
