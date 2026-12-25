#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *status_badge;
    GtkWidget *target_label;
    GtkWidget *command_label;
    GtkWidget *elapsed_label;
    GtkWidget *exit_label;
    GtkWidget *result_label;
    GtkWidget *start_button;
    GtkWidget *stop_button;
    GtkWidget *clear_button;
    GtkWidget *export_button;
    GtkWidget *autoscroll_check;
    GtkWidget *output_view;
    GtkWidget *stderr_view;
    GtkWidget *log_info;
    guint tick_id;
    guint64 start_mono_ms;
    ScanRun *shown_run;
} ExecPage;

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static void set_badge(GtkWidget *badge, const char *text, const char *kind) {
    ui_badge_set(badge, text, kind);
}

static void update_action_buttons(ExecPage *page) {
    AppState *app = page->app;
    gboolean running = app->active_run != NULL;
    gtk_widget_set_sensitive(page->start_button, !running);
    gtk_widget_set_sensitive(page->stop_button, running);
    gtk_widget_set_sensitive(page->clear_button, !running);
    gtk_widget_set_sensitive(page->export_button, page->shown_run != NULL || running);
}

static void refresh_idle_preview(ExecPage *page) {
    AppState *app = page->app;
    if (app->active_run) return;
    ScanPlan *plan = command_plan_build(app->flags, app->config->scope, app->config->safe_mode,
                                        app->sqlmap ? app->sqlmap->launch_prefix : NULL);
    gtk_label_set_text(GTK_LABEL(page->command_label), plan && plan->display ? plan->display : "(no command)");
    const char *target = flag_get_value(app->flags, "url");
    if (!target || !*target) target = flag_get_value(app->flags, "request-file");
    if (!target || !*target) target = "(no target selected — configure one in Scan Configuration)";
    gtk_label_set_text(GTK_LABEL(page->target_label), target);
    if (plan && plan->errors && plan->errors->len > 0) {
        char *msg = g_strdup_printf("%u configuration error%s — fix in Scan Configuration before starting.", plan->errors->len,
                                    plan->errors->len == 1 ? "" : "s");
        gtk_label_set_text(GTK_LABEL(page->result_label), msg);
        g_free(msg);
    } else {
        gtk_label_set_text(GTK_LABEL(page->result_label), "Ready. Every scan requires confirmation of authorization.");
    }
    scan_plan_free(plan);
}

static gboolean elapsed_tick(gpointer data) {
    ExecPage *page = data;
    if (!page->app->active_run) {
        page->tick_id = 0;
        return G_SOURCE_REMOVE;
    }
    guint64 elapsed = page->start_mono_ms > 0 ? monotonic_ms() - page->start_mono_ms : 0;
    char *txt = format_duration(elapsed);
    gtk_label_set_text(GTK_LABEL(page->elapsed_label), txt ? txt : "0s");
    g_free(txt);
    return G_SOURCE_CONTINUE;
}

static void start_ticker(ExecPage *page) {
    if (page->tick_id) {
        g_source_remove(page->tick_id);
        page->tick_id = 0;
    }
    page->start_mono_ms = monotonic_ms();
    gtk_label_set_text(GTK_LABEL(page->elapsed_label), "0s");
    page->tick_id = g_timeout_add(200, elapsed_tick, page);
}

static void stop_ticker(ExecPage *page) {
    if (page->tick_id) {
        g_source_remove(page->tick_id);
        page->tick_id = 0;
    }
}

static void append_output(ExecPage *page, const char *text) {
    if (!text || !*text) return;
    ui_text_view_append(page->output_view, text);
    if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->autoscroll_check))) {
        GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(page->output_view));
        GtkTextIter end;
        gtk_text_buffer_get_end_iter(buf, &end);
        GtkTextMark *mark = gtk_text_buffer_get_insert(buf);
        gtk_text_buffer_place_cursor(buf, &end);
        gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(page->output_view), mark);
    }
}

/* ------------------------------------------------------------------------- */
/* Scan callbacks                                                            */
/* ------------------------------------------------------------------------- */

static void on_scan_output(ScanRun *run, const char *chunk, gboolean is_stderr, gpointer user_data) {
    (void)run;
    ExecPage *page = user_data;
    if (!chunk || !*chunk) return;
    append_output(page, chunk);
    if (is_stderr) ui_text_view_append(page->stderr_view, chunk);
}

static void on_scan_finished(ScanRun *run, gpointer user_data) {
    ExecPage *page = user_data;
    AppState *app = page->app;
    stop_ticker(page);
    if (app->active_run == run) app->active_run = NULL;
    if (app->pm) {
        ProcessManager *pm = app->pm;
        app->pm = NULL;
        process_manager_free(pm);
    }
    if (!run) {
        update_action_buttons(page);
        return;
    }

    gboolean cancelled = g_strcmp0(run->status, "cancelled") == 0;
    if (!cancelled) {
        g_free(run->status);
        if (run->exit_code_valid && run->exit_code == 0) {
            run->status = g_strdup("finished");
        } else {
            run->status = g_strdup("failed");
            if (!run->error_message || !*run->error_message) {
                if (run->exit_code_valid) {
                    run->error_message = g_strdup_printf("sqlmap exited with code %d.", run->exit_code);
                } else {
                    run->error_message = g_strdup("sqlmap was terminated by a signal.");
                }
            }
        }
    }

    if (run->result) {
        scan_result_free(run->result);
        run->result = NULL;
    }
    run->result = results_parse(run->output ? run->output : "", run->output_dir);

    GError *err = NULL;
    if (!scan_run_save(run, app->config->data_dir, &err)) {
        sqlhelm_log("ERROR", "Could not save scan record: %s", err ? err->message : "unknown");
        app_notify(app, "error", "Could not save scan record: %s", err ? err->message : "unknown");
        g_clear_error(&err);
    }

    page->shown_run = run;
    char *elapsed = format_duration(run->duration_ms);
    gtk_label_set_text(GTK_LABEL(page->elapsed_label), elapsed ? elapsed : "0s");
    g_free(elapsed);

    char *exit_txt = NULL;
    if (cancelled) exit_txt = g_strdup("Stopped by user");
    else if (run->exit_code_valid) exit_txt = g_strdup_printf("Exit code %d", run->exit_code);
    else exit_txt = g_strdup("No exit code (terminated)");
    gtk_label_set_text(GTK_LABEL(page->exit_label), exit_txt);
    g_free(exit_txt);

    guint confirmed = 0, potential = 0;
    if (run->result && run->result->findings) {
        for (guint i = 0; i < run->result->findings->len; i++) {
            InjectionFinding *f = g_ptr_array_index(run->result->findings, i);
            if (f->confirmed) confirmed++;
            else potential++;
        }
    }
    const char *risk = run->result && run->result->risk_level ? run->result->risk_level : "None";
    GString *res = g_string_new(NULL);
    if (cancelled) {
        g_string_append(res, "Scan stopped before completion. Partial output was parsed and saved.");
    } else if (g_strcmp0(run->status, "finished") == 0) {
        g_string_append(res, "Scan finished.");
    } else {
        g_string_append_printf(res, "Scan failed: %s", run->error_message ? run->error_message : "unknown error");
    }
    if (confirmed || potential) {
        g_string_append_printf(res, "  Findings from sqlmap output: %u confirmed, %u potential.  Risk: %s.", confirmed, potential, risk);
    } else if (g_strcmp0(run->status, "finished") == 0) {
        g_string_append(res, "  sqlmap did not confirm any injection point.");
    }
    gtk_label_set_text(GTK_LABEL(page->result_label), res->str);
    g_string_free(res, TRUE);

    if (cancelled) set_badge(page->status_badge, "CANCELLED", "warning");
    else if (g_strcmp0(run->status, "finished") == 0) set_badge(page->status_badge, "FINISHED", "success");
    else set_badge(page->status_badge, "FAILED", "danger");

    char *dir = scan_run_dir(app->config->data_dir, run->id);
    if (dir) {
        char *info = g_strdup_printf("Log and scan record saved under %s", dir);
        gtk_label_set_text(GTK_LABEL(page->log_info), info);
        g_free(info);
        g_free(dir);
    }
    update_action_buttons(page);
    app_emit(app, APP_EVENT_DATA);

    if (cancelled) {
        app_notify(app, "warning", "Scan cancelled. Partial output saved.");
    } else if (g_strcmp0(run->status, "finished") == 0) {
        if (confirmed || potential) {
            app_notify(app, "success", "Scan finished: %u confirmed, %u potential finding%s.",
                       confirmed, potential, (confirmed + potential) == 1 ? "" : "s");
        } else {
            app_notify(app, "info", "Scan finished. No injection point was confirmed by sqlmap.");
        }
    } else {
        app_notify(app, "error", "Scan failed: %s", run->error_message ? run->error_message : "unknown error");
    }

    if (app->config && app->config->desktop_notifications && app->gapp && G_IS_APPLICATION(app->gapp)) {
        const char *title = cancelled ? "SQLHelm: scan cancelled" :
                            g_strcmp0(run->status, "finished") == 0 ? "SQLHelm: scan finished" : "SQLHelm: scan failed";
        GNotification *note = g_notification_new(title);
        if (confirmed || potential) {
            char *body = g_strdup_printf("%u confirmed, %u potential finding(s) on %s", confirmed, potential,
                                         run->target_url ? run->target_url : "target");
            g_notification_set_body(note, body);
            g_free(body);
        } else if (run->error_message) {
            g_notification_set_body(note, run->error_message);
        }
        g_application_send_notification(G_APPLICATION(app->gapp), "scan-finished", note);
        g_object_unref(note);
    }
}

/* ------------------------------------------------------------------------- */
/* Start scan                                                                */
/* ------------------------------------------------------------------------- */

static gboolean begin_scan(ExecPage *page) {
    AppState *app = page->app;
    if (app->active_run) {
        app_notify(app, "warning", "A scan is already running. Stop it or wait for it to finish.");
        return FALSE;
    }
    ScanPlan *plan = command_plan_build(app->flags, app->config->scope, app->config->safe_mode,
                                        app->sqlmap ? app->sqlmap->launch_prefix : NULL);
    if (!plan || (plan->errors && plan->errors->len > 0)) {
        GString *errs = g_string_new(NULL);
        for (guint i = 0; plan && plan->errors && i < plan->errors->len; i++) {
            g_string_append_printf(errs, "%s%s", errs->len ? "\n" : "", (char *)g_ptr_array_index(plan->errors, i));
        }
        ui_message(app->window, GTK_MESSAGE_ERROR, "Cannot start scan", errs->len ? errs->str : "The configuration is not valid.");
        g_string_free(errs, TRUE);
        scan_plan_free(plan);
        return FALSE;
    }
    Project *proj = app_current_project(app);
    ScanRun *run = scan_run_new(plan, app->flags, proj ? proj->id : "", proj ? proj->scope_statement : "");

    const char *custom_out = NULL;
    if (flag_is_enabled(app->flags, "output-dir")) custom_out = flag_get_value(app->flags, "output-dir");
    if (custom_out && *custom_out) {
        g_free(run->output_dir);
        run->output_dir = g_strdup(custom_out);
    }
    scan_plan_free(plan);

    gtk_label_set_text(GTK_LABEL(page->target_label), run->target_url && *run->target_url ? run->target_url : "(no target URL)");
    gtk_label_set_text(GTK_LABEL(page->command_label), run->display_command ? run->display_command : "");
    gtk_label_set_text(GTK_LABEL(page->exit_label), "Running");
    gtk_label_set_text(GTK_LABEL(page->result_label), "Scan in progress. Output is streamed live; sqlmap runs as a child process without a shell.");
    gtk_label_set_text(GTK_LABEL(page->log_info), "The scan record and logs will be written when the scan finishes.");
    ui_text_view_set_text(page->output_view, "");
    ui_text_view_set_text(page->stderr_view, "");
    set_badge(page->status_badge, "RUNNING", "info");

    GError *err = NULL;
    ProcessManager *pm = process_manager_start(run, on_scan_output, on_scan_finished, page, &err);
    if (!pm) {
        g_free(run->status);
        run->status = g_strdup("failed");
        run->error_message = g_strdup_printf("Could not start sqlmap: %s", err ? err->message : "unknown error");
        run->ended_at = realtime_now();
        run->result = results_parse("", run->output_dir);
        scan_run_save(run, app->config->data_dir, NULL);
        app_add_scan(app, run);
        page->shown_run = run;
        char *msg = g_strdup_printf("Could not start sqlmap: %s", err ? err->message : "unknown error");
        gtk_label_set_text(GTK_LABEL(page->result_label), msg);
        set_badge(page->status_badge, "FAILED", "danger");
        app_notify(app, "error", "%s", msg);
        g_free(msg);
        g_clear_error(&err);
        update_action_buttons(page);
        return FALSE;
    }
    g_clear_error(&err);
    app->pm = pm;
    app->active_run = run;
    page->shown_run = run;
    app_add_scan(app, run);
    start_ticker(page);
    update_action_buttons(page);
    app_notify(app, "info", "Scan started. Output is streaming live.");
    app_navigate(app, PAGE_EXECUTION);
    return TRUE;
}

/* ------------------------------------------------------------------------- */
/* Confirmation dialog                                                       */
/* ------------------------------------------------------------------------- */

typedef struct {
    GtkWidget *dialog;
    GtkWidget *auth_check;
    GtkWidget *danger_check;
    GtkWidget *start_btn;
    gboolean need_danger;
} ConfirmCtx;

static void update_confirm_sensitivity(ConfirmCtx *ctx) {
    gboolean ok = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx->auth_check));
    if (ctx->need_danger && ctx->danger_check) ok = ok && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx->danger_check));
    gtk_widget_set_sensitive(ctx->start_btn, ok);
}

static void on_confirm_toggled(GtkToggleButton *button, gpointer user_data) {
    (void)button;
    update_confirm_sensitivity(user_data);
}

void execution_view_confirm_and_start(AppState *app) {
    if (!app) return;
    if (app->active_run) {
        app_notify(app, "warning", "A scan is already running. Stop it or wait for it to finish.");
        app_navigate(app, PAGE_EXECUTION);
        return;
    }
    ScanPlan *plan = command_plan_build(app->flags, app->config->scope, app->config->safe_mode,
                                        app->sqlmap ? app->sqlmap->launch_prefix : NULL);
    if (!plan) return;
    if ((plan->errors && plan->errors->len > 0) || !app->sqlmap || !app->sqlmap->installed) {
        GString *errs = g_string_new(NULL);
        for (guint i = 0; plan->errors && i < plan->errors->len; i++) {
            g_string_append_printf(errs, "%s%s", errs->len ? "\n" : "", (char *)g_ptr_array_index(plan->errors, i));
        }
        if (!app->sqlmap || !app->sqlmap->installed) {
            g_string_append_printf(errs, "%ssqlmap is not available: %s", errs->len ? "\n" : "",
                                   app->sqlmap && app->sqlmap->error ? app->sqlmap->error : "configure the path in Settings");
        }
        ui_message(app->window, GTK_MESSAGE_ERROR, "Cannot start scan", errs->str);
        g_string_free(errs, TRUE);
        scan_plan_free(plan);
        return;
    }

    Project *proj = app_current_project(app);
    GPtrArray *dangerous = flag_store_dangerous_enabled(app->flags);

    ConfirmCtx ctx = {0};
    ctx.need_danger = dangerous && dangerous->len > 0;
    ctx.dialog = gtk_dialog_new_with_buttons("Confirm authorized scan", GTK_WINDOW(app->window),
                                             GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                             "_Cancel", GTK_RESPONSE_CANCEL, "_Start Scan", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(ctx.dialog), 720, -1);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(ctx.dialog));
    GtkWidget *box = ui_vbox(10);
    ui_set_margins(box, 16, 16, 12, 16);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_section_title("Authorization confirmation"), FALSE, FALSE, 0);
    GtkWidget *warn = ui_label("Only scan systems you own or have explicit written permission to test. sqlmap can send intrusive payloads; you are responsible for staying within the agreed scope and rules of engagement.",
                               "callout warning");
    gtk_label_set_line_wrap(GTK_LABEL(warn), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(warn), 84);
    gtk_box_pack_start(GTK_BOX(box), warn, FALSE, FALSE, 0);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 6);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    GtkWidget *tval = ui_label(plan->target_url && *plan->target_url ? plan->target_url : "(none)", "mono");
    gtk_label_set_selectable(GTK_LABEL(tval), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(tval), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(tval), 70);
    GtkWidget *pval = ui_label(proj && proj->name ? proj->name : "(no active project)", NULL);
    GtkWidget *sval = ui_label(proj && proj->scope_statement && *proj->scope_statement ? proj->scope_statement : "No scope statement recorded in the project — add one in History & Projects.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(sval), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(sval), 70);
    gtk_grid_attach(GTK_GRID(grid), ui_label("Target", "field-label"), 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), tval, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), ui_label("Project", "field-label"), 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), pval, 1, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), ui_label("Scope", "field-label"), 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), sval, 1, 2, 1, 1);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Command to execute (secrets masked)", "field-label"), FALSE, FALSE, 4);
    GtkWidget *cmd = ui_label(plan->display ? plan->display : "", "command-preview");
    gtk_label_set_selectable(GTK_LABEL(cmd), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(cmd), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(cmd), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(cmd), 82);
    gtk_box_pack_start(GTK_BOX(box), cmd, FALSE, FALSE, 0);

    if (ctx.need_danger) {
        GString *dl = g_string_new("Dangerous options enabled: ");
        for (guint i = 0; i < dangerous->len; i++) {
            const FlagDef *d = g_ptr_array_index(dangerous, i);
            if (i > 0) g_string_append(dl, ", ");
            g_string_append(dl, flag_primary_opt(d));
        }
        GtkWidget *dlabel = ui_label(dl->str, "callout warning");
        gtk_label_set_line_wrap(GTK_LABEL(dlabel), TRUE);
        gtk_label_set_max_width_chars(GTK_LABEL(dlabel), 84);
        gtk_box_pack_start(GTK_BOX(box), dlabel, FALSE, FALSE, 0);
        g_string_free(dl, TRUE);
    }
    gtk_box_pack_start(GTK_BOX(box), ui_muted("The exact argv is passed directly to sqlmap without a shell. Output and logs stay on this machine; no telemetry is sent."), FALSE, FALSE, 0);

    ctx.auth_check = gtk_check_button_new_with_label("I confirm I own this target or have explicit written authorization to test it.");
    g_signal_connect(ctx.auth_check, "toggled", G_CALLBACK(on_confirm_toggled), &ctx);
    gtk_box_pack_start(GTK_BOX(box), ctx.auth_check, FALSE, FALSE, 6);
    if (ctx.need_danger) {
        ctx.danger_check = gtk_check_button_new_with_label("I understand the dangerous options listed above and accept responsibility for their effects on the target.");
        g_signal_connect(ctx.danger_check, "toggled", G_CALLBACK(on_confirm_toggled), &ctx);
        gtk_box_pack_start(GTK_BOX(box), ctx.danger_check, FALSE, FALSE, 0);
    }

    ctx.start_btn = gtk_dialog_get_widget_for_response(GTK_DIALOG(ctx.dialog), GTK_RESPONSE_ACCEPT);
    if (ctx.start_btn) {
        ui_add_class(ctx.start_btn, "suggested-action");
        gtk_widget_set_sensitive(ctx.start_btn, FALSE);
    }
    gtk_widget_show_all(ctx.dialog);
    int resp = gtk_dialog_run(GTK_DIALOG(ctx.dialog));
    gboolean confirmed = resp == GTK_RESPONSE_ACCEPT;
    if (confirmed) {
        confirmed = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx.auth_check));
        if (ctx.need_danger && ctx.danger_check) confirmed = confirmed && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx.danger_check));
    }
    gtk_widget_destroy(ctx.dialog);
    if (dangerous) g_ptr_array_free(dangerous, TRUE);
    scan_plan_free(plan);
    if (!confirmed) return;

    ExecPage *page = app->pages[PAGE_EXECUTION] ? g_object_get_data(G_OBJECT(app->pages[PAGE_EXECUTION]), "exec-page") : NULL;
    if (!page) {
        ui_message(app->window, GTK_MESSAGE_ERROR, "Execution page unavailable", "The Scan Execution page is not initialized.");
        return;
    }
    begin_scan(page);
}

/* ------------------------------------------------------------------------- */
/* Buttons                                                                   */
/* ------------------------------------------------------------------------- */

static void on_start_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ExecPage *page = user_data;
    execution_view_confirm_and_start(page->app);
}

static void on_stop_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ExecPage *page = user_data;
    AppState *app = page->app;
    if (!app->active_run || !app->pm) {
        app_notify(app, "info", "No scan is running.");
        return;
    }
    if (!ui_confirm(app->window, "Stop scan",
                    "Stop the running sqlmap scan?\n\nA termination signal is sent first; if sqlmap does not exit within 3 seconds it is force-terminated. Partial output is kept and parsed.",
                    "Stop Scan", TRUE)) return;
    if (process_manager_cancel(app->pm)) {
        set_badge(page->status_badge, "STOPPING", "warning");
        gtk_label_set_text(GTK_LABEL(page->result_label), "Stop requested. Waiting for sqlmap to exit...");
        gtk_widget_set_sensitive(page->stop_button, FALSE);
        app_notify(app, "info", "Stop requested; waiting for sqlmap to exit.");
    }
}

static void on_clear_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ExecPage *page = user_data;
    ui_text_view_set_text(page->output_view, "");
    ui_text_view_set_text(page->stderr_view, "");
    page->shown_run = NULL;
    gtk_label_set_text(GTK_LABEL(page->result_label), "Output view cleared. The saved scan record and log are unchanged.");
    set_badge(page->status_badge, "IDLE", "neutral");
    gtk_label_set_text(GTK_LABEL(page->exit_label), "—");
    gtk_label_set_text(GTK_LABEL(page->elapsed_label), "0s");
    gtk_label_set_text(GTK_LABEL(page->log_info), "");
    update_action_buttons(page);
    refresh_idle_preview(page);
}

static void on_export_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    ExecPage *page = user_data;
    AppState *app = page->app;
    ScanRun *run = page->shown_run;
    if (!run && app->scans && app->scans->len > 0) run = g_ptr_array_index(app->scans, 0);
    if (!run) {
        app_notify(app, "warning", "No scan output to export yet.");
        return;
    }
    char *output = scan_run_load_output(run, app->config->data_dir, NULL);
    if (!output) output = g_strdup("");
    const char *patterns[] = { "*.log", "*.txt", "*", NULL };
    char *suggested = g_strdup_printf("sqlhelm-scan-%s.log", run->id ? run->id : "output");
    char *path = ui_choose_save_file(app->window, "Export scan log", suggested, "Log files", patterns);
    g_free(suggested);
    if (!path) {
        g_free(output);
        return;
    }
    char *when = format_timestamp_iso(run->started_at);
    GString *content = g_string_new(NULL);
    g_string_append(content, "# SQLHelm scan log export\n");
    g_string_append_printf(content, "# Scan ID: %s\n", run->id ? run->id : "");
    g_string_append_printf(content, "# Target: %s\n", run->target_url ? run->target_url : "");
    g_string_append_printf(content, "# Status: %s\n", run->status ? run->status : "");
    g_string_append_printf(content, "# Started: %s\n", when ? when : "");
    if (run->exit_code_valid) g_string_append_printf(content, "# Exit code: %d\n", run->exit_code);
    g_string_append_printf(content, "# Command (secrets masked): %s\n", run->display_command ? run->display_command : "");
    g_string_append(content, "# ---------------------------------------------------------------\n");
    g_string_append(content, output);
    GError *err = NULL;
    gboolean ok = file_write_all(path, content->str, content->len, &err);
    if (ok) app_notify(app, "success", "Scan log exported to %s", path);
    else {
        ui_message(app->window, GTK_MESSAGE_ERROR, "Could not export log", err ? err->message : "Write failed");
        g_clear_error(&err);
    }
    g_string_free(content, TRUE);
    g_free(output);
    g_free(when);
    g_free(path);
}

static void on_config_changed(AppState *app, gpointer user_data) {
    (void)app;
    ExecPage *page = user_data;
    if (!page->app->active_run) refresh_idle_preview(page);
    update_action_buttons(page);
}

static void on_data_changed(AppState *app, gpointer user_data) {
    (void)app;
    update_action_buttons(user_data);
}

static gboolean on_page_destroy(GtkWidget *widget, GdkEvent *event, gpointer user_data) {
    (void)widget;
    (void)event;
    ExecPage *page = user_data;
    stop_ticker(page);
    return FALSE;
}

GtkWidget *execution_view_page_new(AppState *app) {
    ExecPage *page = g_new0(ExecPage, 1);
    page->app = app;

    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    g_object_set_data(G_OBJECT(outer), "exec-page", page);
    g_signal_connect(outer, "destroy", G_CALLBACK(on_page_destroy), page);

    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Scan Execution",
        "Runs the exact argv built by Scan Configuration through GSubprocess (no shell). Output streams live, the GTK main thread stays responsive, and stopping sends SIGTERM before a forced exit."), FALSE, FALSE, 0);

    /* Status card */
    GtkWidget *status_box = ui_vbox(8);
    GtkWidget *status_row = ui_hbox(10);
    page->status_badge = ui_badge("IDLE", "neutral");
    gtk_box_pack_start(GTK_BOX(status_row), page->status_badge, FALSE, FALSE, 0);
    GtkWidget *elapsed_caption = ui_label("Elapsed:", "muted");
    gtk_box_pack_start(GTK_BOX(status_row), elapsed_caption, FALSE, FALSE, 6);
    page->elapsed_label = ui_label("0s", "mono");
    gtk_box_pack_start(GTK_BOX(status_row), page->elapsed_label, FALSE, FALSE, 0);
    GtkWidget *exit_caption = ui_label("Exit:", "muted");
    gtk_box_pack_start(GTK_BOX(status_row), exit_caption, FALSE, FALSE, 6);
    page->exit_label = ui_label("—", "mono");
    gtk_box_pack_start(GTK_BOX(status_row), page->exit_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(status_box), status_row, FALSE, FALSE, 0);

    page->result_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->result_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->result_label), TRUE);
    gtk_box_pack_start(GTK_BOX(status_box), page->result_label, FALSE, FALSE, 0);
    page->log_info = ui_label("", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(page->log_info), TRUE);
    gtk_label_set_selectable(GTK_LABEL(page->log_info), TRUE);
    gtk_box_pack_start(GTK_BOX(status_box), page->log_info, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_card("Status", status_box), FALSE, FALSE, 0);

    /* Target + command + actions */
    GtkWidget *cmd_box = ui_vbox(8);
    GtkWidget *trow = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(trow), ui_label("Target", "field-label"), FALSE, FALSE, 0);
    page->target_label = ui_label("", "mono");
    gtk_label_set_selectable(GTK_LABEL(page->target_label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(page->target_label), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(page->target_label), PANGO_WRAP_CHAR);
    gtk_widget_set_hexpand(page->target_label, TRUE);
    gtk_box_pack_start(GTK_BOX(trow), page->target_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cmd_box), trow, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(cmd_box), ui_label("Command (secrets masked; preview refreshes from Scan Configuration)", "field-label"), FALSE, FALSE, 0);
    page->command_label = ui_label("", "command-preview");
    gtk_label_set_selectable(GTK_LABEL(page->command_label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(page->command_label), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(page->command_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(page->command_label), 0.0f);
    gtk_box_pack_start(GTK_BOX(cmd_box), page->command_label, FALSE, FALSE, 0);

    GtkWidget *actions = ui_hbox(8);
    page->start_button = ui_primary_button("Start Scan...", "media-playback-start-symbolic");
    gtk_widget_set_tooltip_text(page->start_button, "Opens the authorization confirmation dialog before anything runs");
    g_signal_connect(page->start_button, "clicked", G_CALLBACK(on_start_clicked), page);
    gtk_box_pack_start(GTK_BOX(actions), page->start_button, FALSE, FALSE, 0);
    page->stop_button = ui_danger_button("Stop Scan", "media-playback-stop-symbolic");
    gtk_widget_set_tooltip_text(page->stop_button, "Send SIGTERM to sqlmap; force-terminate after 3 seconds if it does not exit");
    g_signal_connect(page->stop_button, "clicked", G_CALLBACK(on_stop_clicked), page);
    gtk_box_pack_start(GTK_BOX(actions), page->stop_button, FALSE, FALSE, 0);
    GtkWidget *pause_btn = ui_button("Pause", "media-playback-pause-symbolic");
    gtk_widget_set_sensitive(pause_btn, FALSE);
    gtk_widget_set_tooltip_text(pause_btn, "Pause/Resume is not supported by sqlmap subprocess execution; use Stop and re-run a narrower scan instead.");
    gtk_box_pack_start(GTK_BOX(actions), pause_btn, FALSE, FALSE, 0);
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(actions), spacer, TRUE, TRUE, 0);
    page->export_button = ui_button("Export Log...", "document-save-symbolic");
    g_signal_connect(page->export_button, "clicked", G_CALLBACK(on_export_clicked), page);
    gtk_box_pack_end(GTK_BOX(actions), page->export_button, FALSE, FALSE, 0);
    page->clear_button = ui_button("Clear View", "edit-clear-symbolic");
    g_signal_connect(page->clear_button, "clicked", G_CALLBACK(on_clear_clicked), page);
    gtk_box_pack_end(GTK_BOX(actions), page->clear_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cmd_box), actions, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Target & command", cmd_box), FALSE, FALSE, 0);

    /* Output */
    GtkWidget *out_box = ui_vbox(6);
    GtkWidget *out_header = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(out_header), ui_label("Live output (stdout + stderr, ANSI control codes preserved as emitted)", "field-label"), FALSE, FALSE, 0);
    page->autoscroll_check = gtk_check_button_new_with_label("Auto-scroll");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(page->autoscroll_check), TRUE);
    gtk_box_pack_end(GTK_BOX(out_header), page->autoscroll_check, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(out_box), out_header, FALSE, FALSE, 0);

    page->output_view = ui_text_view(FALSE, TRUE);
    ui_add_class(page->output_view, "output-view");
    gtk_widget_set_size_request(page->output_view, -1, 340);
    gtk_box_pack_start(GTK_BOX(out_box), ui_scrolled(page->output_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_card("Output", out_box), TRUE, TRUE, 0);

    /* stderr */
    GtkWidget *err_box = ui_vbox(6);
    gtk_box_pack_start(GTK_BOX(err_box), ui_muted("Standard error stream (shown separately for diagnostics):"), FALSE, FALSE, 0);
    page->stderr_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->stderr_view, -1, 110);
    gtk_box_pack_start(GTK_BOX(err_box), ui_scrolled(page->stderr_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Error stream", err_box), FALSE, FALSE, 0);

    app_on(app, APP_EVENT_CONFIG, on_config_changed, page);
    app_on(app, APP_EVENT_DATA, on_data_changed, page);
    refresh_idle_preview(page);
    update_action_buttons(page);
    return outer;
}
