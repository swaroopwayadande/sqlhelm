#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

typedef struct _ScanConfigPage ScanConfigPage;

typedef enum {
    INPUT_NONE = 0,
    INPUT_ENTRY,
    INPUT_TEXTVIEW,
    INPUT_SPIN,
    INPUT_COMBO
} InputKind;

typedef struct {
    const FlagDef *def;
    ScanConfigPage *page;
    GtkWidget *row;
    GtkWidget *check;
    GtkWidget *input;
    GtkWidget *browse;
    GtkWidget *eye;
    InputKind kind;
    gboolean updating;
} FlagRow;

struct _ScanConfigPage {
    AppState *app;
    FlagRow *rows;
    guint n_rows;
    GtkWidget *list_box;
    GtkWidget *search_entry;
    GtkWidget *category_combo;
    GtkWidget *enabled_only;
    GtkWidget *filter_label;
    GtkWidget *preview_label;
    GtkWidget *errors_label;
    GtkWidget *warnings_label;
    GtkWidget *valid_label;
    GtkWidget *danger_callout;
    GtkWidget *safe_label;
    GtkWidget *start_button;
    GtkWidget *target_combo;
    gboolean updating_targets;
    GtkWidget *preset_combo;
    gboolean updating_presets;
    GtkWidget *scope_target_label;
};

/* ------------------------------------------------------------------------- */
/* Input helpers                                                             */
/* ------------------------------------------------------------------------- */

static char *row_read_input(FlagRow *row) {
    if (!row->input) return g_strdup("");
    switch (row->kind) {
        case INPUT_ENTRY:
            return g_strdup(gtk_entry_get_text(GTK_ENTRY(row->input)));
        case INPUT_TEXTVIEW:
            return ui_text_view_get_text(row->input);
        case INPUT_SPIN:
            return g_strdup_printf("%d", gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(row->input)));
        case INPUT_COMBO: {
            char *text = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(row->input));
            return text ? text : g_strdup("");
        }
        default:
            return g_strdup("");
    }
}

static void row_set_input_text(FlagRow *row, const char *value) {
    const char *v = value ? value : "";
    if (!row->input) return;
    switch (row->kind) {
        case INPUT_ENTRY: {
            const char *cur = gtk_entry_get_text(GTK_ENTRY(row->input));
            if (g_strcmp0(cur, v) != 0) gtk_entry_set_text(GTK_ENTRY(row->input), v);
            break;
        }
        case INPUT_TEXTVIEW: {
            char *cur = ui_text_view_get_text(row->input);
            if (g_strcmp0(cur, v) != 0) ui_text_view_set_text(row->input, v);
            g_free(cur);
            break;
        }
        case INPUT_SPIN: {
            int target = atoi(v);
            if (gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(row->input)) != target) {
                gtk_spin_button_set_value(GTK_SPIN_BUTTON(row->input), target);
            }
            break;
        }
        case INPUT_COMBO: {
            GtkTreeModel *model = gtk_combo_box_get_model(GTK_COMBO_BOX(row->input));
            gboolean found = FALSE;
            int idx = 0;
            GtkTreeIter iter;
            if (gtk_tree_model_get_iter_first(model, &iter)) {
                do {
                    char *text = NULL;
                    gtk_tree_model_get(model, &iter, 0, &text, -1);
                    if (g_strcmp0(text, v) == 0) { found = TRUE; gtk_combo_box_set_active(GTK_COMBO_BOX(row->input), idx); g_free(text); break; }
                    g_free(text);
                    idx++;
                } while (gtk_tree_model_iter_next(model, &iter));
            }
            if (!found && *v) {
                gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(row->input), v);
                int count = gtk_tree_model_iter_n_children(model, NULL);
                gtk_combo_box_set_active(GTK_COMBO_BOX(row->input), count - 1);
            }
            break;
        }
        default: break;
    }
}

static void sync_row(FlagRow *row) {
    AppState *app = row->page->app;
    FlagValue *v = flag_value_get(app->flags, row->def->id);
    if (!v) return;
    row->updating = TRUE;
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(row->check), v->enabled);
    if (row->input) {
        gtk_widget_set_sensitive(row->input, v->enabled);
        if (row->browse) gtk_widget_set_sensitive(row->browse, v->enabled);
        if (row->eye) gtk_widget_set_sensitive(row->eye, v->enabled);
        if (!v->enabled && row->def->type == FLAG_SECRET) {
            gtk_entry_set_visibility(GTK_ENTRY(row->input), FALSE);
        }
        row_set_input_text(row, v->value ? v->value : "");
    }
    row->updating = FALSE;
}

static void sync_all_rows(ScanConfigPage *page) {
    for (guint i = 0; i < page->n_rows; i++) sync_row(&page->rows[i]);
}

/* ------------------------------------------------------------------------- */
/* Validation / preview refresh                                              */
/* ------------------------------------------------------------------------- */

static void set_validation_label(GtkWidget *label, GPtrArray *lines, const char *prefix, const char *css) {
    GString *s = g_string_new(NULL);
    for (guint i = 0; lines && i < lines->len; i++) {
        if (s->len) g_string_append_c(s, '\n');
        g_string_append_printf(s, "%s%s", prefix, (char *)g_ptr_array_index(lines, i));
    }
    gtk_label_set_text(GTK_LABEL(label), s->str);
    gtk_widget_set_visible(label, s->len > 0);
    GtkStyleContext *sc = gtk_widget_get_style_context(label);
    gtk_style_context_remove_class(sc, "error-text");
    gtk_style_context_remove_class(sc, "warning-text");
    gtk_style_context_add_class(sc, css);
    g_string_free(s, TRUE);
}

static void scan_config_refresh_preview(ScanConfigPage *page) {
    AppState *app = page->app;
    ScanPlan *plan = command_plan_build(app->flags, app->config->scope, app->config->safe_mode,
                                        app->sqlmap ? app->sqlmap->launch_prefix : NULL);
    gtk_label_set_text(GTK_LABEL(page->preview_label), plan && plan->display ? plan->display : "");

    GPtrArray *errors = g_ptr_array_new_with_free_func(g_free);
    GPtrArray *warnings = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; plan && plan->errors && i < plan->errors->len; i++) {
        g_ptr_array_add(errors, g_strdup(g_ptr_array_index(plan->errors, i)));
    }
    for (guint i = 0; plan && plan->warnings && i < plan->warnings->len; i++) {
        g_ptr_array_add(warnings, g_strdup(g_ptr_array_index(plan->warnings, i)));
    }
    if (!app->sqlmap || !app->sqlmap->installed) {
        char *msg = g_strdup_printf("sqlmap is not available: %s", app->sqlmap && app->sqlmap->error ? app->sqlmap->error : "configure the path in Settings");
        g_ptr_array_add(errors, msg);
    }
    if (app->active_run) {
        g_ptr_array_add(warnings, g_strdup("A scan is already running. Wait for it to finish or stop it in Scan Execution."));
    }
    set_validation_label(page->errors_label, errors, "• ", "error-text");
    set_validation_label(page->warnings_label, warnings, "• ", "warning-text");

    gboolean ok = errors->len == 0;
    gtk_label_set_text(GTK_LABEL(page->valid_label), ok ? "Configuration is valid and ready for confirmation." : "Fix the errors above before starting a scan.");
    GtkStyleContext *sc = gtk_widget_get_style_context(page->valid_label);
    gtk_style_context_remove_class(sc, "success-text");
    gtk_style_context_remove_class(sc, "error-text");
    gtk_style_context_add_class(sc, ok ? "success-text" : "error-text");
    gtk_widget_set_sensitive(page->start_button, ok && !app->active_run);

    /* Safety summary */
    if (app->config->safe_mode) {
        gtk_label_set_text(GTK_LABEL(page->safe_label),
                           "Safe Mode ON — dangerous options are blocked, level must be ≤ 2, risk ≤ 1, threads ≤ 2, crawl ≤ 2, and --batch must stay enabled.");
        GtkStyleContext *ssc = gtk_widget_get_style_context(page->safe_label);
        gtk_style_context_remove_class(ssc, "warning-text");
        gtk_style_context_add_class(ssc, "success-text");
    } else {
        gtk_label_set_text(GTK_LABEL(page->safe_label),
                           "Safe Mode OFF — dangerous options can be used, but they still require an extra confirmation before every scan. Stay within your authorization.");
        GtkStyleContext *ssc = gtk_widget_get_style_context(page->safe_label);
        gtk_style_context_remove_class(ssc, "success-text");
        gtk_style_context_add_class(ssc, "warning-text");
    }

    GPtrArray *dangerous = flag_store_dangerous_enabled(app->flags);
    GString *dtext = g_string_new(NULL);
    if (dangerous && dangerous->len > 0) {
        g_string_append(dtext, "Dangerous options enabled: ");
        for (guint i = 0; i < dangerous->len; i++) {
            const FlagDef *d = g_ptr_array_index(dangerous, i);
            if (i > 0) g_string_append(dtext, ", ");
            g_string_append(dtext, flag_primary_opt(d));
        }
        g_string_append(dtext, app->config->safe_mode
            ? ". Safe Mode blocks these — disable Safe Mode in Settings only if your engagement requires them."
            : ". You will need to tick an extra confirmation for these before the scan starts.");
    } else {
        g_string_append(dtext, "No dangerous options are enabled.");
    }
    gtk_label_set_text(GTK_LABEL(page->danger_callout), dtext->str);
    GtkStyleContext *dsc = gtk_widget_get_style_context(page->danger_callout);
    gtk_style_context_remove_class(dsc, "callout");
    gtk_style_context_remove_class(dsc, "info");
    gtk_style_context_remove_class(dsc, "warning");
    gtk_style_context_add_class(dsc, "callout");
    gtk_style_context_add_class(dsc, (dangerous && dangerous->len > 0) ? "warning" : "info");
    g_string_free(dtext, TRUE);
    if (dangerous) g_ptr_array_free(dangerous, TRUE);

    const char *target = flag_get_value(app->flags, "url");
    if (target && *target) {
        GError *err = NULL;
        if (scope_validate_url(app->config->scope, target, &err)) {
            gtk_label_set_text(GTK_LABEL(page->scope_target_label), "Scope Guard: target host is allowlisted.");
        } else {
            char *msg = g_strdup_printf("Scope Guard: %s", err ? err->message : "target is not allowlisted");
            gtk_label_set_text(GTK_LABEL(page->scope_target_label), msg);
            g_free(msg);
            g_clear_error(&err);
        }
    } else {
        gtk_label_set_text(GTK_LABEL(page->scope_target_label), "Scope Guard: no target URL set yet.");
    }

    scan_plan_free(plan);
    g_ptr_array_free(errors, TRUE);
    g_ptr_array_free(warnings, TRUE);
}

/* ------------------------------------------------------------------------- */
/* Filtering                                                                 */
/* ------------------------------------------------------------------------- */

static gboolean row_matches_filter(ScanConfigPage *page, FlagRow *row) {
    int cat = gtk_combo_box_get_active(GTK_COMBO_BOX(page->category_combo));
    if (cat > 0 && (int)row->def->category != cat - 1) return FALSE;
    if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(page->enabled_only)) && !flag_is_enabled(page->app->flags, row->def->id)) return FALSE;
    const char *query = gtk_entry_get_text(GTK_ENTRY(page->search_entry));
    char *q = g_utf8_strdown(query ? query : "", -1);
    g_strstrip(q);
    if (!*q) { g_free(q); return TRUE; }
    const char *fields[5] = { row->def->long_opt, row->def->short_opt, row->def->id, row->def->description, row->def->value_name };
    gboolean match = FALSE;
    for (int i = 0; i < 5 && !match; i++) {
        if (!fields[i]) continue;
        char *hay = g_utf8_strdown(fields[i], -1);
        if (strstr(hay, q)) match = TRUE;
        g_free(hay);
    }
    g_free(q);
    return match;
}

static void apply_filter(ScanConfigPage *page) {
    guint visible = 0;
    for (guint i = 0; i < page->n_rows; i++) {
        gboolean show = row_matches_filter(page, &page->rows[i]);
        gtk_widget_set_visible(page->rows[i].row, show);
        if (show) visible++;
    }
    char *txt = g_strdup_printf("Showing %u of %u options", visible, page->n_rows);
    gtk_label_set_text(GTK_LABEL(page->filter_label), txt);
    g_free(txt);
}

static void on_filter_changed(GtkWidget *widget, gpointer user_data) {
    (void)widget;
    apply_filter(user_data);
}

/* ------------------------------------------------------------------------- */
/* Flag edit handlers                                                        */
/* ------------------------------------------------------------------------- */

static gboolean confirm_enable_dangerous(ScanConfigPage *page, const FlagDef *def) {
    if (!def->dangerous) return TRUE;
    char *msg = g_strdup_printf("%s (%s)\n\n%s\n\n%s", flag_primary_opt(def), def->description ? def->description : "",
                                def->tooltip ? def->tooltip : "",
                                page->app->config->safe_mode
                                    ? "Safe Mode is ON: this option is blocked and the scan will not start until Safe Mode is turned off in Settings."
                                    : "This option can modify the target, execute code or access the file system. You will need to tick an extra confirmation before every scan.");
    gboolean ok = ui_confirm(page->app->window, "Enable dangerous option?", msg, "Enable Anyway", TRUE);
    g_free(msg);
    return ok;
}

static void on_flag_toggled(GtkToggleButton *check, gpointer user_data) {
    FlagRow *row = user_data;
    ScanConfigPage *page = row->page;
    if (row->updating) return;
    gboolean active = gtk_toggle_button_get_active(check);
    if (active && row->def->dangerous && !confirm_enable_dangerous(page, row->def)) {
        row->updating = TRUE;
        gtk_toggle_button_set_active(check, FALSE);
        row->updating = FALSE;
        return;
    }
    if (row->def->is_bool) {
        flag_set_bool(page->app->flags, row->def->id, active);
    } else if (active) {
        char *val = row_read_input(row);
        if ((!val || !*val) && row->def->default_value) {
            g_free(val);
            val = g_strdup(row->def->default_value);
        }
        flag_set_value(page->app->flags, row->def->id, val ? val : "");
        g_free(val);
    } else {
        flag_disable(page->app->flags, row->def->id);
    }
    if (active && row->def->dangerous && page->app->config->safe_mode) {
        app_notify(page->app, "warning", "%s is blocked by Safe Mode. Turn Safe Mode off in Settings to use it.", flag_primary_opt(row->def));
    }
    app_emit(page->app, APP_EVENT_CONFIG);
}

static void on_flag_value_changed(FlagRow *row) {
    ScanConfigPage *page = row->page;
    if (row->updating) return;
    if (!gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(row->check))) return;
    char *val = row_read_input(row);
    flag_set_value(page->app->flags, row->def->id, val ? val : "");
    g_free(val);
    app_emit(page->app, APP_EVENT_CONFIG);
}

static void on_entry_changed(GtkEditable *editable, gpointer user_data) {
    (void)editable;
    on_flag_value_changed(user_data);
}

static void on_buffer_changed(GtkTextBuffer *buffer, gpointer user_data) {
    (void)buffer;
    on_flag_value_changed(user_data);
}

static void on_spin_changed(GtkSpinButton *spin, gpointer user_data) {
    (void)spin;
    on_flag_value_changed(user_data);
}

static void on_combo_changed(GtkComboBox *combo, gpointer user_data) {
    (void)combo;
    on_flag_value_changed(user_data);
}

static void on_browse_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    FlagRow *row = user_data;
    GtkWindow *parent = GTK_WINDOW(row->page->app->window);
    char *chosen = NULL;
    if (row->def->type == FLAG_DIR) {
        GtkWidget *d = gtk_file_chooser_dialog_new("Choose directory", parent, GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER,
                                                   "_Cancel", GTK_RESPONSE_CANCEL, "_Select", GTK_RESPONSE_ACCEPT, NULL);
        if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) chosen = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
        gtk_widget_destroy(d);
    } else {
        const char *patterns[] = { "*", NULL };
        chosen = ui_choose_open_file(row->page->app->window, "Choose file", "All files", patterns);
    }
    if (chosen) {
        gtk_entry_set_text(GTK_ENTRY(row->input), chosen);
        g_free(chosen);
    }
}

static void on_eye_clicked(GtkButton *button, gpointer user_data) {
    (void)button;
    FlagRow *row = user_data;
    gboolean visible = gtk_entry_get_visibility(GTK_ENTRY(row->input));
    gtk_entry_set_visibility(GTK_ENTRY(row->input), !visible);
    gtk_button_set_image(GTK_BUTTON(row->eye), gtk_image_new_from_icon_name(visible ? "view-conceal-symbolic" : "view-reveal-symbolic", GTK_ICON_SIZE_BUTTON));
}

/* ------------------------------------------------------------------------- */
/* Row construction                                                          */
/* ------------------------------------------------------------------------- */

static GtkWidget *make_row(ScanConfigPage *page, FlagRow *row, const FlagDef *def) {
    AppState *app = page->app;
    row->def = def;
    row->page = page;
    row->updating = TRUE;
    FlagValue *v = flag_value_get(app->flags, def->id);
    const char *current = v && v->value && *v->value ? v->value : (def->default_value ? def->default_value : "");
    gboolean enabled = v && v->enabled;

    GtkWidget *box = ui_hbox(10);
    ui_add_class(box, "flag-row");
    if (def->dangerous) ui_add_class(box, "flag-row-danger");
    row->row = box;
    if (def->tooltip && *def->tooltip) gtk_widget_set_tooltip_text(box, def->tooltip);
    else if (def->description) gtk_widget_set_tooltip_text(box, def->description);

    row->check = gtk_check_button_new();
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(row->check), enabled);
    gtk_widget_set_valign(row->check, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(row->check, def->is_bool ? "Enable or disable this option" : "Enable this option, then edit its value");
    gtk_box_pack_start(GTK_BOX(box), row->check, FALSE, FALSE, 0);

    GtkWidget *opt_label = gtk_label_new(NULL);
    char *opt_text = NULL;
    if (def->short_opt && def->long_opt) opt_text = g_strdup_printf("%s, %s", def->short_opt, def->long_opt);
    else opt_text = g_strdup(def->long_opt ? def->long_opt : (def->short_opt ? def->short_opt : def->id));
    if (def->takes_arg && def->value_name) {
        char *with_arg = g_strdup_printf("%s %s", opt_text, def->value_name);
        g_free(opt_text);
        opt_text = with_arg;
    }
    gtk_label_set_text(GTK_LABEL(opt_label), opt_text);
    g_free(opt_text);
    ui_add_class(opt_label, "mono");
    gtk_label_set_xalign(GTK_LABEL(opt_label), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(opt_label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_size_request(opt_label, 210, -1);
    gtk_box_pack_start(GTK_BOX(box), opt_label, FALSE, FALSE, 0);

    GtkWidget *desc = ui_label(def->description ? def->description : "", "muted");
    gtk_label_set_ellipsize(GTK_LABEL(desc), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(desc), 42);
    gtk_widget_set_hexpand(desc, TRUE);
    gtk_box_pack_start(GTK_BOX(box), desc, TRUE, TRUE, 0);

    if (def->dangerous) {
        GtkWidget *warn = ui_label("DANGER", "badge danger");
        gtk_widget_set_valign(warn, GTK_ALIGN_CENTER);
        gtk_widget_set_tooltip_text(warn, def->tooltip ? def->tooltip : "Dangerous option: requires Safe Mode off and extra confirmation.");
        gtk_box_pack_start(GTK_BOX(box), warn, FALSE, FALSE, 0);
    }

    if (!def->is_bool) {
        switch (def->type) {
            case FLAG_INT: {
                row->kind = INPUT_SPIN;
                row->input = gtk_spin_button_new_with_range(def->int_min, def->int_max, 1);
                gtk_spin_button_set_digits(GTK_SPIN_BUTTON(row->input), 0);
                int val = atoi(current);
                if (val < def->int_min) val = def->int_min;
                if (val > def->int_max) val = def->int_max;
                gtk_spin_button_set_value(GTK_SPIN_BUTTON(row->input), val);
                g_signal_connect(row->input, "value-changed", G_CALLBACK(on_spin_changed), row);
                break;
            }
            case FLAG_ENUM: {
                row->kind = INPUT_COMBO;
                row->input = gtk_combo_box_text_new();
                char **allowed = g_strsplit(def->allowed ? def->allowed : "", ",", -1);
                gboolean found = FALSE;
                for (int i = 0; allowed[i]; i++) {
                    char *item = g_strstrip(allowed[i]);
                    if (!*item) continue;
                    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(row->input), item);
                    if (g_strcmp0(item, current) == 0) found = TRUE;
                }
                g_strfreev(allowed);
                if (!found && *current) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(row->input), current);
                /* Set active to matching item. */
                GtkTreeModel *model = gtk_combo_box_get_model(GTK_COMBO_BOX(row->input));
                GtkTreeIter iter;
                int idx = 0;
                if (gtk_tree_model_get_iter_first(model, &iter)) {
                    do {
                        char *text = NULL;
                        gtk_tree_model_get(model, &iter, 0, &text, -1);
                        if (g_strcmp0(text, current) == 0) { gtk_combo_box_set_active(GTK_COMBO_BOX(row->input), idx); g_free(text); break; }
                        g_free(text);
                        idx++;
                    } while (gtk_tree_model_iter_next(model, &iter));
                }
                if (gtk_combo_box_get_active(GTK_COMBO_BOX(row->input)) < 0) gtk_combo_box_set_active(GTK_COMBO_BOX(row->input), 0);
                g_signal_connect(row->input, "changed", G_CALLBACK(on_combo_changed), row);
                break;
            }
            case FLAG_MULTI_TEXT: {
                row->kind = INPUT_TEXTVIEW;
                row->input = ui_text_view(TRUE, TRUE);
                gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(row->input), GTK_WRAP_CHAR);
                gtk_widget_set_size_request(row->input, 200, 44);
                ui_text_view_set_text(row->input, current);
                GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(row->input));
                g_signal_connect(buf, "changed", G_CALLBACK(on_buffer_changed), row);
                GtkWidget *sw = ui_scrolled(row->input, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
                gtk_widget_set_size_request(sw, 210, 46);
                gtk_widget_set_hexpand(sw, FALSE);
                gtk_widget_set_valign(sw, GTK_ALIGN_CENTER);
                row->input = row->input;
                gtk_box_pack_start(GTK_BOX(box), sw, FALSE, FALSE, 0);
                /* Store the view; sw is its container. */
                gtk_widget_set_sensitive(row->input, enabled);
                gtk_widget_set_sensitive(sw, enabled);
                /* We need the scrolled wrapper sensitivity to follow the view; use row->browse as wrapper holder. */
                row->browse = sw;
                row->updating = FALSE;
                return box;
            }
            case FLAG_SECRET: {
                row->kind = INPUT_ENTRY;
                row->input = gtk_entry_new();
                gtk_entry_set_visibility(GTK_ENTRY(row->input), FALSE);
                gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), def->value_name ? def->value_name : "secret");
                gtk_entry_set_text(GTK_ENTRY(row->input), current);
                g_signal_connect(row->input, "changed", G_CALLBACK(on_entry_changed), row);
                row->eye = gtk_button_new_from_icon_name("view-reveal-symbolic", GTK_ICON_SIZE_BUTTON);
                gtk_widget_set_tooltip_text(row->eye, "Show or hide the secret value");
                g_signal_connect(row->eye, "clicked", G_CALLBACK(on_eye_clicked), row);
                break;
            }
            default: {
                row->kind = INPUT_ENTRY;
                row->input = gtk_entry_new();
                const char *ph = def->value_name ? def->value_name : "";
                if (g_strcmp0(def->id, "technique") == 0) {
                    gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "letters from B,E,U,S,T,Q (e.g. BEUSTQ)");
                } else if (def->type == FLAG_MULTI_ENUM && def->allowed) {
                    char *p = g_strdup_printf("comma-separated: %s", def->allowed);
                    gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), p);
                    g_free(p);
                } else if (def->type == FLAG_FILE) gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "path to file");
                else if (def->type == FLAG_DIR) gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "path to directory");
                else if (g_strcmp0(def->id, "url") == 0) gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "https://authorized-host/path?param=value");
                else if (g_strcmp0(def->id, "test-parameter") == 0) gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "comma-separated parameter names");
                else if (g_strcmp0(def->id, "tamper") == 0) gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), "comma-separated tamper scripts");
                else gtk_entry_set_placeholder_text(GTK_ENTRY(row->input), ph);
                gtk_entry_set_text(GTK_ENTRY(row->input), current);
                g_signal_connect(row->input, "changed", G_CALLBACK(on_entry_changed), row);
                if (def->type == FLAG_FILE || def->type == FLAG_DIR) {
                    row->browse = ui_button("Browse", "document-open-symbolic");
                    gtk_widget_set_valign(row->browse, GTK_ALIGN_CENTER);
                    g_signal_connect(row->browse, "clicked", G_CALLBACK(on_browse_clicked), row);
                }
                break;
            }
        }
        gtk_widget_set_size_request(row->input, 220, -1);
        gtk_widget_set_valign(row->input, GTK_ALIGN_CENTER);
        gtk_box_pack_start(GTK_BOX(box), row->input, FALSE, FALSE, 0);
        if (row->browse) gtk_box_pack_start(GTK_BOX(box), row->browse, FALSE, FALSE, 0);
        if (row->eye) gtk_box_pack_start(GTK_BOX(box), row->eye, FALSE, FALSE, 0);
        gtk_widget_set_sensitive(row->input, enabled);
        if (row->browse) gtk_widget_set_sensitive(row->browse, enabled);
        if (row->eye) gtk_widget_set_sensitive(row->eye, enabled);
    }

    g_signal_connect(row->check, "toggled", G_CALLBACK(on_flag_toggled), row);
    row->updating = FALSE;
    return box;
}

static void build_rows(ScanConfigPage *page) {
    gsize count = 0;
    const FlagDef *registry = flag_registry(&count);
    page->rows = g_new0(FlagRow, count);
    page->n_rows = (guint)count;
    for (gsize i = 0; i < count; i++) {
        GtkWidget *row = make_row(page, &page->rows[i], &registry[i]);
        gtk_box_pack_start(GTK_BOX(page->list_box), row, FALSE, FALSE, 0);
    }
}

/* ------------------------------------------------------------------------- */
/* Presets                                                                   */
/* ------------------------------------------------------------------------- */

static void refresh_presets_combo(ScanConfigPage *page) {
    page->updating_presets = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->preset_combo));
    for (guint i = 0; page->app->presets && i < page->app->presets->len; i++) {
        Preset *p = g_ptr_array_index(page->app->presets, i);
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->preset_combo), p->name ? p->name : "Unnamed preset");
    }
    if (page->app->presets && page->app->presets->len > 0) gtk_combo_box_set_active(GTK_COMBO_BOX(page->preset_combo), 0);
    page->updating_presets = FALSE;
}

static void on_preset_load(GtkButton *button, gpointer user_data) {
    (void)button;
    ScanConfigPage *page = user_data;
    int idx = gtk_combo_box_get_active(GTK_COMBO_BOX(page->preset_combo));
    if (idx < 0 || !page->app->presets || (guint)idx >= page->app->presets->len) {
        app_notify(page->app, "warning", "Select a preset to load.");
        return;
    }
    Preset *p = g_ptr_array_index(page->app->presets, idx);
    flag_store_clear_all(page->app->flags);
    GError *err = NULL;
    if (!flag_store_from_json(page->app->flags, p->flags, &err)) {
        ui_message(page->app->window, GTK_MESSAGE_ERROR, "Could not load preset", err ? err->message : "Invalid preset data");
        g_clear_error(&err);
    } else {
        app_notify(page->app, "success", "Loaded preset '%s'. Review the command before scanning.", p->name ? p->name : "");
        app_emit(page->app, APP_EVENT_CONFIG);
    }
}

typedef struct {
    GtkWidget *dialog;
    GtkWidget *name;
    GtkWidget *desc;
    GtkWidget *error;
} PresetDialog;

static void on_preset_save(GtkButton *button, gpointer user_data) {
    (void)button;
    ScanConfigPage *page = user_data;
    PresetDialog d = {0};
    d.dialog = gtk_dialog_new_with_buttons("Save Preset", GTK_WINDOW(page->app->window),
                                           GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                           "_Cancel", GTK_RESPONSE_CANCEL, "_Save Preset", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(d.dialog), 440, -1);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(d.dialog));
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 14, 14, 14, 14);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_label("Preset name", "field-label"), FALSE, FALSE, 0);
    d.name = ui_entry("e.g. Authorized staging quick check", "");
    gtk_box_pack_start(GTK_BOX(box), d.name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_label("Description", "field-label"), FALSE, FALSE, 0);
    d.desc = ui_entry("When should this preset be used?", "");
    gtk_box_pack_start(GTK_BOX(box), d.desc, FALSE, FALSE, 0);
    d.error = ui_label("", "error-text");
    gtk_box_pack_start(GTK_BOX(box), d.error, FALSE, FALSE, 0);
    gtk_widget_show_all(d.dialog);
    for (;;) {
        if (gtk_dialog_run(GTK_DIALOG(d.dialog)) != GTK_RESPONSE_ACCEPT) break;
        char *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(d.name))));
        if (!*name) {
            gtk_label_set_text(GTK_LABEL(d.error), "Preset name is required.");
            g_free(name);
            continue;
        }
        gboolean exists = FALSE;
        for (guint i = 0; page->app->presets && i < page->app->presets->len; i++) {
            Preset *p = g_ptr_array_index(page->app->presets, i);
            if (g_strcmp0(p->name, name) == 0) exists = TRUE;
        }
        if (exists) {
            gtk_label_set_text(GTK_LABEL(d.error), "A preset with this name already exists. Choose another name.");
            g_free(name);
            continue;
        }
        char *desc = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(d.desc))));
        Preset *p = preset_new(name, desc, page->app->flags);
        g_ptr_array_add(page->app->presets, p);
        g_free(name); g_free(desc);
        gtk_widget_destroy(d.dialog);
        app_state_save_presets(page->app);
        refresh_presets_combo(page);
        app_notify(page->app, "success", "Preset saved.");
        return;
    }
    gtk_widget_destroy(d.dialog);
}

static void on_preset_delete(GtkButton *button, gpointer user_data) {
    (void)button;
    ScanConfigPage *page = user_data;
    int idx = gtk_combo_box_get_active(GTK_COMBO_BOX(page->preset_combo));
    if (idx < 0 || !page->app->presets || (guint)idx >= page->app->presets->len) {
        app_notify(page->app, "warning", "Select a preset to delete.");
        return;
    }
    Preset *p = g_ptr_array_index(page->app->presets, idx);
    char *msg = g_strdup_printf("Delete preset '%s'?", p->name ? p->name : "");
    gboolean ok = ui_confirm(page->app->window, "Delete preset", msg, "Delete Preset", TRUE);
    g_free(msg);
    if (!ok) return;
    g_ptr_array_remove_index(page->app->presets, idx);
    app_state_save_presets(page->app);
    refresh_presets_combo(page);
    app_notify(page->app, "info", "Preset deleted.");
}

/* ------------------------------------------------------------------------- */
/* Target selector / actions                                                 */
/* ------------------------------------------------------------------------- */

static void refresh_target_combo(ScanConfigPage *page) {
    page->updating_targets = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(page->target_combo));
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->target_combo), "Load target into flags...");
    Project *proj = app_current_project(page->app);
    for (guint i = 0; proj && proj->targets && i < proj->targets->len; i++) {
        Target *t = g_ptr_array_index(proj->targets, i);
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->target_combo), t->url ? t->url : "");
    }
    gtk_combo_box_set_active(GTK_COMBO_BOX(page->target_combo), 0);
    page->updating_targets = FALSE;
}

static void on_target_selected(GtkComboBox *combo, gpointer user_data) {
    ScanConfigPage *page = user_data;
    if (page->updating_targets) return;
    int idx = gtk_combo_box_get_active(combo);
    Project *proj = app_current_project(page->app);
    if (idx <= 0 || !proj || !proj->targets || (guint)(idx - 1) >= proj->targets->len) return;
    Target *t = g_ptr_array_index(proj->targets, idx - 1);
    app_load_target_into_flags(page->app, t);
    app_notify(page->app, "success", "Loaded target into flags: %s", t->url);
    /* Reset combo back to placeholder without re-triggering. */
    page->updating_targets = TRUE;
    gtk_combo_box_set_active(combo, 0);
    page->updating_targets = FALSE;
}

static void on_reset_defaults(GtkButton *button, gpointer user_data) {
    (void)button;
    ScanConfigPage *page = user_data;
    if (!ui_confirm(page->app->window, "Reset options",
                    "Reset every sqlmap option to the conservative defaults? The target URL, tamper selection and other configured options will be cleared.",
                    "Reset Defaults", TRUE)) return;
    flag_store_reset_defaults(page->app->flags);
    app_notify(page->app, "info", "Options reset to conservative defaults.");
    app_emit(page->app, APP_EVENT_CONFIG);
}

static void on_copy_command(GtkButton *button, gpointer user_data) {
    (void)button;
    ScanConfigPage *page = user_data;
    const char *text = gtk_label_get_text(GTK_LABEL(page->preview_label));
    if (!text || !*text) return;
    ui_copy_text(page->app->window, text);
    app_notify(page->app, "info", "Command copied to clipboard. Secrets are masked in the copied preview.");
}

static void on_start_scan(GtkButton *button, gpointer user_data) {
    (void)button;
    execution_view_confirm_and_start(user_data);
}

/* ------------------------------------------------------------------------- */
/* Event listeners                                                           */
/* ------------------------------------------------------------------------- */

static void scan_config_on_config(AppState *app, gpointer user_data) {
    (void)app;
    ScanConfigPage *page = user_data;
    sync_all_rows(page);
    apply_filter(page);
    scan_config_refresh_preview(page);
}

static void scan_config_on_data(AppState *app, gpointer user_data) {
    (void)app;
    ScanConfigPage *page = user_data;
    refresh_target_combo(page);
    refresh_presets_combo(page);
    scan_config_refresh_preview(page);
}

GtkWidget *scan_config_page_new(AppState *app) {
    ScanConfigPage *page = g_new0(ScanConfigPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");

    GtkWidget *header_wrap = ui_vbox(0);
    ui_set_margins(header_wrap, 18, 20, 4, 20);
    gtk_box_pack_start(GTK_BOX(header_wrap), ui_page_header("Scan Configuration",
        "Every option comes from the central sqlmap flag registry. Search, filter and enable options — the command preview and validation update live."), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(outer), header_wrap, FALSE, FALSE, 0);

    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(outer), paned, TRUE, TRUE, 0);

    /* Left: filter + option list */
    GtkWidget *left = ui_vbox(8);
    ui_set_margins(left, 10, 8, 12, 20);
    GtkWidget *filter_box = ui_vbox(6);
    GtkWidget *search_row = ui_hbox(8);
    page->search_entry = ui_entry("Search options by name, flag or description (e.g. level, tamper, --os-shell)...", "");
    g_signal_connect(page->search_entry, "changed", G_CALLBACK(on_filter_changed), page);
    gtk_box_pack_start(GTK_BOX(search_row), page->search_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(filter_box), search_row, FALSE, FALSE, 0);

    GtkWidget *filter_row = ui_hbox(8);
    page->category_combo = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->category_combo), "All categories");
    for (int c = 0; c < FLAG_CAT_COUNT; c++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(page->category_combo), flag_category_name((FlagCategory)c));
    gtk_combo_box_set_active(GTK_COMBO_BOX(page->category_combo), 0);
    g_signal_connect(page->category_combo, "changed", G_CALLBACK(on_filter_changed), page);
    gtk_box_pack_start(GTK_BOX(filter_row), page->category_combo, FALSE, FALSE, 0);
    page->enabled_only = gtk_check_button_new_with_label("Enabled options only");
    g_signal_connect(page->enabled_only, "toggled", G_CALLBACK(on_filter_changed), page);
    gtk_box_pack_start(GTK_BOX(filter_row), page->enabled_only, FALSE, FALSE, 0);
    page->filter_label = ui_label("", "dim");
    gtk_box_pack_end(GTK_BOX(filter_row), page->filter_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(filter_box), filter_row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), ui_card(NULL, filter_box), FALSE, FALSE, 0);

    page->list_box = ui_vbox(2);
    GtkWidget *list_scroll = ui_scrolled(page->list_box, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    ui_add_class(list_scroll, "tree-scrolled");
    gtk_box_pack_start(GTK_BOX(left), list_scroll, TRUE, TRUE, 0);
    gtk_paned_pack1(GTK_PANED(paned), left, TRUE, TRUE);

    /* Right: preview, validation, presets, start */
    GtkWidget *right = ui_vbox(10);
    ui_set_margins(right, 10, 20, 12, 8);
    GtkWidget *right_scroll = ui_scrolled(right, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_size_request(right_scroll, 440, -1);
    gtk_paned_pack2(GTK_PANED(paned), right_scroll, FALSE, TRUE);

    /* Target + presets card */
    GtkWidget *target_box = ui_vbox(8);
    page->target_combo = gtk_combo_box_text_new();
    g_signal_connect(page->target_combo, "changed", G_CALLBACK(on_target_selected), page);
    gtk_box_pack_start(GTK_BOX(target_box), ui_label("Load a target from the current project", "field-label"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(target_box), page->target_combo, FALSE, FALSE, 0);
    page->scope_target_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->scope_target_label), TRUE);
    gtk_box_pack_start(GTK_BOX(target_box), page->scope_target_label, FALSE, FALSE, 0);
    GtkWidget *preset_label = ui_label("Presets", "field-label");
    gtk_box_pack_start(GTK_BOX(target_box), preset_label, FALSE, FALSE, 6);
    page->preset_combo = gtk_combo_box_text_new();
    gtk_box_pack_start(GTK_BOX(target_box), page->preset_combo, FALSE, FALSE, 0);
    GtkWidget *preset_actions = ui_hbox(6);
    GtkWidget *load_btn = ui_button("Load", "document-open-symbolic");
    g_signal_connect(load_btn, "clicked", G_CALLBACK(on_preset_load), page);
    gtk_box_pack_start(GTK_BOX(preset_actions), load_btn, FALSE, FALSE, 0);
    GtkWidget *save_btn = ui_button("Save As...", "document-save-symbolic");
    g_signal_connect(save_btn, "clicked", G_CALLBACK(on_preset_save), page);
    gtk_box_pack_start(GTK_BOX(preset_actions), save_btn, FALSE, FALSE, 0);
    GtkWidget *del_btn = ui_button("Delete", "user-trash-symbolic");
    g_signal_connect(del_btn, "clicked", G_CALLBACK(on_preset_delete), page);
    gtk_box_pack_start(GTK_BOX(preset_actions), del_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(target_box), preset_actions, FALSE, FALSE, 0);
    GtkWidget *reset_btn = ui_button("Reset All to Defaults", "view-refresh-symbolic");
    g_signal_connect(reset_btn, "clicked", G_CALLBACK(on_reset_defaults), page);
    gtk_box_pack_start(GTK_BOX(target_box), reset_btn, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(right), ui_card("Target & presets", target_box), FALSE, FALSE, 0);

    /* Command preview */
    GtkWidget *preview_box = ui_vbox(8);
    page->preview_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(page->preview_label), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(page->preview_label), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(page->preview_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(page->preview_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->preview_label), 46);
    ui_add_class(page->preview_label, "command-preview");
    gtk_box_pack_start(GTK_BOX(preview_box), page->preview_label, FALSE, FALSE, 0);
    GtkWidget *preview_row = ui_hbox(8);
    GtkWidget *copy_btn = ui_button("Copy Masked Command", "edit-copy-symbolic");
    g_signal_connect(copy_btn, "clicked", G_CALLBACK(on_copy_command), page);
    gtk_box_pack_start(GTK_BOX(preview_row), copy_btn, FALSE, FALSE, 0);
    GtkWidget *mask_note = ui_label("Secrets (credentials, cookies, auth headers) are masked in the preview and reports.", "dim");
    gtk_label_set_line_wrap(GTK_LABEL(mask_note), TRUE);
    gtk_widget_set_hexpand(mask_note, TRUE);
    gtk_box_pack_start(GTK_BOX(preview_row), mask_note, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(preview_box), preview_row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right), ui_card("Command preview", preview_box), FALSE, FALSE, 0);

    /* Validation + safety + start */
    GtkWidget *val_box = ui_vbox(8);
    page->safe_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->safe_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->safe_label), 54);
    gtk_box_pack_start(GTK_BOX(val_box), page->safe_label, FALSE, FALSE, 0);
    page->danger_callout = ui_label("", "callout info");
    gtk_label_set_line_wrap(GTK_LABEL(page->danger_callout), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->danger_callout), 54);
    gtk_box_pack_start(GTK_BOX(val_box), page->danger_callout, FALSE, FALSE, 0);
    page->errors_label = ui_label("", "error-text");
    gtk_label_set_line_wrap(GTK_LABEL(page->errors_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->errors_label), 54);
    gtk_label_set_selectable(GTK_LABEL(page->errors_label), TRUE);
    gtk_box_pack_start(GTK_BOX(val_box), page->errors_label, FALSE, FALSE, 0);
    page->warnings_label = ui_label("", "warning-text");
    gtk_label_set_line_wrap(GTK_LABEL(page->warnings_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->warnings_label), 54);
    gtk_label_set_selectable(GTK_LABEL(page->warnings_label), TRUE);
    gtk_box_pack_start(GTK_BOX(val_box), page->warnings_label, FALSE, FALSE, 0);
    page->valid_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->valid_label), TRUE);
    gtk_box_pack_start(GTK_BOX(val_box), page->valid_label, FALSE, FALSE, 0);
    page->start_button = ui_primary_button("Start Scan...", "media-playback-start-symbolic");
    gtk_widget_set_size_request(page->start_button, -1, 40);
    g_signal_connect(page->start_button, "clicked", G_CALLBACK(on_start_scan), page);
    gtk_box_pack_start(GTK_BOX(val_box), page->start_button, FALSE, FALSE, 4);
    GtkWidget *start_note = ui_muted("Every scan opens a confirmation dialog with an authorization checkbox. A scan never starts silently.");
    gtk_box_pack_start(GTK_BOX(val_box), start_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right), ui_card("Validation & safety", val_box), FALSE, FALSE, 0);

    build_rows(page);
    refresh_target_combo(page);
    refresh_presets_combo(page);
    apply_filter(page);
    scan_config_refresh_preview(page);

    app_on(app, APP_EVENT_CONFIG, scan_config_on_config, page);
    app_on(app, APP_EVENT_DATA, scan_config_on_data, page);
    return outer;
}
