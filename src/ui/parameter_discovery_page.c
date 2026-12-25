#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    AppState *app;
    GtkWidget *tree;
    GtkListStore *store;
    GtkWidget *summary;
    GtkWidget *preview;
    GtkWidget *empty_label;
    gboolean updating;
} ParamPage;

static int selected_row_index(ParamPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return -1;
    char *idx = NULL;
    gtk_tree_model_get(model, &iter, 7, &idx, -1);
    int value = idx ? atoi(idx) : -1;
    g_free(idx);
    return value;
}

static void refresh_preview(ParamPage *page) {
    if (!page->app->params || page->app->params->len == 0) {
        ui_text_view_set_text(page->preview, "No parameters discovered yet. Use the URL & Request Analyzer, HTML Form Discovery, or add a custom parameter.");
        return;
    }
    const char *url = flag_get_value(page->app->flags, "url");
    HttpRequest *base = page->app->analyzer_base_request;
    if (!base && (!url || !*url)) {
        ui_text_view_set_text(page->preview, "No base request or target URL is set yet. Load a target or analyze a request, then the selected parameter preview will appear here.");
        return;
    }
    char *preview = params_preview_request(base, url, page->app->params);
    ui_text_view_set_text(page->preview, preview ? preview : "");
    g_free(preview);
}

static void refresh_params(AppState *app, gpointer user_data) {
    ParamPage *page = user_data;
    page->updating = TRUE;
    gtk_list_store_clear(page->store);
    guint total = app->params ? app->params->len : 0;
    guint selected = 0;
    for (guint i = 0; i < total; i++) {
        DiscoveredParam *p = g_ptr_array_index(app->params, i);
        if (p->selected) selected++;
        char *masked = validators_mask_value(p->name, p->value);
        char *idx = g_strdup_printf("%u", i);
        GtkTreeIter iter;
        gtk_list_store_append(page->store, &iter);
        gtk_list_store_set(page->store, &iter,
                           0, p->selected, 1, p->name ? p->name : "", 2, masked ? masked : "",
                           3, p->location ? p->location : "", 4, p->data_type ? p->data_type : "",
                           5, p->source ? p->source : "", 6, p->custom ? "custom" : "", 7, idx, -1);
        g_free(masked);
        g_free(idx);
    }
    page->updating = FALSE;
    char *summary = g_strdup_printf("%u of %u parameter%s selected for testing", selected, total, total == 1 ? "" : "s");
    gtk_label_set_text(GTK_LABEL(page->summary), summary);
    g_free(summary);
    gtk_widget_set_visible(page->tree, total > 0);
    gtk_widget_set_visible(page->empty_label, total == 0);
    refresh_preview(page);
}

static void on_toggle(GtkCellRendererToggle *renderer, gchar *path_str, gpointer user_data) {
    (void)renderer;
    ParamPage *page = user_data;
    GtkTreePath *path = gtk_tree_path_new_from_string(path_str);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter(GTK_TREE_MODEL(page->store), &iter, path)) {
        char *idx = NULL;
        gtk_tree_model_get(GTK_TREE_MODEL(page->store), &iter, 7, &idx, -1);
        int i = idx ? atoi(idx) : -1;
        g_free(idx);
        if (i >= 0 && page->app->params && (guint)i < page->app->params->len) {
            DiscoveredParam *p = g_ptr_array_index(page->app->params, i);
            p->selected = !p->selected;
            gtk_list_store_set(page->store, &iter, 0, p->selected, -1);
            guint selected = 0;
            for (guint k = 0; k < page->app->params->len; k++) {
                DiscoveredParam *q = g_ptr_array_index(page->app->params, k);
                if (q->selected) selected++;
            }
            char *summary = g_strdup_printf("%u of %u parameter%s selected for testing", selected, page->app->params->len,
                                            page->app->params->len == 1 ? "" : "s");
            gtk_label_set_text(GTK_LABEL(page->summary), summary);
            g_free(summary);
            refresh_preview(page);
        }
    }
    gtk_tree_path_free(path);
}

static void on_select_all(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    for (guint i = 0; page->app->params && i < page->app->params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(page->app->params, i);
        p->selected = TRUE;
    }
    app_emit(page->app, APP_EVENT_DATA);
}

static void on_select_none(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    for (guint i = 0; page->app->params && i < page->app->params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(page->app->params, i);
        p->selected = FALSE;
    }
    app_emit(page->app, APP_EVENT_DATA);
}

static void on_clear_all(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    if (!page->app->params || page->app->params->len == 0) return;
    if (!ui_confirm(page->app->window, "Clear discovered parameters",
                    "Remove all discovered and custom parameters from this session?", "Clear All", TRUE)) return;
    app_params_clear(page->app);
    app_notify(page->app, "info", "Parameter list cleared.");
}

static void on_remove_selected(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    int idx = selected_row_index(page);
    if (idx < 0 || !page->app->params || (guint)idx >= page->app->params->len) {
        app_notify(page->app, "warning", "Select a parameter row to remove.");
        return;
    }
    DiscoveredParam *p = g_ptr_array_index(page->app->params, idx);
    char *name = g_strdup(p->name);
    g_ptr_array_remove_index(page->app->params, idx);
    app_emit(page->app, APP_EVENT_DATA);
    app_notify(page->app, "info", "Removed parameter '%s'.", name ? name : "");
    g_free(name);
}

typedef struct {
    GtkWidget *dialog;
    GtkWidget *name;
    GtkWidget *value;
    GtkWidget *location;
    GtkWidget *error;
} CustomParamDialog;

static void on_add_custom(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    CustomParamDialog d = {0};
    d.dialog = gtk_dialog_new_with_buttons("Add Custom Parameter", GTK_WINDOW(page->app->window),
                                           GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                           "_Cancel", GTK_RESPONSE_CANCEL, "_Add", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(d.dialog), 440, -1);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(d.dialog));
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 14, 14, 14, 14);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_label("Parameter name", "field-label"), FALSE, FALSE, 0);
    d.name = ui_entry("e.g. search", "");
    gtk_box_pack_start(GTK_BOX(box), d.name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_label("Value", "field-label"), FALSE, FALSE, 0);
    d.value = ui_entry("e.g. test", "");
    gtk_box_pack_start(GTK_BOX(box), d.value, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_label("Location", "field-label"), FALSE, FALSE, 0);
    d.location = gtk_combo_box_text_new();
    const char *locs[] = { "GET", "POST", "Cookie", "Header", "URI", NULL };
    for (int i = 0; locs[i]; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(d.location), locs[i]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(d.location), 0);
    gtk_box_pack_start(GTK_BOX(box), d.location, FALSE, FALSE, 0);
    d.error = ui_label("", "error-text");
    gtk_box_pack_start(GTK_BOX(box), d.error, FALSE, FALSE, 0);
    gtk_widget_show_all(d.dialog);
    for (;;) {
        int resp = gtk_dialog_run(GTK_DIALOG(d.dialog));
        if (resp != GTK_RESPONSE_ACCEPT) break;
        char *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(d.name))));
        if (!*name) {
            gtk_label_set_text(GTK_LABEL(d.error), "Parameter name is required.");
            g_free(name);
            continue;
        }
        char *value = g_strdup(gtk_entry_get_text(GTK_ENTRY(d.value)));
        char *loc = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(d.location));
        DiscoveredParam *p = discovered_param_new(name, value, loc ? loc : "GET", "Custom entry", TRUE, TRUE);
        g_free(name); g_free(value); g_free(loc);
        gtk_widget_destroy(d.dialog);
        app_params_add(page->app, p);
        app_notify(page->app, "success", "Custom parameter added.");
        return;
    }
    gtk_widget_destroy(d.dialog);
}

static void on_apply_to_scan(GtkButton *button, gpointer user_data) {
    (void)button;
    ParamPage *page = user_data;
    AppState *app = page->app;
    if (!app->params || app->params->len == 0) {
        app_notify(app, "warning", "No parameters to apply. Discover parameters first.");
        return;
    }
    GString *names = g_string_new(NULL);
    guint selected = 0;
    for (guint i = 0; i < app->params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(app->params, i);
        if (!p->selected || !p->name || !*p->name) continue;
        if (names->len) g_string_append_c(names, ',');
        g_string_append(names, p->name);
        selected++;
    }
    if (selected == 0) {
        g_string_free(names, TRUE);
        app_notify(app, "warning", "Select at least one parameter to test.");
        return;
    }
    const char *url = flag_get_value(app->flags, "url");
    HttpRequest *base = app->analyzer_base_request;
    if (base && base->absolute_url && *base->absolute_url) {
        flag_set_value(app->flags, "url", base->absolute_url);
        if (base->method && g_ascii_strcasecmp(base->method, "GET") != 0) flag_set_value(app->flags, "method", base->method);
        else flag_disable(app->flags, "method");
        if (base->body && *base->body) flag_set_value(app->flags, "data", base->body);
        else flag_disable(app->flags, "data");
        const char *cookie = http_request_header(base, "Cookie");
        if (cookie && *cookie) flag_set_value(app->flags, "cookie", cookie);
    } else if (!url || !*url) {
        g_string_free(names, TRUE);
        ui_message(app->window, GTK_MESSAGE_WARNING, "No target URL set",
                   "Load an authorized target into Scan Configuration or analyze a request first, then apply the parameter selection.");
        return;
    }
    flag_set_value(app->flags, "test-parameter", names->str);
    app_notify(app, "success", "Applied %u selected parameter%s to Scan Configuration (-p %s).", selected,
               selected == 1 ? "" : "s", names->str);
    g_string_free(names, TRUE);
    app_emit(app, APP_EVENT_CONFIG);
    app_navigate(app, PAGE_SCAN_CONFIG);
}

GtkWidget *parameter_discovery_page_new(AppState *app) {
    ParamPage *page = g_new0(ParamPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Parameter Discovery",
        "Review parameters extracted from URLs, requests and HTML forms. Selected parameters are passed to sqlmap via -p so testing is scoped to what you choose."), FALSE, FALSE, 0);

    GtkWidget *top = ui_vbox(8);
    GtkWidget *top_row = ui_hbox(8);
    page->summary = ui_section_title("0 of 0 parameters selected");
    gtk_box_pack_start(GTK_BOX(top_row), page->summary, FALSE, FALSE, 0);
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(top_row), spacer, TRUE, TRUE, 0);
    GtkWidget *add_btn = ui_button("Add Custom", "list-add-symbolic");
    g_signal_connect(add_btn, "clicked", G_CALLBACK(on_add_custom), page);
    gtk_box_pack_end(GTK_BOX(top_row), add_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), top_row, FALSE, FALSE, 0);

    GtkWidget *actions = ui_hbox(6);
    GtkWidget *all_btn = ui_button("Select All", "checkbox-checked-symbolic");
    g_signal_connect(all_btn, "clicked", G_CALLBACK(on_select_all), page);
    gtk_box_pack_start(GTK_BOX(actions), all_btn, FALSE, FALSE, 0);
    GtkWidget *none_btn = ui_button("Select None", "checkbox-symbolic");
    g_signal_connect(none_btn, "clicked", G_CALLBACK(on_select_none), page);
    gtk_box_pack_start(GTK_BOX(actions), none_btn, FALSE, FALSE, 0);
    GtkWidget *remove_btn = ui_button("Remove Row", "list-remove-symbolic");
    g_signal_connect(remove_btn, "clicked", G_CALLBACK(on_remove_selected), page);
    gtk_box_pack_start(GTK_BOX(actions), remove_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_danger_button("Clear All", "user-trash-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_all), page);
    gtk_box_pack_start(GTK_BOX(actions), clear_btn, FALSE, FALSE, 0);
    GtkWidget *apply_btn = ui_primary_button("Apply Selection to Scan Configuration", "media-playback-start-symbolic");
    g_signal_connect(apply_btn, "clicked", G_CALLBACK(on_apply_to_scan), page);
    gtk_box_pack_end(GTK_BOX(actions), apply_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), actions, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card(NULL, top), FALSE, FALSE, 0);

    GtkWidget *table_box = ui_vbox(8);
    page->store = gtk_list_store_new(8, G_TYPE_BOOLEAN, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                     G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->store));
    g_object_unref(page->store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    GtkCellRenderer *toggle = gtk_cell_renderer_toggle_new();
    g_signal_connect(toggle, "toggled", G_CALLBACK(on_toggle), page);
    gtk_tree_view_append_column(GTK_TREE_VIEW(page->tree), gtk_tree_view_column_new_with_attributes("Test", toggle, "active", 0, NULL));
    const char *titles[6] = { "Parameter", "Value (sensitive values masked)", "Location", "Inferred type", "Source", "Origin" };
    for (int i = 0; i < 6; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i + 1, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i == 4);
        gtk_tree_view_column_set_min_width(c, i == 4 ? 180 : 90);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->tree), c);
    }
    GtkWidget *tree_scroll = ui_tree_scrolled(page->tree);
    gtk_widget_set_size_request(tree_scroll, -1, 260);
    gtk_box_pack_start(GTK_BOX(table_box), tree_scroll, TRUE, TRUE, 0);
    page->empty_label = ui_muted("No parameters yet. Extract them from the URL & Request Analyzer or HTML Form Discovery, or add a custom parameter. Values for sensitive names (password, token, session, etc.) are masked in this table.");
    gtk_label_set_line_wrap(GTK_LABEL(page->empty_label), TRUE);
    gtk_box_pack_start(GTK_BOX(table_box), page->empty_label, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Discovered parameters", table_box), FALSE, FALSE, 0);

    GtkWidget *preview_box = ui_vbox(6);
    gtk_box_pack_start(GTK_BOX(preview_box), ui_muted("Request preview with the selected parameter summary (nothing is sent):"), FALSE, FALSE, 0);
    page->preview = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->preview, -1, 170);
    gtk_box_pack_start(GTK_BOX(preview_box), ui_scrolled(page->preview, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui_card("Selection preview", preview_box), FALSE, FALSE, 0);

    app_on(app, APP_EVENT_DATA, refresh_params, page);
    app_on(app, APP_EVENT_CONFIG, refresh_params, page);
    refresh_params(app, page);
    return outer;
}
