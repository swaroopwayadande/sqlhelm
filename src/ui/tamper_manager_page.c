#include "sqlhelm.h"
#include <string.h>

typedef struct {
    AppState *app;
    GtkWidget *search;
    GtkWidget *tree;
    GtkListStore *store;
    GtkWidget *chain_tree;
    GtkListStore *chain_store;
    GtkWidget *chain_empty;
    GtkWidget *attached_label;
    GtkWidget *detail;
    GtkWidget *custom_entry;
    GtkWidget *count_label;
    gboolean refreshing;
} TamperPage;

static GPtrArray *chain_from_flags(AppState *app) {
    GPtrArray *names = g_ptr_array_new_with_free_func(g_free);
    const char *value = flag_get_value(app->flags, "tamper");
    if (!value || !*value) return names;
    char **parts = g_strsplit_set(value, ",\n", -1);
    for (int i = 0; parts[i]; i++) {
        char *t = g_strstrip(g_strdup(parts[i]));
        if (*t) g_ptr_array_add(names, t);
        else g_free(t);
    }
    g_strfreev(parts);
    return names;
}

static gboolean chain_contains(GPtrArray *chain, const char *name) {
    for (guint i = 0; chain && i < chain->len; i++) {
        if (g_strcmp0(g_ptr_array_index(chain, i), name) == 0) return TRUE;
    }
    return FALSE;
}

static void set_chain(AppState *app, GPtrArray *chain) {
    if (!chain || chain->len == 0) {
        flag_disable(app->flags, "tamper");
    } else {
        GString *s = g_string_new(NULL);
        for (guint i = 0; i < chain->len; i++) {
            if (i > 0) g_string_append_c(s, ',');
            g_string_append(s, (char *)g_ptr_array_index(chain, i));
        }
        flag_set_value(app->flags, "tamper", s->str);
        g_string_free(s, TRUE);
    }
    app_emit(app, APP_EVENT_CONFIG);
}

static char *selected_installed_name(TamperPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return NULL;
    char *name = NULL;
    gtk_tree_model_get(model, &iter, 1, &name, -1);
    return name;
}

static int selected_chain_index(TamperPage *page) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(page->chain_tree));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return -1;
    char *idx = NULL;
    gtk_tree_model_get(model, &iter, 2, &idx, -1);
    int value = idx ? atoi(idx) : -1;
    g_free(idx);
    return value;
}

static void refresh_chain(TamperPage *page) {
    gtk_list_store_clear(page->chain_store);
    GPtrArray *chain = chain_from_flags(page->app);
    for (guint i = 0; i < chain->len; i++) {
        const char *name = g_ptr_array_index(chain, i);
        gboolean installed = tamper_manager_exists(page->app->tampers, name);
        char *idx = g_strdup_printf("%u", i);
        char *order = g_strdup_printf("%u", i + 1);
        GtkTreeIter iter;
        gtk_list_store_append(page->chain_store, &iter);
        gtk_list_store_set(page->chain_store, &iter, 0, order, 1, name, 2, idx, 3, installed ? "installed" : "not found in tamper dir", -1);
        g_free(idx); g_free(order);
    }
    gtk_widget_set_visible(page->chain_tree, chain->len > 0);
    gtk_widget_set_visible(page->chain_empty, chain->len == 0);
    GString *summary = g_string_new(NULL);
    if (chain->len == 0) g_string_append(summary, "No tamper scripts attached. sqlmap will send payloads without tampering.");
    else {
        g_string_append_printf(summary, "Active chain (%u script%s, applied in order): ", chain->len, chain->len == 1 ? "" : "s");
        for (guint i = 0; i < chain->len; i++) {
            if (i > 0) g_string_append(summary, " → ");
            g_string_append(summary, (char *)g_ptr_array_index(chain, i));
        }
    }
    gtk_label_set_text(GTK_LABEL(page->attached_label), summary->str);
    g_string_free(summary, TRUE);
    g_ptr_array_free(chain, TRUE);
}

static void fill_detail_from_selection(TamperPage *page) {
    char *name = selected_installed_name(page);
    if (!name) {
        ui_text_view_set_text(page->detail, "Select a tamper script to read its description.\n\nTamper scripts modify payloads before they are sent, typically to bypass WAF/IPS filters. The order in the active chain matters.");
        return;
    }
    TamperScript *found = NULL;
    for (guint i = 0; page->app->tampers && i < page->app->tampers->len; i++) {
        TamperScript *t = g_ptr_array_index(page->app->tampers, i);
        if (g_strcmp0(t->name, name) == 0) { found = t; break; }
    }
    char *dbms = NULL;
    gboolean prefix = tamper_name_is_known_prefix_dbms(name, &dbms);
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "Script: %s\n", name);
    if (prefix && dbms) g_string_append_printf(s, "Hint: %s\n", dbms);
    g_string_append_printf(s, "Installed: %s\n", found ? "yes" : "no (custom or missing script)");
    if (found && found->path) g_string_append_printf(s, "Path: %s\n", found->path);
    g_string_append(s, "\n");
    g_string_append(s, found && found->description && *found->description ? found->description : "No description available.");
    g_string_append_c(s, '\n');
    ui_text_view_set_text(page->detail, s->str);
    g_string_free(s, TRUE);
    g_free(dbms);
    g_free(name);
}

static void refresh_installed(TamperPage *page) {
    page->refreshing = TRUE;
    char *keep_selected = selected_installed_name(page);
    GPtrArray *chain = chain_from_flags(page->app);
    const char *query = gtk_entry_get_text(GTK_ENTRY(page->search));
    char *q = g_utf8_strdown(query ? query : "", -1);
    g_strstrip(q);
    gtk_list_store_clear(page->store);
    guint total = page->app->tampers ? page->app->tampers->len : 0;
    guint shown = 0;
    GtkTreeIter keep_iter;
    gboolean restore = FALSE;
    for (guint i = 0; i < total; i++) {
        TamperScript *t = g_ptr_array_index(page->app->tampers, i);
        char *name_l = g_utf8_strdown(t->name ? t->name : "", -1);
        char *desc_l = g_utf8_strdown(t->description ? t->description : "", -1);
        gboolean match = !*q || strstr(name_l, q) || strstr(desc_l, q);
        g_free(name_l);
        g_free(desc_l);
        if (!match) continue;
        char *dbms = NULL;
        char *hint = NULL;
        if (tamper_name_is_known_prefix_dbms(t->name, &dbms)) hint = g_strdup(dbms ? dbms : "DBMS-specific");
        else hint = g_strdup("Generic");
        g_free(dbms);
        GtkTreeIter iter;
        gtk_list_store_append(page->store, &iter);
        gtk_list_store_set(page->store, &iter, 0, chain_contains(chain, t->name) ? "Attached" : "",
                           1, t->name ? t->name : "", 2, hint, 3, t->description ? t->description : "",
                           4, t->path ? t->path : "", -1);
        if (keep_selected && g_strcmp0(keep_selected, t->name) == 0) { keep_iter = iter; restore = TRUE; }
        g_free(hint);
        shown++;
    }
    if (restore) {
        GtkTreePath *path = gtk_tree_model_get_path(GTK_TREE_MODEL(page->store), &keep_iter);
        gtk_tree_view_set_cursor(GTK_TREE_VIEW(page->tree), path, NULL, FALSE);
        gtk_tree_path_free(path);
    }
    char *count = g_strdup_printf("%u of %u installed scripts shown  ·  %u attached", shown, total, chain->len);
    gtk_label_set_text(GTK_LABEL(page->count_label), count);
    g_free(count);
    g_free(keep_selected);
    g_free(q);
    g_ptr_array_free(chain, TRUE);
    page->refreshing = FALSE;
    refresh_chain(page);
    fill_detail_from_selection(page);
}

static void attach_name(TamperPage *page, const char *name) {
    if (!name || !*name) return;
    GPtrArray *chain = chain_from_flags(page->app);
    if (chain_contains(chain, name)) {
        app_notify(page->app, "info", "Tamper script '%s' is already attached.", name);
        g_ptr_array_free(chain, TRUE);
        return;
    }
    if (!tamper_manager_exists(page->app->tampers, name)) {
        char *msg = g_strdup_printf("Tamper script '%s' is not in the installed tamper directory. Attach it anyway?", name);
        gboolean ok = ui_confirm(page->app->window, "Attach unknown tamper script", msg, "Attach Anyway", FALSE);
        g_free(msg);
        if (!ok) { g_ptr_array_free(chain, TRUE); return; }
    }
    g_ptr_array_add(chain, g_strdup(name));
    set_chain(page->app, chain);
    app_notify(page->app, "success", "Attached tamper script '%s'.", name);
    g_ptr_array_free(chain, TRUE);
}

static void on_attach(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    char *name = selected_installed_name(page);
    if (!name) {
        app_notify(page->app, "warning", "Select a tamper script from the installed list first.");
        return;
    }
    attach_name(page, name);
    g_free(name);
}

static void on_row_activated(GtkTreeView *tree, GtkTreePath *path, GtkTreeViewColumn *col, gpointer user_data) {
    (void)col;
    TamperPage *page = user_data;
    GtkTreeModel *model = gtk_tree_view_get_model(tree);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter(model, &iter, path)) {
        char *name = NULL;
        gtk_tree_model_get(model, &iter, 1, &name, -1);
        if (name) attach_name(page, name);
        g_free(name);
    }
}

static void on_search_changed(GtkEditable *editable, gpointer user_data) {
    (void)editable;
    TamperPage *page = user_data;
    if (!page->refreshing) refresh_installed(page);
}

static void on_selection_changed(GtkTreeSelection *sel, gpointer user_data) {
    (void)sel;
    TamperPage *page = user_data;
    if (!page->refreshing) fill_detail_from_selection(page);
}

static void on_remove_from_installed(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    char *name = selected_installed_name(page);
    if (!name) {
        app_notify(page->app, "warning", "Select an attached script to detach.");
        return;
    }
    GPtrArray *chain = chain_from_flags(page->app);
    for (guint i = 0; i < chain->len; i++) {
        if (g_strcmp0(g_ptr_array_index(chain, i), name) == 0) {
            g_ptr_array_remove_index(chain, i);
            break;
        }
    }
    set_chain(page->app, chain);
    app_notify(page->app, "info", "Detached tamper script '%s'.", name);
    g_ptr_array_free(chain, TRUE);
    g_free(name);
}

static void on_custom_add(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    char *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(page->custom_entry))));
    if (!*name) {
        app_notify(page->app, "warning", "Enter a tamper script name first.");
        g_free(name);
        return;
    }
    gboolean valid = TRUE;
    for (const char *p = name; *p; p++) {
        if (!(g_ascii_isalnum(*p) || *p == '_' || *p == '-')) { valid = FALSE; break; }
    }
    if (!valid) {
        app_notify(page->app, "error", "Tamper script names may contain only letters, digits, underscores and hyphens.");
        g_free(name);
        return;
    }
    attach_name(page, name);
    gtk_entry_set_text(GTK_ENTRY(page->custom_entry), "");
    g_free(name);
}

static void on_chain_remove(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    int idx = selected_chain_index(page);
    if (idx < 0) {
        app_notify(page->app, "warning", "Select a script in the active chain first.");
        return;
    }
    GPtrArray *chain = chain_from_flags(page->app);
    if ((guint)idx >= chain->len) { g_ptr_array_free(chain, TRUE); return; }
    char *name = g_strdup(g_ptr_array_index(chain, idx));
    g_ptr_array_remove_index(chain, idx);
    set_chain(page->app, chain);
    app_notify(page->app, "info", "Removed '%s' from the tamper chain.", name);
    g_free(name);
    g_ptr_array_free(chain, TRUE);
}

static void move_chain(TamperPage *page, int delta) {
    int idx = selected_chain_index(page);
    if (idx < 0) {
        app_notify(page->app, "warning", "Select a script in the active chain first.");
        return;
    }
    GPtrArray *chain = chain_from_flags(page->app);
    int target = idx + delta;
    if (target < 0 || target >= (int)chain->len) {
        g_ptr_array_free(chain, TRUE);
        return;
    }
    gpointer tmp = chain->pdata[idx];
    chain->pdata[idx] = chain->pdata[target];
    chain->pdata[target] = tmp;
    set_chain(page->app, chain);
    g_ptr_array_free(chain, TRUE);
    /* Reselect moved row. */
    GtkTreePath *path = gtk_tree_path_new_from_indices(target, -1);
    gtk_tree_view_set_cursor(GTK_TREE_VIEW(page->chain_tree), path, NULL, FALSE);
    gtk_tree_path_free(path);
}

static void on_chain_up(GtkButton *button, gpointer user_data) {
    (void)button;
    move_chain(user_data, -1);
}

static void on_chain_down(GtkButton *button, gpointer user_data) {
    (void)button;
    move_chain(user_data, 1);
}

static void on_chain_clear(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    GPtrArray *chain = chain_from_flags(page->app);
    if (chain->len == 0) { g_ptr_array_free(chain, TRUE); return; }
    g_ptr_array_free(chain, TRUE);
    if (!ui_confirm(page->app->window, "Clear tamper chain", "Remove all tamper scripts from the active chain?", "Clear Chain", TRUE)) return;
    flag_disable(page->app->flags, "tamper");
    app_emit(page->app, APP_EVENT_CONFIG);
    app_notify(page->app, "info", "Tamper chain cleared.");
}

static void on_open_folder(GtkButton *button, gpointer user_data) {
    (void)button;
    TamperPage *page = user_data;
    const char *dir = page->app->sqlmap && page->app->sqlmap->tamper_dir ? page->app->sqlmap->tamper_dir : NULL;
    if (!dir || !*dir || !g_file_test(dir, G_FILE_TEST_IS_DIR)) {
        ui_message(page->app->window, GTK_MESSAGE_INFO, "Tamper directory not found",
                   "sqlmap's tamper directory could not be located. Configure the sqlmap path in Settings.");
        return;
    }
    char *uri = g_filename_to_uri(dir, NULL, NULL);
    GError *err = NULL;
    gboolean ok = uri && g_app_info_launch_default_for_uri(uri, NULL, &err);
    if (!ok) {
        char *msg = g_strdup_printf("Tamper directory: %s", dir);
        ui_message(page->app->window, GTK_MESSAGE_INFO, "Tamper directory", msg);
        g_free(msg);
        g_clear_error(&err);
    }
    g_free(uri);
}

static void tamper_on_config(AppState *app, gpointer user_data) {
    (void)app;
    refresh_installed(user_data);
}

static void tamper_on_data(AppState *app, gpointer user_data) {
    (void)app;
    refresh_installed(user_data);
}

GtkWidget *tamper_manager_page_new(AppState *app) {
    TamperPage *page = g_new0(TamperPage, 1);
    page->app = app;
    GtkWidget *outer = ui_vbox(0);
    ui_add_class(outer, "page");
    GtkWidget *content = ui_vbox(12);
    ui_add_class(content, "page-content");
    gtk_box_pack_start(GTK_BOX(outer), ui_scrolled(content, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(content), ui_page_header("Tamper Manager",
        "Browse tamper scripts discovered from sqlmap's own tamper directory and build an ordered --tamper chain. Only scripts present in the official directory are listed as installed."), FALSE, FALSE, 0);

    GtkWidget *cols = ui_hbox(12);
    gtk_box_pack_start(GTK_BOX(content), cols, TRUE, TRUE, 0);

    /* Left: installed scripts */
    GtkWidget *left_box = ui_vbox(8);
    GtkWidget *search_row = ui_hbox(8);
    page->search = ui_entry("Search tamper scripts by name or description...", "");
    g_signal_connect(page->search, "changed", G_CALLBACK(on_search_changed), page);
    gtk_box_pack_start(GTK_BOX(search_row), page->search, TRUE, TRUE, 0);
    GtkWidget *folder_btn = ui_button("Open Folder", "folder-open-symbolic");
    g_signal_connect(folder_btn, "clicked", G_CALLBACK(on_open_folder), page);
    gtk_box_pack_start(GTK_BOX(search_row), folder_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left_box), search_row, FALSE, FALSE, 0);
    page->count_label = ui_label("", "dim");
    gtk_box_pack_start(GTK_BOX(left_box), page->count_label, FALSE, FALSE, 0);

    page->store = gtk_list_store_new(5, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->store));
    g_object_unref(page->store);
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(page->tree), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    const char *titles[4] = { "Attached", "Script", "Hint", "Description" };
    const int widths[4] = { 74, 190, 130, 260 };
    for (int i = 0; i < 4; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_min_width(c, widths[i]);
        gtk_tree_view_column_set_expand(c, i == 3);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->tree), c);
    }
    g_signal_connect(page->tree, "row-activated", G_CALLBACK(on_row_activated), page);
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(page->tree)), "changed", G_CALLBACK(on_selection_changed), page);
    GtkWidget *tree_scroll = ui_tree_scrolled(page->tree);
    gtk_widget_set_size_request(tree_scroll, -1, 300);
    gtk_box_pack_start(GTK_BOX(left_box), tree_scroll, TRUE, TRUE, 0);

    GtkWidget *installed_actions = ui_hbox(6);
    GtkWidget *attach_btn = ui_primary_button("Attach Selected", "list-add-symbolic");
    g_signal_connect(attach_btn, "clicked", G_CALLBACK(on_attach), page);
    gtk_box_pack_start(GTK_BOX(installed_actions), attach_btn, FALSE, FALSE, 0);
    GtkWidget *detach_btn = ui_button("Detach Selected", "list-remove-symbolic");
    g_signal_connect(detach_btn, "clicked", G_CALLBACK(on_remove_from_installed), page);
    gtk_box_pack_start(GTK_BOX(installed_actions), detach_btn, FALSE, FALSE, 0);
    GtkWidget *custom_label = ui_label("Custom:", "field-label");
    gtk_box_pack_end(GTK_BOX(installed_actions), custom_label, FALSE, FALSE, 0);
    GtkWidget *custom_add = ui_button("Add", "list-add-symbolic");
    g_signal_connect(custom_add, "clicked", G_CALLBACK(on_custom_add), page);
    gtk_box_pack_end(GTK_BOX(installed_actions), custom_add, FALSE, FALSE, 0);
    page->custom_entry = ui_entry("script_name", "");
    gtk_widget_set_size_request(page->custom_entry, 130, -1);
    g_signal_connect(page->custom_entry, "activate", G_CALLBACK(on_custom_add), page);
    gtk_box_pack_end(GTK_BOX(installed_actions), page->custom_entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left_box), installed_actions, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(cols), ui_card("Installed tamper scripts", left_box), TRUE, TRUE, 0);

    /* Right: chain + detail */
    GtkWidget *right_box = ui_vbox(10);
    gtk_widget_set_size_request(right_box, 430, -1);
    page->attached_label = ui_label("", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(page->attached_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(page->attached_label), 52);
    gtk_box_pack_start(GTK_BOX(right_box), page->attached_label, FALSE, FALSE, 0);
    page->chain_store = gtk_list_store_new(4, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    page->chain_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(page->chain_store));
    g_object_unref(page->chain_store);
    const char *ctitles[3] = { "#", "Tamper script", "Status" };
    for (int i = 0; i < 3; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(ctitles[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i == 1);
        gtk_tree_view_append_column(GTK_TREE_VIEW(page->chain_tree), c);
    }
    GtkWidget *chain_scroll = ui_tree_scrolled(page->chain_tree);
    gtk_widget_set_size_request(chain_scroll, -1, 150);
    gtk_box_pack_start(GTK_BOX(right_box), chain_scroll, FALSE, FALSE, 0);
    page->chain_empty = ui_muted("No scripts in the active chain.");
    gtk_box_pack_start(GTK_BOX(right_box), page->chain_empty, FALSE, FALSE, 0);

    GtkWidget *chain_actions = ui_hbox(6);
    GtkWidget *up_btn = ui_button("Move Up", "go-up-symbolic");
    g_signal_connect(up_btn, "clicked", G_CALLBACK(on_chain_up), page);
    gtk_box_pack_start(GTK_BOX(chain_actions), up_btn, FALSE, FALSE, 0);
    GtkWidget *down_btn = ui_button("Move Down", "go-down-symbolic");
    g_signal_connect(down_btn, "clicked", G_CALLBACK(on_chain_down), page);
    gtk_box_pack_start(GTK_BOX(chain_actions), down_btn, FALSE, FALSE, 0);
    GtkWidget *remove_btn = ui_button("Remove", "list-remove-symbolic");
    g_signal_connect(remove_btn, "clicked", G_CALLBACK(on_chain_remove), page);
    gtk_box_pack_start(GTK_BOX(chain_actions), remove_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_danger_button("Clear Chain", "user-trash-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_chain_clear), page);
    gtk_box_pack_end(GTK_BOX(chain_actions), clear_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right_box), chain_actions, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(right_box), ui_label("Script detail", "field-label"), FALSE, FALSE, 4);
    page->detail = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(page->detail, -1, 170);
    gtk_box_pack_start(GTK_BOX(right_box), ui_scrolled(page->detail, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right_box), ui_muted("Tip: double-click an installed script to attach it. Chain order is preserved in --tamper. Tamper scripts are applied by sqlmap itself; this page only selects them."), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cols), ui_card("Active tamper chain", right_box), FALSE, FALSE, 0);

    app_on(app, APP_EVENT_CONFIG, tamper_on_config, page);
    app_on(app, APP_EVENT_DATA, tamper_on_data, page);
    refresh_installed(page);
    return outer;
}
