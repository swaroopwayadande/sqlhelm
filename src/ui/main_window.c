#include "sqlhelm.h"
#include <string.h>

static const struct {
    const char *label;
    const char *icon;
    const char *tip;
} nav_entries[PAGE_COUNT] = {
    { "Dashboard", "utilities-system-monitor-symbolic", "Project overview, tool status and recent activity" },
    { "Target Manager", "network-server-symbolic", "Manage authorized targets for the current project" },
    { "URL & Request Analyzer", "text-x-generic-symbolic", "Inspect URLs, decoded parameters and raw HTTP requests" },
    { "HTML Form Discovery", "view-list-symbolic", "Fetch a page (Scope Guard enforced) and discover HTML forms" },
    { "Parameter Discovery", "system-search-symbolic", "Choose which parameters sqlmap should test" },
    { "Scan Configuration", "preferences-system-symbolic", "Configure every sqlmap option and preview the command" },
    { "Tamper Manager", "security-high-symbolic", "Browse installed tamper scripts and attach them to the scan" },
    { "Scan Execution", "media-playback-start-symbolic", "Run sqlmap asynchronously with live output" },
    { "Results Explorer", "x-office-spreadsheet-symbolic", "Inspect findings and metadata parsed from real sqlmap output" },
    { "Reports", "document-save-symbolic", "Generate and preview HTML, TXT, JSON and CSV reports" },
    { "History & Projects", "document-open-recent-symbolic", "Browse scan history and manage projects" },
    { "Settings", "emblem-system-symbolic", "sqlmap binary, Safe Mode, Scope Guard and application data" }
};

static void on_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer user_data) {
    (void)box;
    AppState *app = user_data;
    if (!row || !app) return;
    int index = gtk_list_box_row_get_index(row);
    if (index >= 0 && index < PAGE_COUNT) app_navigate(app, (AppPage)index);
}

static void load_css(void) {
    char *path = sqlhelm_resource_path("styles.css");
    if (path && g_file_test(path, G_FILE_TEST_EXISTS)) {
        GtkCssProvider *provider = gtk_css_provider_new();
        GError *err = NULL;
        if (!gtk_css_provider_load_from_path(provider, path, &err)) {
            sqlhelm_log("WARNING", "Could not load stylesheet %s: %s", path, err ? err->message : "unknown");
            g_clear_error(&err);
        }
        gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(provider),
                                                  GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
        g_object_unref(provider);
    } else {
        sqlhelm_log("WARNING", "Stylesheet not found; using default GTK theme");
    }
    g_free(path);
}

static GtkWidget *build_sidebar(AppState *app) {
    GtkWidget *sidebar = ui_vbox(0);
    ui_add_class(sidebar, "sidebar");
    gtk_widget_set_size_request(sidebar, 224, -1);

    GtkWidget *header = ui_vbox(2);
    ui_add_class(header, "sidebar-header");
    GtkWidget *brand = ui_label(SQLHELM_APP_NAME, "sidebar-brand");
    gtk_box_pack_start(GTK_BOX(header), brand, FALSE, FALSE, 0);
    GtkWidget *tag = ui_label("sqlmap desktop console", "sidebar-tagline");
    gtk_box_pack_start(GTK_BOX(header), tag, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(sidebar), header, FALSE, FALSE, 0);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_BROWSE);
    gtk_list_box_set_activate_on_single_click(GTK_LIST_BOX(list), TRUE);
    ui_add_class(list, "sidebar-list");
    for (int i = 0; i < PAGE_COUNT; i++) {
        GtkWidget *row_box = ui_hbox(9);
        ui_add_class(row_box, "sidebar-row");
        GtkWidget *img = gtk_image_new_from_icon_name(nav_entries[i].icon, GTK_ICON_SIZE_MENU);
        gtk_box_pack_start(GTK_BOX(row_box), img, FALSE, FALSE, 0);
        GtkWidget *label = ui_label(nav_entries[i].label, NULL);
        gtk_widget_set_hexpand(label, TRUE);
        gtk_box_pack_start(GTK_BOX(row_box), label, TRUE, TRUE, 0);
        GtkWidget *row = gtk_list_box_row_new();
        gtk_container_add(GTK_CONTAINER(row), row_box);
        gtk_widget_set_tooltip_text(row, nav_entries[i].tip);
        gtk_list_box_insert(GTK_LIST_BOX(list), row, -1);
    }
    g_signal_connect(list, "row-selected", G_CALLBACK(on_row_selected), app);
    app->sidebar_list = list;

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(scroll), list);
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_box_pack_start(GTK_BOX(sidebar), scroll, TRUE, TRUE, 0);

    GtkWidget *footer = ui_label("Local only  ·  no telemetry", "sidebar-footer");
    gtk_box_pack_start(GTK_BOX(sidebar), footer, FALSE, FALSE, 0);
    return sidebar;
}

static void on_settings_clicked(GtkButton *button, gpointer user_data) {
    (void)user_data;
    AppState *a = g_object_get_data(G_OBJECT(button), "app");
    if (a) app_navigate(a, PAGE_SETTINGS);
}

static GtkWidget *build_topbar(AppState *app) {
    GtkWidget *bar = ui_hbox(12);
    ui_add_class(bar, "topbar");

    GtkWidget *left = ui_vbox(0);
    gtk_widget_set_hexpand(left, TRUE);
    GtkWidget *title = ui_label("Dashboard", "topbar-title");
    app->topbar_title = title;
    gtk_box_pack_start(GTK_BOX(left), title, FALSE, FALSE, 0);
    GtkWidget *sub = ui_label("", "topbar-subtitle");
    app->topbar_subtitle = sub;
    gtk_box_pack_start(GTK_BOX(left), sub, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), left, TRUE, TRUE, 0);

    GtkWidget *scope_badge = ui_badge("Scope Guard: 0 hosts", "warning");
    app->topbar_scope_badge = scope_badge;
    gtk_box_pack_end(GTK_BOX(bar), scope_badge, FALSE, FALSE, 0);

    GtkWidget *settings_btn = ui_button(NULL, "emblem-system-symbolic");
    gtk_widget_set_tooltip_text(settings_btn, "Open Settings (Ctrl+,)");
    g_object_set_data(G_OBJECT(settings_btn), "app", app);
    g_signal_connect(settings_btn, "clicked", G_CALLBACK(on_settings_clicked), NULL);
    gtk_box_pack_end(GTK_BOX(bar), settings_btn, FALSE, FALSE, 0);
    return bar;
}

static GtkWidget *build_statusbar(AppState *app) {
    GtkWidget *bar = ui_hbox(18);
    ui_add_class(bar, "statusbar");
    app->status_sqlmap = ui_label("sqlmap not checked", "status-bad");
    app->status_scope = ui_label("Allowlist: 0 hosts", NULL);
    app->status_project = ui_label("No project", NULL);
    app->status_safe = ui_label("Safe Mode: ON", "status-ok");
    gtk_box_pack_start(GTK_BOX(bar), app->status_sqlmap, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), app->status_safe, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), app->status_scope, FALSE, FALSE, 0);
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(bar), spacer, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(bar), app->status_project, FALSE, FALSE, 0);
    return bar;
}

static GtkWidget *build_notify(AppState *app) {
    GtkWidget *frame = ui_hbox(0);
    ui_add_class(frame, "notify-frame");
    GtkWidget *revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(revealer), GTK_REVEALER_TRANSITION_TYPE_NONE);
    GtkWidget *label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 140);
    ui_add_class(label, "notify-label");
    gtk_container_add(GTK_CONTAINER(revealer), label);
    gtk_box_pack_start(GTK_BOX(frame), revealer, TRUE, TRUE, 0);
    app->notify_revealer = revealer;
    app->notify_label = label;
    return frame;
}

static gboolean on_key_press(GtkWidget *widget, GdkEventKey *event, gpointer user_data) {
    (void)widget;
    AppState *app = user_data;
    guint state = event->state & gtk_accelerator_get_default_mod_mask();
    if (state == GDK_CONTROL_MASK || state == (GDK_CONTROL_MASK | GDK_SHIFT_MASK)) {
        guint key = gdk_keyval_to_lower(event->keyval);
        if (key >= GDK_KEY_1 && key <= GDK_KEY_9) {
            app_navigate(app, (AppPage)(key - GDK_KEY_1));
            return TRUE;
        }
        if (key == GDK_KEY_0) {
            app_navigate(app, PAGE_REPORTS);
            return TRUE;
        }
        if (key == GDK_KEY_q || key == GDK_KEY_Q) {
            if (app->active_run && app->pm && process_manager_is_running(app->pm)) {
                if (!ui_confirm(app->window, "A scan is running",
                                "Stop the running scan and quit SQLHelm?",
                                "Stop and Quit", TRUE)) return TRUE;
                process_manager_cancel(app->pm);
            }
            gtk_widget_destroy(app->window);
            return TRUE;
        }
        if (key == GDK_KEY_comma) {
            app_navigate(app, PAGE_SETTINGS);
            return TRUE;
        }
    }
    return FALSE;
}

void main_window_build(AppState *app) {
    load_css();

    GtkWidget *window = gtk_application_window_new(app->gapp);
    app->window = window;
    gtk_window_set_title(GTK_WINDOW(window), SQLHELM_APP_NAME);
    gtk_window_set_default_size(GTK_WINDOW(window), 1360, 860);
    gtk_window_set_position(GTK_WINDOW(window), GTK_WIN_POS_CENTER);
    gtk_window_set_icon_name(GTK_WINDOW(window), "security-high-symbolic");
    gtk_window_set_role(GTK_WINDOW(window), "sqlhelm");
    ui_add_class(window, "sqlhelm-window");

    GtkWidget *root = ui_hbox(0);
    gtk_container_add(GTK_CONTAINER(window), root);
    gtk_box_pack_start(GTK_BOX(root), build_sidebar(app), FALSE, FALSE, 0);

    GtkWidget *main = ui_vbox(0);
    gtk_widget_set_hexpand(main, TRUE);
    gtk_box_pack_start(GTK_BOX(root), main, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(main), build_topbar(app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main), build_notify(app), FALSE, FALSE, 0);

    GtkWidget *stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(stack), GTK_STACK_TRANSITION_TYPE_NONE);
    gtk_stack_set_homogeneous(GTK_STACK(stack), FALSE);
    gtk_widget_set_hexpand(stack, TRUE);
    gtk_widget_set_vexpand(stack, TRUE);
    app->stack = stack;
    gtk_box_pack_start(GTK_BOX(main), stack, TRUE, TRUE, 0);

    struct { const char *name; GtkWidget *(*ctor)(AppState *); } pages[PAGE_COUNT] = {
        { "dashboard", dashboard_page_new },
        { "targets", target_manager_page_new },
        { "analyzer", request_analyzer_page_new },
        { "forms", form_discovery_page_new },
        { "parameters", parameter_discovery_page_new },
        { "scan-config", scan_config_page_new },
        { "tamper", tamper_manager_page_new },
        { "execution", execution_view_page_new },
        { "results", results_view_page_new },
        { "reports", reports_page_new },
        { "history", history_page_new },
        { "settings", settings_page_new }
    };
    for (int i = 0; i < PAGE_COUNT; i++) {
        GtkWidget *page = pages[i].ctor(app);
        app->pages[i] = page;
        gtk_stack_add_named(GTK_STACK(stack), page, pages[i].name);
    }

    gtk_box_pack_start(GTK_BOX(main), build_statusbar(app), FALSE, FALSE, 0);
    g_signal_connect(window, "key-press-event", G_CALLBACK(on_key_press), app);

    app_refresh_chrome(app);
    app_navigate(app, PAGE_DASHBOARD);
    gtk_widget_show_all(window);
}
