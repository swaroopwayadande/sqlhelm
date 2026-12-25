#include "sqlhelm.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    AppListener cb;
    gpointer user_data;
} AppListenerEntry;

/* CLI options for automation / screenshots */
static char *cli_screenshot_path = NULL;
static char *cli_page_name = NULL;

static const struct { const char *name; AppPage page; } page_names[] = {
    { "dashboard", PAGE_DASHBOARD },
    { "targets", PAGE_TARGETS },
    { "analyzer", PAGE_ANALYZER },
    { "forms", PAGE_FORMS },
    { "parameters", PAGE_PARAMETERS },
    { "scan-config", PAGE_SCAN_CONFIG },
    { "tamper", PAGE_TAMPER },
    { "execution", PAGE_EXECUTION },
    { "results", PAGE_RESULTS },
    { "reports", PAGE_REPORTS },
    { "history", PAGE_HISTORY },
    { "settings", PAGE_SETTINGS },
    { NULL, PAGE_DASHBOARD }
};

static int page_from_name(const char *name) {
    if (!name) return -1;
    for (int i = 0; page_names[i].name; i++) {
        if (g_ascii_strcasecmp(page_names[i].name, name) == 0) return page_names[i].page;
    }
    return -1;
}

static gboolean notify_timeout_cb(gpointer data) {
    AppState *app = data;
    app->notify_timeout = 0;
    if (app->notify_revealer) gtk_revealer_set_reveal_child(GTK_REVEALER(app->notify_revealer), FALSE);
    return G_SOURCE_REMOVE;
}

void app_notify(AppState *app, const char *kind, const char *fmt, ...) {
    if (!app || !fmt) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    sqlhelm_log(kind ? kind : "INFO", "%s", msg);
    if (app->notify_label && app->notify_revealer) {
        gtk_label_set_text(GTK_LABEL(app->notify_label), msg);
        GtkStyleContext *sc = gtk_widget_get_style_context(app->notify_label);
        static const char *kinds[] = { "info", "success", "warning", "error", NULL };
        for (int i = 0; kinds[i]; i++) gtk_style_context_remove_class(sc, kinds[i]);
        const char *k = kind && *kind ? kind : "info";
        if (g_strcmp0(k, "success") != 0 && g_strcmp0(k, "warning") != 0 && g_strcmp0(k, "error") != 0) k = "info";
        gtk_style_context_add_class(sc, k);
        gtk_revealer_set_reveal_child(GTK_REVEALER(app->notify_revealer), TRUE);
        if (app->notify_timeout) g_source_remove(app->notify_timeout);
        app->notify_timeout = g_timeout_add_seconds(4, notify_timeout_cb, app);
    }
    g_free(msg);
}

void app_on(AppState *app, AppEvent event, AppListener listener, gpointer user_data) {
    if (!app || event < 0 || event >= APP_EVENT_COUNT || !listener) return;
    AppListenerEntry *e = g_new0(AppListenerEntry, 1);
    e->cb = listener;
    e->user_data = user_data;
    g_ptr_array_add(app->listeners[event], e);
}

void app_emit(AppState *app, AppEvent event) {
    if (!app || event < 0 || event >= APP_EVENT_COUNT) return;
    GPtrArray *listeners = app->listeners[event];
    if (!listeners || listeners->len == 0) return;
    guint n = listeners->len;
    AppListenerEntry **copy = g_new0(AppListenerEntry *, n);
    for (guint i = 0; i < n; i++) copy[i] = g_ptr_array_index(listeners, i);
    for (guint i = 0; i < n; i++) {
        if (copy[i] && copy[i]->cb) copy[i]->cb(app, copy[i]->user_data);
    }
    g_free(copy);
}

/* ------------------------------------------------------------------------- */
/* State lifecycle                                                           */
/* ------------------------------------------------------------------------- */

static void seed_default_presets(AppState *app) {
    struct {
        const char *name;
        const char *desc;
        const char *flags[24]; /* id=value, id! for bool */
    } seeds[] = {
        { "Quick check", "Low-impact batch detection with default level and risk.",
          { "batch!", "level=1", "risk=1", "threads=1", "timeout=30", "retries=3", "technique=BEUSTQ", "smart!", NULL } },
        { "Enumerate databases and tables", "Conservative enumeration of databases and tables (no data dumping).",
          { "batch!", "level=1", "risk=1", "threads=2", "timeout=30", "retries=3", "technique=BEUSTQ", "dbs!", "tables!", "exclude-sysdbs!", NULL } },
        { "Deep assessment (authorized only)", "Level 3 / risk 2 assessment. Blocked by Safe Mode; requires explicit authorization.",
          { "batch!", "level=3", "risk=2", "threads=2", "timeout=30", "retries=3", "technique=BEUSTQ", "random-agent!", NULL } },
    };
    for (gsize i = 0; i < G_N_ELEMENTS(seeds); i++) {
        FlagStore *fs = flag_store_new();
        flag_store_clear_all(fs);
        for (int k = 0; seeds[i].flags[k]; k++) {
            char *spec = g_strdup(seeds[i].flags[k]);
            gboolean is_bool = g_str_has_suffix(spec, "!");
            if (is_bool) spec[strlen(spec) - 1] = '\0';
            char *eq = strchr(spec, '=');
            if (eq) {
                *eq = '\0';
                flag_set_value(fs, spec, eq + 1);
            } else {
                flag_set_bool(fs, spec, TRUE);
            }
            g_free(spec);
        }
        Preset *p = preset_new(seeds[i].name, seeds[i].desc, fs);
        g_ptr_array_add(app->presets, p);
        flag_store_free(fs);
    }
}

gboolean app_state_load(AppState *app) {
    if (!app) return FALSE;
    char *data_dir = sqlhelm_default_data_dir();
    GError *err = NULL;
    if (!dir_ensure(data_dir, &err)) {
        sqlhelm_log("ERROR", "Could not create data directory '%s': %s", data_dir, err ? err->message : "unknown");
        g_clear_error(&err);
    }
    app->config = g_new0(AppConfig, 1);
    app->config->scope = scope_manager_new();
    err = NULL;
    if (!config_load_settings(data_dir, app->config, &err)) {
        sqlhelm_log("WARNING", "Could not load settings (%s); using defaults", err ? err->message : "unknown error");
        g_clear_error(&err);
        g_free(app->config->sqlmap_path);
        app->config->sqlmap_path = g_strdup("sqlmap");
        app->config->safe_mode = TRUE;
        app->config->decode_depth = 3;
        app->config->desktop_notifications = TRUE;
        if (!app->config->scope) app->config->scope = scope_manager_new();
        else g_ptr_array_set_size(app->config->scope->hosts, 0);
    }
    if (!app->config->data_dir) app->config->data_dir = g_strdup(data_dir);
    g_free(data_dir);

    app->listeners[APP_EVENT_CONFIG] = g_ptr_array_new_with_free_func(g_free);
    app->listeners[APP_EVENT_DATA] = g_ptr_array_new_with_free_func(g_free);
    app->params = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    app->forms = g_ptr_array_new_with_free_func((GDestroyNotify)form_info_free);
    app->flags = flag_store_new();
    app->scans = scan_history_load(app->config->data_dir);

    err = NULL;
    if (!config_load_projects(app->config->data_dir, &app->projects, &app->current_project_id, &err)) {
        sqlhelm_log("WARNING", "Could not load projects: %s", err ? err->message : "unknown");
        g_clear_error(&err);
        app->projects = g_ptr_array_new_with_free_func((GDestroyNotify)project_free);
        app->current_project_id = NULL;
    }
    if (!app->projects || app->projects->len == 0) {
        Project *p = project_new("Default Project", "Local project created automatically.", "");
        g_ptr_array_add(app->projects, p);
        g_free(app->current_project_id);
        app->current_project_id = g_strdup(p->id);
        app_state_save_projects(app);
    } else if (!app->current_project_id || !app_find_project(app, app->current_project_id)) {
        g_free(app->current_project_id);
        Project *first = g_ptr_array_index(app->projects, 0);
        app->current_project_id = g_strdup(first->id);
    }

    char *presets_path = path_join(app->config->data_dir, "presets.json");
    gboolean presets_existed = file_exists(presets_path);
    g_free(presets_path);
    err = NULL;
    if (!config_load_presets(app->config->data_dir, &app->presets, &err)) {
        sqlhelm_log("WARNING", "Could not load presets: %s", err ? err->message : "unknown");
        g_clear_error(&err);
        app->presets = g_ptr_array_new_with_free_func((GDestroyNotify)preset_free);
    }
    if (!presets_existed && app->presets->len == 0) {
        seed_default_presets(app);
        app_state_save_presets(app);
    }

    app_detect_sqlmap(app, app->config->sqlmap_path, FALSE);
    return TRUE;
}

static void free_scan_list(GPtrArray *scans) {
    if (scans) g_ptr_array_free(scans, TRUE);
}

void app_state_free(AppState *app) {
    if (!app) return;
    if (app->notify_timeout) {
        g_source_remove(app->notify_timeout);
        app->notify_timeout = 0;
    }
    if (app->pm) {
        process_manager_free(app->pm);
        app->pm = NULL;
    }
    app->active_run = NULL;
    if (app->sqlmap) sqlmap_info_free(app->sqlmap);
    if (app->tampers) tamper_scripts_free(app->tampers);
    if (app->flags) flag_store_free(app->flags);
    if (app->scans) free_scan_list(app->scans);
    if (app->params) g_ptr_array_free(app->params, TRUE);
    if (app->forms) g_ptr_array_free(app->forms, TRUE);
    if (app->presets) g_ptr_array_free(app->presets, TRUE);
    if (app->projects) g_ptr_array_free(app->projects, TRUE);
    for (int i = 0; i < APP_EVENT_COUNT; i++) {
        if (app->listeners[i]) g_ptr_array_free(app->listeners[i], TRUE);
    }
    if (app->analyzer_base_request) http_request_free(app->analyzer_base_request);
    g_free(app->analyzer_original);
    g_free(app->current_project_id);
    g_free(app->results_scan_id);
    g_free(app->report_scan_id);
    if (app->config) {
        g_free(app->config->data_dir);
        g_free(app->config->sqlmap_path);
        if (app->config->scope) scope_manager_free(app->config->scope);
        g_free(app->config);
    }
    g_free(app);
}

AppState *app_state_new(GtkApplication *gapp) {
    AppState *app = g_new0(AppState, 1);
    app->gapp = gapp;
    app->current_page = PAGE_DASHBOARD;
    return app;
}

gboolean app_state_save_settings(AppState *app) {
    if (!app || !app->config) return FALSE;
    GError *err = NULL;
    if (!config_save_settings(app->config, &err)) {
        app_notify(app, "error", "Could not save settings: %s", err ? err->message : "unknown error");
        g_clear_error(&err);
        return FALSE;
    }
    return TRUE;
}

gboolean app_state_save_projects(AppState *app) {
    if (!app || !app->config) return FALSE;
    GError *err = NULL;
    if (!config_save_projects(app->config->data_dir, app->projects, app->current_project_id, &err)) {
        app_notify(app, "error", "Could not save projects: %s", err ? err->message : "unknown error");
        g_clear_error(&err);
        return FALSE;
    }
    return TRUE;
}

gboolean app_state_save_presets(AppState *app) {
    if (!app || !app->config) return FALSE;
    GError *err = NULL;
    if (!config_save_presets(app->config->data_dir, app->presets, &err)) {
        app_notify(app, "error", "Could not save presets: %s", err ? err->message : "unknown error");
        g_clear_error(&err);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------------- */
/* Project and target management                                             */
/* ------------------------------------------------------------------------- */

Project *app_current_project(AppState *app) {
    if (!app) return NULL;
    Project *p = app_find_project(app, app->current_project_id);
    if (!p && app->projects && app->projects->len > 0) p = g_ptr_array_index(app->projects, 0);
    return p;
}

Project *app_find_project(AppState *app, const char *id) {
    if (!app || !app->projects || !id) return NULL;
    for (guint i = 0; i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        if (g_strcmp0(p->id, id) == 0) return p;
    }
    return NULL;
}

Target *app_find_target(AppState *app, const char *id) {
    if (!app || !app->projects || !id) return NULL;
    for (guint i = 0; i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        for (guint k = 0; p->targets && k < p->targets->len; k++) {
            Target *t = g_ptr_array_index(p->targets, k);
            if (g_strcmp0(t->id, id) == 0) return t;
        }
    }
    return NULL;
}

void app_set_current_project(AppState *app, const char *id) {
    if (!app || !id) return;
    if (g_strcmp0(app->current_project_id, id) == 0) return;
    g_free(app->current_project_id);
    app->current_project_id = g_strdup(id);
    app_state_save_projects(app);
    app_emit(app, APP_EVENT_DATA);
    app_refresh_chrome(app);
}

Project *app_create_project(AppState *app, const char *name, const char *description, const char *scope) {
    if (!app) return NULL;
    Project *p = project_new(name, description, scope);
    g_ptr_array_add(app->projects, p);
    g_free(app->current_project_id);
    app->current_project_id = g_strdup(p->id);
    app_state_save_projects(app);
    app_emit(app, APP_EVENT_DATA);
    app_refresh_chrome(app);
    return p;
}

void app_delete_project(AppState *app, const char *id) {
    if (!app || !id) return;
    for (guint i = 0; i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        if (g_strcmp0(p->id, id) == 0) {
            g_ptr_array_remove_index(app->projects, i);
            break;
        }
    }
    if (app->projects->len == 0) {
        Project *p = project_new("Default Project", "Local project created automatically.", "");
        g_ptr_array_add(app->projects, p);
    }
    if (!app_find_project(app, app->current_project_id)) {
        g_free(app->current_project_id);
        Project *first = g_ptr_array_index(app->projects, 0);
        app->current_project_id = g_strdup(first->id);
    }
    app_state_save_projects(app);
    app_emit(app, APP_EVENT_DATA);
    app_refresh_chrome(app);
}

gboolean app_target_url_in_scope(AppState *app, const char *url, GError **error) {
    if (!app || !app->config || !app->config->scope) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Scope Guard is not initialized");
        return FALSE;
    }
    return scope_validate_url(app->config->scope, url, error);
}

gboolean app_authorize_url_host(AppState *app, const char *url, GError **error) {
    if (!app || !app->config) return FALSE;
    char *scheme = NULL, *host = NULL;
    int port = 0;
    if (!url_validate_http(url, &scheme, &host, &port, error)) return FALSE;
    (void)scheme; (void)port;
    if (validators_is_ip_literal(host) && validators_is_special_ip(host)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                    "Scope Guard blocks restricted address '%s' (link-local, multicast or unspecified).", host);
        g_free(scheme); g_free(host);
        return FALSE;
    }
    gboolean ok = scope_manager_add_host(app->config->scope, host, error);
    g_free(scheme);
    g_free(host);
    if (ok) app_state_save_settings(app);
    return ok;
}

gboolean app_add_target(AppState *app, Project *project, Target *target, GError **error) {
    if (!app || !project || !target) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Missing project or target");
        return FALSE;
    }
    char *scheme = NULL, *host = NULL;
    int port = 0;
    if (!url_validate_http(target->url, &scheme, &host, &port, error)) return FALSE;
    (void)scheme; (void)port;
    if (validators_is_ip_literal(host) && validators_is_special_ip(host)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                    "Scope Guard blocks restricted address '%s' (link-local, multicast or unspecified).", host);
        g_free(scheme); g_free(host);
        return FALSE;
    }
    if (!target->authorized) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                    "Explicit authorization confirmation is required before adding a target.");
        g_free(scheme); g_free(host);
        return FALSE;
    }
    for (guint i = 0; i < project->targets->len; i++) {
        Target *existing = g_ptr_array_index(project->targets, i);
        if (g_strcmp0(existing->url, target->url) == 0) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_EXISTS, "This target URL is already in the project.");
            g_free(scheme); g_free(host);
            return FALSE;
        }
    }
    if (!scope_manager_add_host(app->config->scope, host, error)) {
        g_free(scheme); g_free(host);
        return FALSE;
    }
    g_free(scheme);
    g_free(host);
    if (!target->id) target->id = g_uuid_string_random();
    g_free(target->project_id);
    target->project_id = g_strdup(project->id);
    g_ptr_array_add(project->targets, target);
    app_state_save_projects(app);
    app_state_save_settings(app);
    app_emit(app, APP_EVENT_DATA);
    app_refresh_chrome(app);
    return TRUE;
}

gboolean app_remove_target(AppState *app, const char *target_id) {
    if (!app || !target_id) return FALSE;
    for (guint i = 0; i < app->projects->len; i++) {
        Project *p = g_ptr_array_index(app->projects, i);
        for (guint k = 0; p->targets && k < p->targets->len; k++) {
            Target *t = g_ptr_array_index(p->targets, k);
            if (g_strcmp0(t->id, target_id) == 0) {
                g_ptr_array_remove_index(p->targets, k);
                app_state_save_projects(app);
                app_emit(app, APP_EVENT_DATA);
                app_refresh_chrome(app);
                return TRUE;
            }
        }
    }
    return FALSE;
}

/* ------------------------------------------------------------------------- */
/* Parameters, forms, scans                                                  */
/* ------------------------------------------------------------------------- */

void app_params_clear(AppState *app) {
    if (!app || !app->params) return;
    g_ptr_array_set_size(app->params, 0);
    app_emit(app, APP_EVENT_DATA);
}

void app_params_replace(AppState *app, GPtrArray *new_params) {
    if (!app) return;
    if (app->params) g_ptr_array_free(app->params, TRUE);
    app->params = new_params ? new_params : g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    app_emit(app, APP_EVENT_DATA);
}

void app_params_add(AppState *app, DiscoveredParam *param) {
    if (!app || !param || !app->params) return;
    g_ptr_array_add(app->params, param);
    app_emit(app, APP_EVENT_DATA);
}

void app_forms_replace(AppState *app, GPtrArray *forms) {
    if (!app) return;
    if (app->forms) g_ptr_array_free(app->forms, TRUE);
    app->forms = forms ? forms : g_ptr_array_new_with_free_func((GDestroyNotify)form_info_free);
    app_emit(app, APP_EVENT_DATA);
}

void app_add_scan(AppState *app, ScanRun *run) {
    if (!app || !run || !app->scans) return;
    g_ptr_array_insert(app->scans, 0, run);
    app_emit(app, APP_EVENT_DATA);
}

ScanRun *app_find_scan(AppState *app, const char *id) {
    if (!app || !app->scans || !id) return NULL;
    for (guint i = 0; i < app->scans->len; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        if (g_strcmp0(r->id, id) == 0) return r;
    }
    return NULL;
}

void app_remove_scan(AppState *app, const char *id, gboolean delete_files) {
    if (!app || !app->scans || !id) return;
    if (app->active_run && g_strcmp0(app->active_run->id, id) == 0) {
        app_notify(app, "warning", "Cannot delete a scan while it is running. Stop it first.");
        return;
    }
    for (guint i = 0; i < app->scans->len; i++) {
        ScanRun *r = g_ptr_array_index(app->scans, i);
        if (g_strcmp0(r->id, id) == 0) {
            scan_history_delete(app->config->data_dir, r, delete_files, NULL);
            g_ptr_array_remove_index(app->scans, i);
            break;
        }
    }
    if (g_strcmp0(app->results_scan_id, id) == 0) {
        g_clear_pointer(&app->results_scan_id, g_free);
    }
    if (g_strcmp0(app->report_scan_id, id) == 0) {
        g_clear_pointer(&app->report_scan_id, g_free);
    }
    app_emit(app, APP_EVENT_DATA);
}

/* ------------------------------------------------------------------------- */
/* SQLMap detection / chrome                                                 */
/* ------------------------------------------------------------------------- */

void app_detect_sqlmap(AppState *app, const char *configured_path, gboolean persist) {
    if (!app) return;
    if (app->sqlmap) sqlmap_info_free(app->sqlmap);
    app->sqlmap = sqlmap_info_detect(configured_path);
    if (app->tampers) tamper_scripts_free(app->tampers);
    GError *err = NULL;
    app->tampers = tamper_manager_scan(app->sqlmap, &err);
    if (err) {
        sqlhelm_log("WARNING", "Tamper scan: %s", err->message);
        g_clear_error(&err);
    }
    if (app->sqlmap->installed) {
        sqlhelm_log("INFO", "sqlmap %s detected at %s (tampers: %u)",
                   app->sqlmap->version ? app->sqlmap->version : "?",
                   app->sqlmap->executable_path ? app->sqlmap->executable_path : "?",
                   app->tampers ? app->tampers->len : 0);
    } else {
        sqlhelm_log("WARNING", "sqlmap not available: %s", app->sqlmap->error ? app->sqlmap->error : "unknown");
    }
    if (persist && app->config) {
        g_free(app->config->sqlmap_path);
        app->config->sqlmap_path = g_strdup(configured_path && *configured_path ? configured_path : "sqlmap");
        app_state_save_settings(app);
    }
    app_refresh_chrome(app);
    app_emit(app, APP_EVENT_DATA);
    if (persist) {
        if (app->sqlmap->installed) app_notify(app, "success", "sqlmap %s is ready.", app->sqlmap->version ? app->sqlmap->version : "");
        else app_notify(app, "error", "sqlmap could not be started: %s", app->sqlmap->error ? app->sqlmap->error : "unknown error");
    }
}

void app_refresh_chrome(AppState *app) {
    if (!app) return;
    Project *proj = app_current_project(app);
    if (app->topbar_subtitle) {
        char *sub = NULL;
        if (proj) sub = g_strdup_printf("%s  ·  %u target%s", proj->name, proj->targets ? proj->targets->len : 0,
                                        (proj->targets && proj->targets->len == 1) ? "" : "s");
        else sub = g_strdup("No project");
        gtk_label_set_text(GTK_LABEL(app->topbar_subtitle), sub);
        g_free(sub);
    }
    guint hosts = app->config && app->config->scope ? app->config->scope->hosts->len : 0;
    if (app->topbar_scope_badge) {
        char *txt = g_strdup_printf("Scope Guard: %u host%s", hosts, hosts == 1 ? "" : "s");
        ui_badge_set(app->topbar_scope_badge, txt, hosts > 0 ? "success" : "warning");
        g_free(txt);
        gtk_widget_set_tooltip_text(app->topbar_scope_badge,
            "Only allowlisted hosts may be targeted or fetched. Manage the allowlist in Settings or when adding an authorized target.");
    }
    if (app->status_sqlmap) {
        if (app->sqlmap && app->sqlmap->installed) {
            char *t = g_strdup_printf("sqlmap %s", app->sqlmap->version ? app->sqlmap->version : "ready");
            gtk_label_set_text(GTK_LABEL(app->status_sqlmap), t);
            g_free(t);
            GtkStyleContext *sc = gtk_widget_get_style_context(app->status_sqlmap);
            gtk_style_context_remove_class(sc, "status-bad");
            gtk_style_context_add_class(sc, "status-ok");
        } else {
            gtk_label_set_text(GTK_LABEL(app->status_sqlmap), "sqlmap not found");
            GtkStyleContext *sc = gtk_widget_get_style_context(app->status_sqlmap);
            gtk_style_context_remove_class(sc, "status-ok");
            gtk_style_context_add_class(sc, "status-bad");
        }
    }
    if (app->status_scope) {
        char *t = g_strdup_printf("Allowlist: %u host%s", hosts, hosts == 1 ? "" : "s");
        gtk_label_set_text(GTK_LABEL(app->status_scope), t);
        g_free(t);
    }
    if (app->status_project) {
        gtk_label_set_text(GTK_LABEL(app->status_project), proj ? proj->name : "No project");
    }
    if (app->status_safe) {
        gboolean safe = app->config && app->config->safe_mode;
        gtk_label_set_text(GTK_LABEL(app->status_safe), safe ? "Safe Mode: ON" : "Safe Mode: OFF");
        GtkStyleContext *sc = gtk_widget_get_style_context(app->status_safe);
        gtk_style_context_remove_class(sc, safe ? "status-bad" : "status-ok");
        gtk_style_context_add_class(sc, safe ? "status-ok" : "status-warn");
    }
    /* Update sidebar selection. */
    if (app->sidebar_list) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(app->sidebar_list), app->current_page);
        if (row) {
            g_signal_handlers_block_matched(app->sidebar_list, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
            gtk_list_box_select_row(GTK_LIST_BOX(app->sidebar_list), row);
            g_signal_handlers_unblock_matched(app->sidebar_list, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Navigation                                                                */
/* ------------------------------------------------------------------------- */

static const char *page_stack_names[PAGE_COUNT] = {
    "dashboard", "targets", "analyzer", "forms", "parameters", "scan-config",
    "tamper", "execution", "results", "reports", "history", "settings"
};

static const char *page_titles[PAGE_COUNT] = {
    "Dashboard", "Target Manager", "URL & Request Analyzer", "HTML Form Discovery",
    "Parameter Discovery", "Scan Configuration", "Tamper Manager", "Scan Execution",
    "Results Explorer", "Reports", "History & Projects", "Settings"
};

void app_navigate(AppState *app, AppPage page) {
    if (!app || page < 0 || page >= PAGE_COUNT) return;
    app->current_page = page;
    if (app->stack) gtk_stack_set_visible_child_name(GTK_STACK(app->stack), page_stack_names[page]);
    if (app->topbar_title) gtk_label_set_text(GTK_LABEL(app->topbar_title), page_titles[page]);
    if (app->sidebar_list) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(app->sidebar_list), page);
        if (row) {
            g_signal_handlers_block_matched(app->sidebar_list, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
            gtk_list_box_select_row(GTK_LIST_BOX(app->sidebar_list), row);
            g_signal_handlers_unblock_matched(app->sidebar_list, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, app);
        }
    }
    app_refresh_chrome(app);
    (void)page_titles;
    app_emit(app, APP_EVENT_DATA);
}

void app_load_target_into_flags(AppState *app, Target *target) {
    if (!app || !target || !app->flags) return;
    flag_set_value(app->flags, "url", target->url);
    if (target->method && *target->method && g_ascii_strcasecmp(target->method, "GET") != 0) {
        flag_set_value(app->flags, "method", target->method);
    } else {
        flag_disable(app->flags, "method");
        FlagValue *v = flag_value_get(app->flags, "method");
        if (v) {
            g_free(v->value);
            v->value = g_strdup("GET");
        }
    }
    if (target->post_data && *target->post_data) flag_set_value(app->flags, "data", target->post_data);
    else flag_disable(app->flags, "data");
    if (target->cookies && *target->cookies) flag_set_value(app->flags, "cookie", target->cookies);
    else flag_disable(app->flags, "cookie");
    if (target->headers && *target->headers) flag_set_value(app->flags, "header", target->headers);
    else flag_disable(app->flags, "header");
    app_emit(app, APP_EVENT_CONFIG);
}

/* ------------------------------------------------------------------------- */
/* Screenshot automation                                                     */
/* ------------------------------------------------------------------------- */

static gboolean screenshot_capture_cb(gpointer data) {
    AppState *app = data;
    if (!app || !app->window) return G_SOURCE_REMOVE;
    GtkWidget *win = app->window;
    GdkWindow *gw = gtk_widget_get_window(win);
    if (!gw) return G_SOURCE_REMOVE;
    int w = gtk_widget_get_allocated_width(win);
    int h = gtk_widget_get_allocated_height(win);
    GdkPixbuf *pix = gdk_pixbuf_get_from_window(gw, 0, 0, w, h);
    if (pix) {
        GError *err = NULL;
        if (!gdk_pixbuf_save(pix, cli_screenshot_path, "png", &err, NULL)) {
            sqlhelm_log("ERROR", "Could not save screenshot: %s", err ? err->message : "unknown");
            g_clear_error(&err);
        } else {
            sqlhelm_log("INFO", "Screenshot saved to %s", cli_screenshot_path);
        }
        g_object_unref(pix);
    }
    g_application_quit(G_APPLICATION(app->gapp));
    return G_SOURCE_REMOVE;
}

/* ------------------------------------------------------------------------- */
/* GtkApplication wiring                                                     */
/* ------------------------------------------------------------------------- */

static void on_activate(GtkApplication *gapp, gpointer user_data) {
    (void)user_data;
    AppState *app = g_object_get_data(G_OBJECT(gapp), "app-state");
    if (!app) return;
    if (!app->window) {
        main_window_build(app);
        if (cli_screenshot_path) {
            if (cli_page_name) {
                int page = page_from_name(cli_page_name);
                if (page >= 0) app_navigate(app, (AppPage)page);
            }
            g_timeout_add(900, screenshot_capture_cb, app);
        }
    }
    gtk_window_present(GTK_WINDOW(app->window));
}

static void print_usage(const char *prog) {
    g_print("SQLHelm %s - GTK3 graphical wrapper for sqlmap\n\n", SQLHELM_VERSION);
    g_print("Usage: %s [OPTIONS]\n\n", prog);
    g_print("Options:\n");
    g_print("  --data-dir <dir>       Override data directory (default: ~/.local/share/sqlhelm)\n");
    g_print("  --page <name>          Open a page on startup: dashboard, targets, analyzer, forms,\n");
    g_print("                         parameters, scan-config, tamper, execution, results, reports,\n");
    g_print("                         history, settings\n");
    g_print("  --screenshot <file>    Render the window to a PNG file and exit (for testing)\n");
    g_print("  --help                 Show this help\n");
    g_print("  --version              Show version\n");
}

int sqlhelm_application_run(int argc, char **argv) {
    GPtrArray *forward = g_ptr_array_new();
    g_ptr_array_add(forward, argv[0]);
    for (int i = 1; i < argc; i++) {
        if (g_strcmp0(argv[i], "--help") == 0 || g_strcmp0(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            g_ptr_array_free(forward, TRUE);
            return 0;
        }
        if (g_strcmp0(argv[i], "--version") == 0) {
            g_print("%s %s\n", SQLHELM_APP_NAME, SQLHELM_VERSION);
            g_ptr_array_free(forward, TRUE);
            return 0;
        }
        if (g_strcmp0(argv[i], "--screenshot") == 0 && i + 1 < argc) {
            g_free(cli_screenshot_path);
            cli_screenshot_path = g_strdup(argv[++i]);
            continue;
        }
        if (g_str_has_prefix(argv[i], "--screenshot=")) {
            g_free(cli_screenshot_path);
            cli_screenshot_path = g_strdup(argv[i] + strlen("--screenshot="));
            continue;
        }
        if (g_strcmp0(argv[i], "--page") == 0 && i + 1 < argc) {
            g_free(cli_page_name);
            cli_page_name = g_strdup(argv[++i]);
            continue;
        }
        if (g_str_has_prefix(argv[i], "--page=")) {
            g_free(cli_page_name);
            cli_page_name = g_strdup(argv[i] + strlen("--page="));
            continue;
        }
        if (g_strcmp0(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            g_setenv("SQLHELM_DATA_DIR", argv[++i], TRUE);
            continue;
        }
        if (g_str_has_prefix(argv[i], "--data-dir=")) {
            g_setenv("SQLHELM_DATA_DIR", argv[i] + strlen("--data-dir="), TRUE);
            continue;
        }
        g_ptr_array_add(forward, argv[i]);
    }
    g_ptr_array_add(forward, NULL);

    GtkApplication *gapp = gtk_application_new(SQLHELM_APP_ID, G_APPLICATION_NON_UNIQUE);
    AppState *app = app_state_new(gapp);
    app_state_load(app);
    g_object_set_data_full(G_OBJECT(gapp), "app-state", app, (GDestroyNotify)app_state_free);
    g_signal_connect(gapp, "activate", G_CALLBACK(on_activate), NULL);
    int status = g_application_run(G_APPLICATION(gapp), (int)forward->len - 1, (char **)forward->pdata);
    g_object_unref(gapp);
    g_ptr_array_free(forward, TRUE);
    g_free(cli_screenshot_path);
    g_free(cli_page_name);
    return status;
}
