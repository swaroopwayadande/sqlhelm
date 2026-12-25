#include "sqlhelm.h"
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static char *json_object_dup_string(JsonObject *obj, const char *member, const char *fallback) {
    if (obj && json_object_has_member(obj, member)) {
        JsonNode *n = json_object_get_member(obj, member);
        if (n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_STRING) {
            return g_strdup(json_node_get_string(n));
        }
    }
    return fallback ? g_strdup(fallback) : NULL;
}

static gboolean json_object_bool(JsonObject *obj, const char *member, gboolean fallback) {
    if (obj && json_object_has_member(obj, member)) {
        JsonNode *n = json_object_get_member(obj, member);
        if (n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_BOOLEAN) {
            return json_node_get_boolean(n);
        }
    }
    return fallback;
}

static gint64 json_object_int(JsonObject *obj, const char *member, gint64 fallback) {
    if (obj && json_object_has_member(obj, member)) {
        JsonNode *n = json_object_get_member(obj, member);
        if (n && JSON_NODE_HOLDS_VALUE(n)) {
            GType t = json_node_get_value_type(n);
            if (t == G_TYPE_INT64) return json_node_get_int(n);
            if (t == G_TYPE_DOUBLE) return (gint64)json_node_get_double(n);
        }
    }
    return fallback;
}

static gboolean write_json_file(const char *path, JsonNode *root, GError **error) {
    JsonGenerator *gen = json_generator_new();
    json_generator_set_pretty(gen, TRUE);
    json_generator_set_root(gen, root);
    gsize len = 0;
    char *data = json_generator_to_data(gen, &len);
    g_object_unref(gen);
    char *dir = g_path_get_dirname(path);
    gboolean ok = dir_ensure(dir, error);
    g_free(dir);
    if (ok) ok = file_write_all(path, data, len, error);
    if (ok) {
#ifndef G_OS_WIN32
        g_chmod(path, 0600);
#endif
    }
    g_free(data);
    return ok;
}

static JsonNode *parse_json_file(const char *path, GError **error) {
    char *data = file_read_all(path, NULL, error);
    if (!data) return NULL;
    JsonParser *parser = json_parser_new();
    JsonNode *copy = NULL;
    if (!json_parser_load_from_data(parser, data, -1, error)) {
        g_free(data);
        g_object_unref(parser);
        return NULL;
    }
    JsonNode *root = json_parser_get_root(parser);
    if (root) copy = json_node_copy(root);
    else g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "JSON file '%s' is empty", path);
    g_object_unref(parser);
    g_free(data);
    return copy;
}

/* ------------------------------------------------------------------------- */
/* Targets                                                                   */
/* ------------------------------------------------------------------------- */

Target *target_new(const char *project_id, const char *url) {
    Target *t = g_new0(Target, 1);
    t->id = g_uuid_string_random();
    t->project_id = g_strdup(project_id ? project_id : "");
    t->url = g_strdup(url ? url : "");
    t->method = g_strdup("GET");
    t->post_data = g_strdup("");
    t->headers = g_strdup("");
    t->cookies = g_strdup("");
    t->description = g_strdup("");
    t->notes = g_strdup("");
    t->authorized = FALSE;
    t->created_at = realtime_now();
    return t;
}

Target *target_copy(const Target *t) {
    if (!t) return NULL;
    Target *c = g_new0(Target, 1);
    c->id = g_strdup(t->id);
    c->project_id = g_strdup(t->project_id);
    c->url = g_strdup(t->url);
    c->method = g_strdup(t->method);
    c->post_data = g_strdup(t->post_data);
    c->headers = g_strdup(t->headers);
    c->cookies = g_strdup(t->cookies);
    c->description = g_strdup(t->description);
    c->notes = g_strdup(t->notes);
    c->authorized = t->authorized;
    c->created_at = t->created_at;
    return c;
}

void target_free(Target *t) {
    if (!t) return;
    g_free(t->id);
    g_free(t->project_id);
    g_free(t->url);
    g_free(t->method);
    g_free(t->post_data);
    g_free(t->headers);
    g_free(t->cookies);
    g_free(t->description);
    g_free(t->notes);
    g_free(t);
}

JsonNode *target_to_json(const Target *target) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "id");
    json_builder_add_string_value(b, target->id ? target->id : "");
    json_builder_set_member_name(b, "project_id");
    json_builder_add_string_value(b, target->project_id ? target->project_id : "");
    json_builder_set_member_name(b, "url");
    json_builder_add_string_value(b, target->url ? target->url : "");
    json_builder_set_member_name(b, "method");
    json_builder_add_string_value(b, target->method ? target->method : "GET");
    json_builder_set_member_name(b, "post_data");
    json_builder_add_string_value(b, target->post_data ? target->post_data : "");
    json_builder_set_member_name(b, "headers");
    json_builder_add_string_value(b, target->headers ? target->headers : "");
    json_builder_set_member_name(b, "cookies");
    json_builder_add_string_value(b, target->cookies ? target->cookies : "");
    json_builder_set_member_name(b, "description");
    json_builder_add_string_value(b, target->description ? target->description : "");
    json_builder_set_member_name(b, "notes");
    json_builder_add_string_value(b, target->notes ? target->notes : "");
    json_builder_set_member_name(b, "authorized");
    json_builder_add_boolean_value(b, target->authorized);
    json_builder_set_member_name(b, "created_at");
    json_builder_add_int_value(b, target->created_at);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    return root;
}

Target *target_from_json(JsonNode *node, const char *project_id, GError **error) {
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Target entry is not a JSON object");
        return NULL;
    }
    JsonObject *obj = json_node_get_object(node);
    Target *t = g_new0(Target, 1);
    char *id = json_object_dup_string(obj, "id", NULL);
    if (id && *id) {
        t->id = id;
    } else {
        g_free(id);
        t->id = g_uuid_string_random();
    }
    char *pid = json_object_dup_string(obj, "project_id", NULL);
    if (project_id) {
        t->project_id = g_strdup(project_id);
        g_free(pid);
    } else if (pid) {
        t->project_id = pid;
    } else {
        t->project_id = g_strdup("");
    }
    t->url = json_object_dup_string(obj, "url", "");
    t->method = json_object_dup_string(obj, "method", "GET");
    t->post_data = json_object_dup_string(obj, "post_data", "");
    t->headers = json_object_dup_string(obj, "headers", "");
    t->cookies = json_object_dup_string(obj, "cookies", "");
    t->description = json_object_dup_string(obj, "description", "");
    t->notes = json_object_dup_string(obj, "notes", "");
    t->authorized = json_object_bool(obj, "authorized", FALSE);
    t->created_at = json_object_int(obj, "created_at", realtime_now());
    return t;
}

/* ------------------------------------------------------------------------- */
/* Discovered parameter JSON                                                 */
/* ------------------------------------------------------------------------- */

static JsonNode *param_to_json(const DiscoveredParam *p) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "name");
    json_builder_add_string_value(b, p->name ? p->name : "");
    json_builder_set_member_name(b, "value");
    json_builder_add_string_value(b, p->value ? p->value : "");
    json_builder_set_member_name(b, "location");
    json_builder_add_string_value(b, p->location ? p->location : "");
    json_builder_set_member_name(b, "data_type");
    json_builder_add_string_value(b, p->data_type ? p->data_type : "");
    json_builder_set_member_name(b, "source");
    json_builder_add_string_value(b, p->source ? p->source : "");
    json_builder_set_member_name(b, "selected");
    json_builder_add_boolean_value(b, p->selected);
    json_builder_set_member_name(b, "custom");
    json_builder_add_boolean_value(b, p->custom);
    json_builder_end_object(b);
    JsonNode *n = json_builder_get_root(b);
    g_object_unref(b);
    return n;
}

static DiscoveredParam *param_from_json(JsonNode *node) {
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) return NULL;
    JsonObject *o = json_node_get_object(node);
    char *name = json_object_dup_string(o, "name", "");
    char *value = json_object_dup_string(o, "value", "");
    char *location = json_object_dup_string(o, "location", "GET");
    char *source = json_object_dup_string(o, "source", "");
    DiscoveredParam *p = discovered_param_new(name, value, location, source,
                                               json_object_bool(o, "selected", TRUE),
                                               json_object_bool(o, "custom", FALSE));
    char *dtype = json_object_dup_string(o, "data_type", NULL);
    if (dtype && *dtype) {
        g_free(p->data_type);
        p->data_type = dtype;
    } else {
        g_free(dtype);
    }
    g_free(name);
    g_free(value);
    g_free(location);
    g_free(source);
    return p;
}

/* ------------------------------------------------------------------------- */
/* Projects                                                                  */
/* ------------------------------------------------------------------------- */

Project *project_new(const char *name, const char *description, const char *scope_statement) {
    Project *p = g_new0(Project, 1);
    p->id = g_uuid_string_random();
    p->name = g_strdup(name && *name ? name : "Untitled project");
    p->description = g_strdup(description ? description : "");
    p->scope_statement = g_strdup(scope_statement ? scope_statement : "");
    p->authorization_declared = FALSE;
    p->targets = g_ptr_array_new_with_free_func((GDestroyNotify)target_free);
    p->saved_params = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    p->created_at = realtime_now();
    return p;
}

void project_free(Project *p) {
    if (!p) return;
    g_free(p->id);
    g_free(p->name);
    g_free(p->description);
    g_free(p->scope_statement);
    if (p->targets) g_ptr_array_free(p->targets, TRUE);
    if (p->saved_params) g_ptr_array_free(p->saved_params, TRUE);
    g_free(p);
}

JsonNode *project_to_json(const Project *project) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "format");
    json_builder_add_string_value(b, "sqlhelm-project");
    json_builder_set_member_name(b, "format_version");
    json_builder_add_int_value(b, 1);
    json_builder_set_member_name(b, "id");
    json_builder_add_string_value(b, project->id ? project->id : "");
    json_builder_set_member_name(b, "name");
    json_builder_add_string_value(b, project->name ? project->name : "");
    json_builder_set_member_name(b, "description");
    json_builder_add_string_value(b, project->description ? project->description : "");
    json_builder_set_member_name(b, "scope_statement");
    json_builder_add_string_value(b, project->scope_statement ? project->scope_statement : "");
    json_builder_set_member_name(b, "authorization_declared");
    json_builder_add_boolean_value(b, project->authorization_declared);
    json_builder_set_member_name(b, "created_at");
    json_builder_add_int_value(b, project->created_at);
    json_builder_set_member_name(b, "targets");
    json_builder_begin_array(b);
    for (guint i = 0; project->targets && i < project->targets->len; i++) {
        Target *t = g_ptr_array_index(project->targets, i);
        JsonNode *tn = target_to_json(t);
        json_builder_add_value(b, tn);
    }
    json_builder_end_array(b);
    json_builder_set_member_name(b, "saved_params");
    json_builder_begin_array(b);
    for (guint i = 0; project->saved_params && i < project->saved_params->len; i++) {
        DiscoveredParam *p = g_ptr_array_index(project->saved_params, i);
        JsonNode *pn = param_to_json(p);
        json_builder_add_value(b, pn);
    }
    json_builder_end_array(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    return root;
}

Project *project_from_json(JsonNode *node, GError **error) {
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Project entry is not a JSON object");
        return NULL;
    }
    JsonObject *obj = json_node_get_object(node);
    Project *p = g_new0(Project, 1);
    char *id = json_object_dup_string(obj, "id", NULL);
    if (id && *id) {
        p->id = id;
    } else {
        g_free(id);
        p->id = g_uuid_string_random();
    }
    p->name = json_object_dup_string(obj, "name", "Untitled project");
    p->description = json_object_dup_string(obj, "description", "");
    p->scope_statement = json_object_dup_string(obj, "scope_statement", "");
    p->authorization_declared = json_object_bool(obj, "authorization_declared", FALSE);
    p->created_at = json_object_int(obj, "created_at", realtime_now());
    p->targets = g_ptr_array_new_with_free_func((GDestroyNotify)target_free);
    p->saved_params = g_ptr_array_new_with_free_func((GDestroyNotify)discovered_param_free);
    if (json_object_has_member(obj, "targets")) {
        JsonNode *tn = json_object_get_member(obj, "targets");
        if (tn && JSON_NODE_HOLDS_ARRAY(tn)) {
            JsonArray *arr = json_node_get_array(tn);
            for (guint i = 0; i < json_array_get_length(arr); i++) {
                GError *lerr = NULL;
                Target *t = target_from_json(json_array_get_element(arr, i), p->id, &lerr);
                if (t) g_ptr_array_add(p->targets, t);
                else g_clear_error(&lerr);
            }
        }
    }
    if (json_object_has_member(obj, "saved_params")) {
        JsonNode *pn = json_object_get_member(obj, "saved_params");
        if (pn && JSON_NODE_HOLDS_ARRAY(pn)) {
            JsonArray *arr = json_node_get_array(pn);
            for (guint i = 0; i < json_array_get_length(arr); i++) {
                DiscoveredParam *dp = param_from_json(json_array_get_element(arr, i));
                if (dp) g_ptr_array_add(p->saved_params, dp);
            }
        }
    }
    return p;
}

/* ------------------------------------------------------------------------- */
/* Presets                                                                   */
/* ------------------------------------------------------------------------- */

Preset *preset_new(const char *name, const char *description, const FlagStore *flags) {
    Preset *p = g_new0(Preset, 1);
    p->name = g_strdup(name && *name ? name : "Untitled preset");
    p->description = g_strdup(description ? description : "");
    p->flags = flags ? flag_store_to_json(flags) : NULL;
    p->created_at = realtime_now();
    return p;
}

Preset *preset_copy(const Preset *p) {
    if (!p) return NULL;
    Preset *c = g_new0(Preset, 1);
    c->name = g_strdup(p->name);
    c->description = g_strdup(p->description);
    c->flags = p->flags ? json_node_copy(p->flags) : NULL;
    c->created_at = p->created_at;
    return c;
}

void preset_free(Preset *p) {
    if (!p) return;
    g_free(p->name);
    g_free(p->description);
    if (p->flags) json_node_free(p->flags);
    g_free(p);
}

static JsonNode *preset_to_json(const Preset *p) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "name");
    json_builder_add_string_value(b, p->name ? p->name : "");
    json_builder_set_member_name(b, "description");
    json_builder_add_string_value(b, p->description ? p->description : "");
    json_builder_set_member_name(b, "created_at");
    json_builder_add_int_value(b, p->created_at);
    json_builder_set_member_name(b, "flags");
    if (p->flags) json_builder_add_value(b, json_node_copy(p->flags));
    else json_builder_add_null_value(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    return root;
}

static Preset *preset_from_json(JsonNode *node) {
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) return NULL;
    JsonObject *o = json_node_get_object(node);
    Preset *p = g_new0(Preset, 1);
    p->name = json_object_dup_string(o, "name", "Untitled preset");
    p->description = json_object_dup_string(o, "description", "");
    p->created_at = json_object_int(o, "created_at", realtime_now());
    if (json_object_has_member(o, "flags")) {
        JsonNode *fn = json_object_get_member(o, "flags");
        if (fn && !JSON_NODE_HOLDS_NULL(fn)) p->flags = json_node_copy(fn);
    }
    return p;
}

/* ------------------------------------------------------------------------- */
/* Settings                                                                  */
/* ------------------------------------------------------------------------- */

gboolean config_load_settings(const char *data_dir, AppConfig *config, GError **error) {
    config->data_dir = g_strdup(data_dir);
    if (!config->scope) config->scope = scope_manager_new();
    char *path = path_join(data_dir, "settings.json");
    gboolean exists = file_exists(path);
    if (!exists) {
        config->sqlmap_path = g_strdup("sqlmap");
        config->safe_mode = TRUE;
        config->decode_depth = 3;
        config->desktop_notifications = TRUE;
        g_free(path);
        return TRUE;
    }
    GError *local = NULL;
    JsonNode *root = parse_json_file(path, &local);
    g_free(path);
    if (!root) {
        g_propagate_error(error, local);
        return FALSE;
    }
    JsonObject *o = JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
    if (!o) {
        json_node_free(root);
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "settings.json must contain a JSON object");
        return FALSE;
    }
    g_free(config->sqlmap_path);
    config->sqlmap_path = json_object_dup_string(o, "sqlmap_path", "sqlmap");
    config->safe_mode = json_object_bool(o, "safe_mode", TRUE);
    config->decode_depth = (int)json_object_int(o, "decode_depth", 3);
    if (config->decode_depth < 0) config->decode_depth = 0;
    if (config->decode_depth > 10) config->decode_depth = 10;
    config->desktop_notifications = json_object_bool(o, "desktop_notifications", TRUE);
    if (config->scope) {
        g_ptr_array_set_size(config->scope->hosts, 0);
    } else {
        config->scope = scope_manager_new();
    }
    if (json_object_has_member(o, "scope_hosts")) {
        JsonNode *sn = json_object_get_member(o, "scope_hosts");
        if (sn && JSON_NODE_HOLDS_ARRAY(sn)) {
            JsonArray *arr = json_node_get_array(sn);
            for (guint i = 0; i < json_array_get_length(arr); i++) {
                JsonNode *el = json_array_get_element(arr, i);
                if (el && JSON_NODE_HOLDS_VALUE(el) && json_node_get_value_type(el) == G_TYPE_STRING) {
                    GError *lerr = NULL;
                    if (!scope_manager_add_host(config->scope, json_node_get_string(el), &lerr)) {
                        g_clear_error(&lerr);
                    }
                }
            }
        }
    }
    json_node_free(root);
    return TRUE;
}

gboolean config_save_settings(const AppConfig *config, GError **error) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "sqlmap_path");
    json_builder_add_string_value(b, config->sqlmap_path ? config->sqlmap_path : "sqlmap");
    json_builder_set_member_name(b, "safe_mode");
    json_builder_add_boolean_value(b, config->safe_mode);
    json_builder_set_member_name(b, "decode_depth");
    json_builder_add_int_value(b, config->decode_depth);
    json_builder_set_member_name(b, "desktop_notifications");
    json_builder_add_boolean_value(b, config->desktop_notifications);
    json_builder_set_member_name(b, "scope_hosts");
    json_builder_begin_array(b);
    for (guint i = 0; config->scope && i < config->scope->hosts->len; i++) {
        json_builder_add_string_value(b, g_ptr_array_index(config->scope->hosts, i));
    }
    json_builder_end_array(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    char *path = path_join(config->data_dir, "settings.json");
    gboolean ok = write_json_file(path, root, error);
    g_free(path);
    json_node_free(root);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Projects file                                                             */
/* ------------------------------------------------------------------------- */

gboolean config_load_projects(const char *data_dir, GPtrArray **projects_out, char **current_id_out, GError **error) {
    if (projects_out) *projects_out = NULL;
    if (current_id_out) *current_id_out = NULL;
    char *path = path_join(data_dir, "projects.json");
    GPtrArray *projects = g_ptr_array_new_with_free_func((GDestroyNotify)project_free);
    char *current_id = NULL;
    if (!file_exists(path)) {
        g_free(path);
        if (projects_out) *projects_out = projects; else g_ptr_array_free(projects, TRUE);
        return TRUE;
    }
    JsonNode *root = parse_json_file(path, error);
    g_free(path);
    if (!root) {
        g_ptr_array_free(projects, TRUE);
        return FALSE;
    }
    if (JSON_NODE_HOLDS_OBJECT(root)) {
        JsonObject *o = json_node_get_object(root);
        current_id = json_object_dup_string(o, "current_project_id", NULL);
        if (json_object_has_member(o, "projects")) {
            JsonNode *pn = json_object_get_member(o, "projects");
            if (pn && JSON_NODE_HOLDS_ARRAY(pn)) {
                JsonArray *arr = json_node_get_array(pn);
                for (guint i = 0; i < json_array_get_length(arr); i++) {
                    GError *lerr = NULL;
                    Project *p = project_from_json(json_array_get_element(arr, i), &lerr);
                    if (p) g_ptr_array_add(projects, p);
                    else g_clear_error(&lerr);
                }
            }
        }
    } else if (JSON_NODE_HOLDS_ARRAY(root)) {
        JsonArray *arr = json_node_get_array(root);
        for (guint i = 0; i < json_array_get_length(arr); i++) {
            GError *lerr = NULL;
            Project *p = project_from_json(json_array_get_element(arr, i), &lerr);
            if (p) g_ptr_array_add(projects, p);
            else g_clear_error(&lerr);
        }
    }
    json_node_free(root);
    if (projects_out) *projects_out = projects; else g_ptr_array_free(projects, TRUE);
    if (current_id_out) *current_id_out = current_id; else g_free(current_id);
    return TRUE;
}

gboolean config_save_projects(const char *data_dir, GPtrArray *projects, const char *current_id, GError **error) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "current_project_id");
    if (current_id && *current_id) json_builder_add_string_value(b, current_id);
    else json_builder_add_null_value(b);
    json_builder_set_member_name(b, "projects");
    json_builder_begin_array(b);
    for (guint i = 0; projects && i < projects->len; i++) {
        Project *p = g_ptr_array_index(projects, i);
        JsonNode *pn = project_to_json(p);
        json_builder_add_value(b, pn);
    }
    json_builder_end_array(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    char *path = path_join(data_dir, "projects.json");
    gboolean ok = write_json_file(path, root, error);
    g_free(path);
    json_node_free(root);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Presets file                                                              */
/* ------------------------------------------------------------------------- */

gboolean config_load_presets(const char *data_dir, GPtrArray **presets_out, GError **error) {
    if (presets_out) *presets_out = NULL;
    GPtrArray *presets = g_ptr_array_new_with_free_func((GDestroyNotify)preset_free);
    char *path = path_join(data_dir, "presets.json");
    if (!file_exists(path)) {
        g_free(path);
        if (presets_out) *presets_out = presets; else g_ptr_array_free(presets, TRUE);
        return TRUE;
    }
    JsonNode *root = parse_json_file(path, error);
    g_free(path);
    if (!root) {
        g_ptr_array_free(presets, TRUE);
        return FALSE;
    }
    if (JSON_NODE_HOLDS_OBJECT(root)) {
        JsonObject *o = json_node_get_object(root);
        if (json_object_has_member(o, "presets")) {
            JsonNode *pn = json_object_get_member(o, "presets");
            if (pn && JSON_NODE_HOLDS_ARRAY(pn)) {
                JsonArray *arr = json_node_get_array(pn);
                for (guint i = 0; i < json_array_get_length(arr); i++) {
                    Preset *p = preset_from_json(json_array_get_element(arr, i));
                    if (p) g_ptr_array_add(presets, p);
                }
            }
        }
    }
    json_node_free(root);
    if (presets_out) *presets_out = presets; else g_ptr_array_free(presets, TRUE);
    return TRUE;
}

gboolean config_save_presets(const char *data_dir, GPtrArray *presets, GError **error) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "presets");
    json_builder_begin_array(b);
    for (guint i = 0; presets && i < presets->len; i++) {
        Preset *p = g_ptr_array_index(presets, i);
        JsonNode *pn = preset_to_json(p);
        json_builder_add_value(b, pn);
    }
    json_builder_end_array(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    char *path = path_join(data_dir, "presets.json");
    gboolean ok = write_json_file(path, root, error);
    g_free(path);
    json_node_free(root);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Project import/export                                                     */
/* ------------------------------------------------------------------------- */

char *config_export_project_string(const Project *project) {
    JsonNode *root = project_to_json(project);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_pretty(gen, TRUE);
    json_generator_set_root(gen, root);
    gsize len = 0;
    char *data = json_generator_to_data(gen, &len);
    (void)len;
    g_object_unref(gen);
    json_node_free(root);
    return data;
}

gboolean config_export_project(const char *path, const Project *project, GError **error) {
    char *data = config_export_project_string(project);
    gsize len = strlen(data);
    gboolean ok = file_write_all(path, data, len, error);
    g_free(data);
    if (ok) {
#ifndef G_OS_WIN32
        g_chmod(path, 0600);
#endif
    }
    return ok;
}

Project *config_import_project(const char *path, GError **error) {
    JsonNode *node = parse_json_file(path, error);
    if (!node) return NULL;
    Project *p = project_from_json(node, error);
    json_node_free(node);
    if (!p) return NULL;
    /* Assign a fresh id so importing twice does not collide. */
    g_free(p->id);
    p->id = g_uuid_string_random();
    for (guint i = 0; i < p->targets->len; i++) {
        Target *t = g_ptr_array_index(p->targets, i);
        g_free(t->project_id);
        t->project_id = g_strdup(p->id);
    }
    return p;
}
