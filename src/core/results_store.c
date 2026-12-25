#include "sqlhelm.h"
#include <string.h>

/* ------------------------------------------------------------------------- */
/* ScanRun lifecycle                                                         */
/* ------------------------------------------------------------------------- */

ScanRun *scan_run_new(const ScanPlan *plan, const FlagStore *flags, const char *project_id,
                      const char *scope_statement) {
    ScanRun *run = g_new0(ScanRun, 1);
    run->id = g_uuid_string_random();
    run->project_id = g_strdup(project_id ? project_id : "");
    run->target_url = g_strdup(plan && plan->target_url ? plan->target_url : "");
    run->display_command = g_strdup(plan && plan->display ? plan->display : "");
    run->argv = g_ptr_array_new_with_free_func(g_free);
    if (plan && plan->argv) {
        for (guint i = 0; i < plan->argv->len; i++) {
            const char *a = g_ptr_array_index(plan->argv, i);
            if (!a) break;
            g_ptr_array_add(run->argv, g_strdup(a));
        }
    }
    run->config_node = flags ? flag_store_to_json(flags) : NULL;
    run->started_at = realtime_now();
    run->ended_at = 0;
    run->duration_ms = 0;
    run->status = g_strdup("running");
    run->exit_code = 0;
    run->exit_code_valid = FALSE;
    run->output = g_strdup("");
    run->stderr_text = g_strdup("");
    run->output_dir = NULL;
    run->scope_statement = g_strdup(scope_statement ? scope_statement : "");
    run->error_message = NULL;
    run->result = NULL;
    return run;
}

void scan_run_free(ScanRun *run) {
    if (!run) return;
    g_free(run->id);
    g_free(run->project_id);
    g_free(run->target_url);
    g_free(run->display_command);
    if (run->argv) g_ptr_array_free(run->argv, TRUE);
    if (run->config_node) json_node_free(run->config_node);
    g_free(run->status);
    g_free(run->output);
    g_free(run->stderr_text);
    g_free(run->output_dir);
    g_free(run->scope_statement);
    g_free(run->error_message);
    if (run->result) scan_result_free(run->result);
    g_free(run);
}

/* ------------------------------------------------------------------------- */
/* ScanResult JSON                                                           */
/* ------------------------------------------------------------------------- */

static void table_ref_free_json(TableRef *t) {
    if (!t) return;
    g_free(t->database);
    g_free(t->table);
    g_free(t);
}

static void column_ref_free_json(ColumnRef *c) {
    if (!c) return;
    g_free(c->database);
    g_free(c->table);
    g_free(c->column);
    g_free(c->type);
    g_free(c);
}

static JsonNode *result_to_json(const ScanResult *r) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "target_url");
    json_builder_add_string_value(b, r && r->target_url ? r->target_url : "");
    json_builder_set_member_name(b, "dbms");
    json_builder_add_string_value(b, r && r->dbms ? r->dbms : "");
    json_builder_set_member_name(b, "web_server");
    json_builder_add_string_value(b, r && r->web_server ? r->web_server : "");
    json_builder_set_member_name(b, "current_db");
    json_builder_add_string_value(b, r && r->current_db ? r->current_db : "");
    json_builder_set_member_name(b, "current_user");
    json_builder_add_string_value(b, r && r->current_user ? r->current_user : "");
    json_builder_set_member_name(b, "banner");
    json_builder_add_string_value(b, r && r->banner ? r->banner : "");
    json_builder_set_member_name(b, "output_dir");
    json_builder_add_string_value(b, r && r->output_dir ? r->output_dir : "");
    json_builder_set_member_name(b, "risk_level");
    json_builder_add_string_value(b, r && r->risk_level ? r->risk_level : "None");
    json_builder_set_member_name(b, "http_requests");
    json_builder_add_int_value(b, r ? r->http_requests : 0);

    json_builder_set_member_name(b, "findings");
    json_builder_begin_array(b);
    for (guint i = 0; r && r->findings && i < r->findings->len; i++) {
        InjectionFinding *f = g_ptr_array_index(r->findings, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "parameter"); json_builder_add_string_value(b, f->parameter ? f->parameter : "");
        json_builder_set_member_name(b, "location"); json_builder_add_string_value(b, f->location ? f->location : "");
        json_builder_set_member_name(b, "technique"); json_builder_add_string_value(b, f->technique ? f->technique : "");
        json_builder_set_member_name(b, "title"); json_builder_add_string_value(b, f->title ? f->title : "");
        json_builder_set_member_name(b, "payload"); json_builder_add_string_value(b, f->payload ? f->payload : "");
        json_builder_set_member_name(b, "confirmed"); json_builder_add_boolean_value(b, f->confirmed);
        json_builder_set_member_name(b, "evidence"); json_builder_add_string_value(b, f->evidence ? f->evidence : "");
        json_builder_end_object(b);
    }
    json_builder_end_array(b);

    const struct { const char *name; GPtrArray *arr; } string_arrays[] = {
        { "info_lines", r ? r->info_lines : NULL },
        { "failures", r ? r->failures : NULL },
        { "databases", r ? r->databases : NULL },
    };
    for (gsize k = 0; k < G_N_ELEMENTS(string_arrays); k++) {
        json_builder_set_member_name(b, string_arrays[k].name);
        json_builder_begin_array(b);
        for (guint i = 0; string_arrays[k].arr && i < string_arrays[k].arr->len; i++) {
            json_builder_add_string_value(b, (char *)g_ptr_array_index(string_arrays[k].arr, i));
        }
        json_builder_end_array(b);
    }

    json_builder_set_member_name(b, "tables");
    json_builder_begin_array(b);
    for (guint i = 0; r && r->tables && i < r->tables->len; i++) {
        TableRef *t = g_ptr_array_index(r->tables, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "database"); json_builder_add_string_value(b, t->database ? t->database : "");
        json_builder_set_member_name(b, "table"); json_builder_add_string_value(b, t->table ? t->table : "");
        json_builder_end_object(b);
    }
    json_builder_end_array(b);

    json_builder_set_member_name(b, "columns");
    json_builder_begin_array(b);
    for (guint i = 0; r && r->columns && i < r->columns->len; i++) {
        ColumnRef *c = g_ptr_array_index(r->columns, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "database"); json_builder_add_string_value(b, c->database ? c->database : "");
        json_builder_set_member_name(b, "table"); json_builder_add_string_value(b, c->table ? c->table : "");
        json_builder_set_member_name(b, "column"); json_builder_add_string_value(b, c->column ? c->column : "");
        json_builder_set_member_name(b, "type"); json_builder_add_string_value(b, c->type ? c->type : "");
        json_builder_end_object(b);
    }
    json_builder_end_array(b);

    json_builder_set_member_name(b, "evidence");
    json_builder_begin_array(b);
    for (guint i = 0; r && r->evidence && i < r->evidence->len; i++) {
        EvidenceItem *e = g_ptr_array_index(r->evidence, i);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "label"); json_builder_add_string_value(b, e->label ? e->label : "");
        json_builder_set_member_name(b, "content"); json_builder_add_string_value(b, e->content ? e->content : "");
        json_builder_end_object(b);
    }
    json_builder_end_array(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    return root;
}

static const char *obj_str(JsonObject *o, const char *member) {
    if (!o || !json_object_has_member(o, member)) return "";
    JsonNode *n = json_object_get_member(o, member);
    if (n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_STRING) return json_node_get_string(n);
    return "";
}

static void json_add_string_array(JsonObject *o, const char *member, GPtrArray *arr) {
    if (!json_object_has_member(o, member)) return;
    JsonNode *n = json_object_get_member(o, member);
    if (!n || !JSON_NODE_HOLDS_ARRAY(n)) return;
    JsonArray *a = json_node_get_array(n);
    for (guint i = 0; i < json_array_get_length(a); i++) {
        JsonNode *el = json_array_get_element(a, i);
        if (el && JSON_NODE_HOLDS_VALUE(el) && json_node_get_value_type(el) == G_TYPE_STRING) {
            g_ptr_array_add(arr, g_strdup(json_node_get_string(el)));
        }
    }
}

static ScanResult *result_from_json(JsonNode *node) {
    ScanResult *r = g_new0(ScanResult, 1);
    r->findings = g_ptr_array_new_with_free_func((GDestroyNotify)injection_finding_free);
    r->info_lines = g_ptr_array_new_with_free_func(g_free);
    r->failures = g_ptr_array_new_with_free_func(g_free);
    r->databases = g_ptr_array_new_with_free_func(g_free);
    r->tables = g_ptr_array_new_with_free_func((GDestroyNotify)table_ref_free_json);
    r->columns = g_ptr_array_new_with_free_func((GDestroyNotify)column_ref_free_json);
    r->evidence = g_ptr_array_new_with_free_func((GDestroyNotify)evidence_item_free);
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) return r;
    JsonObject *o = json_node_get_object(node);
    r->target_url = g_strdup(obj_str(o, "target_url"));
    r->dbms = g_strdup(obj_str(o, "dbms"));
    r->web_server = g_strdup(obj_str(o, "web_server"));
    r->current_db = g_strdup(obj_str(o, "current_db"));
    r->current_user = g_strdup(obj_str(o, "current_user"));
    r->banner = g_strdup(obj_str(o, "banner"));
    r->output_dir = g_strdup(obj_str(o, "output_dir"));
    r->risk_level = g_strdup(obj_str(o, "risk_level"));
    if (json_object_has_member(o, "http_requests")) {
        JsonNode *hn = json_object_get_member(o, "http_requests");
        if (hn && JSON_NODE_HOLDS_VALUE(hn)) r->http_requests = (int)json_node_get_int(hn);
    }
    if (json_object_has_member(o, "findings")) {
        JsonNode *fn = json_object_get_member(o, "findings");
        if (fn && JSON_NODE_HOLDS_ARRAY(fn)) {
            JsonArray *a = json_node_get_array(fn);
            for (guint i = 0; i < json_array_get_length(a); i++) {
                JsonNode *el = json_array_get_element(a, i);
                if (!el || !JSON_NODE_HOLDS_OBJECT(el)) continue;
                JsonObject *fo = json_node_get_object(el);
                InjectionFinding *f = g_new0(InjectionFinding, 1);
                f->parameter = g_strdup(obj_str(fo, "parameter"));
                f->location = g_strdup(obj_str(fo, "location"));
                f->technique = g_strdup(obj_str(fo, "technique"));
                f->title = g_strdup(obj_str(fo, "title"));
                f->payload = g_strdup(obj_str(fo, "payload"));
                f->evidence = g_strdup(obj_str(fo, "evidence"));
                f->confirmed = FALSE;
                if (json_object_has_member(fo, "confirmed")) {
                    JsonNode *cn = json_object_get_member(fo, "confirmed");
                    if (cn && JSON_NODE_HOLDS_VALUE(cn) && json_node_get_value_type(cn) == G_TYPE_BOOLEAN) {
                        f->confirmed = json_node_get_boolean(cn);
                    }
                }
                g_ptr_array_add(r->findings, f);
            }
        }
    }
    json_add_string_array(o, "info_lines", r->info_lines);
    json_add_string_array(o, "failures", r->failures);
    json_add_string_array(o, "databases", r->databases);
    if (json_object_has_member(o, "tables")) {
        JsonNode *tn = json_object_get_member(o, "tables");
        if (tn && JSON_NODE_HOLDS_ARRAY(tn)) {
            JsonArray *a = json_node_get_array(tn);
            for (guint i = 0; i < json_array_get_length(a); i++) {
                JsonNode *el = json_array_get_element(a, i);
                if (!el || !JSON_NODE_HOLDS_OBJECT(el)) continue;
                JsonObject *to = json_node_get_object(el);
                TableRef *t = g_new0(TableRef, 1);
                t->database = g_strdup(obj_str(to, "database"));
                t->table = g_strdup(obj_str(to, "table"));
                g_ptr_array_add(r->tables, t);
            }
        }
    }
    if (json_object_has_member(o, "columns")) {
        JsonNode *cn = json_object_get_member(o, "columns");
        if (cn && JSON_NODE_HOLDS_ARRAY(cn)) {
            JsonArray *a = json_node_get_array(cn);
            for (guint i = 0; i < json_array_get_length(a); i++) {
                JsonNode *el = json_array_get_element(a, i);
                if (!el || !JSON_NODE_HOLDS_OBJECT(el)) continue;
                JsonObject *co = json_node_get_object(el);
                ColumnRef *c = g_new0(ColumnRef, 1);
                c->database = g_strdup(obj_str(co, "database"));
                c->table = g_strdup(obj_str(co, "table"));
                c->column = g_strdup(obj_str(co, "column"));
                c->type = g_strdup(obj_str(co, "type"));
                g_ptr_array_add(r->columns, c);
            }
        }
    }
    if (json_object_has_member(o, "evidence")) {
        JsonNode *en = json_object_get_member(o, "evidence");
        if (en && JSON_NODE_HOLDS_ARRAY(en)) {
            JsonArray *a = json_node_get_array(en);
            for (guint i = 0; i < json_array_get_length(a); i++) {
                JsonNode *el = json_array_get_element(a, i);
                if (!el || !JSON_NODE_HOLDS_OBJECT(el)) continue;
                JsonObject *eo = json_node_get_object(el);
                EvidenceItem *e = g_new0(EvidenceItem, 1);
                e->label = g_strdup(obj_str(eo, "label"));
                e->content = g_strdup(obj_str(eo, "content"));
                g_ptr_array_add(r->evidence, e);
            }
        }
    }
    return r;
}

/* ------------------------------------------------------------------------- */
/* Persistence                                                               */
/* ------------------------------------------------------------------------- */

char *scan_run_dir(const char *data_dir, const char *scan_id) {
    if (!data_dir || !scan_id || !*scan_id) return NULL;
    /* Defensive: scan ids are UUIDs generated by the app. Reject path separators. */
    for (const char *p = scan_id; *p; p++) {
        if (!(g_ascii_isalnum(*p) || *p == '-' || *p == '_')) return NULL;
    }
    char *scans = path_join(data_dir, "scans");
    char *dir = path_join(scans, scan_id);
    g_free(scans);
    return dir;
}

static char *scan_json_to_string(JsonNode *root) {
    JsonGenerator *gen = json_generator_new();
    json_generator_set_pretty(gen, TRUE);
    json_generator_set_root(gen, root);
    char *data = json_generator_to_data(gen, NULL);
    g_object_unref(gen);
    return data;
}

gboolean scan_run_save(ScanRun *run, const char *data_dir, GError **error) {
    if (!run || !data_dir) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Missing scan record or data directory");
        return FALSE;
    }
    char *dir = scan_run_dir(data_dir, run->id);
    if (!dir) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid scan id");
        return FALSE;
    }
    if (!dir_ensure(dir, error)) {
        g_free(dir);
        return FALSE;
    }
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "format"); json_builder_add_string_value(b, "sqlhelm-scan");
    json_builder_set_member_name(b, "format_version"); json_builder_add_int_value(b, 1);
    json_builder_set_member_name(b, "id"); json_builder_add_string_value(b, run->id ? run->id : "");
    json_builder_set_member_name(b, "project_id"); json_builder_add_string_value(b, run->project_id ? run->project_id : "");
    json_builder_set_member_name(b, "target_url"); json_builder_add_string_value(b, run->target_url ? run->target_url : "");
    json_builder_set_member_name(b, "display_command"); json_builder_add_string_value(b, run->display_command ? run->display_command : "");
    json_builder_set_member_name(b, "argv");
    json_builder_begin_array(b);
    for (guint i = 0; run->argv && i < run->argv->len; i++) {
        const char *a = g_ptr_array_index(run->argv, i);
        if (a) json_builder_add_string_value(b, a);
    }
    json_builder_end_array(b);
    json_builder_set_member_name(b, "config");
    if (run->config_node) json_builder_add_value(b, json_node_copy(run->config_node));
    else json_builder_add_null_value(b);
    json_builder_set_member_name(b, "started_at"); json_builder_add_int_value(b, run->started_at);
    json_builder_set_member_name(b, "ended_at"); json_builder_add_int_value(b, run->ended_at);
    json_builder_set_member_name(b, "duration_ms"); json_builder_add_int_value(b, (gint64)run->duration_ms);
    json_builder_set_member_name(b, "status"); json_builder_add_string_value(b, run->status ? run->status : "finished");
    json_builder_set_member_name(b, "exit_code"); json_builder_add_int_value(b, run->exit_code);
    json_builder_set_member_name(b, "exit_code_valid"); json_builder_add_boolean_value(b, run->exit_code_valid);
    const char *saved_output_dir = run->output_dir;
    if ((!saved_output_dir || !*saved_output_dir) && run->result && run->result->output_dir) saved_output_dir = run->result->output_dir;
    json_builder_set_member_name(b, "output_dir"); json_builder_add_string_value(b, saved_output_dir ? saved_output_dir : "");
    json_builder_set_member_name(b, "scope_statement"); json_builder_add_string_value(b, run->scope_statement ? run->scope_statement : "");
    json_builder_set_member_name(b, "error_message"); json_builder_add_string_value(b, run->error_message ? run->error_message : "");
    json_builder_set_member_name(b, "result");
    if (run->result) json_builder_add_value(b, result_to_json(run->result));
    else json_builder_add_null_value(b);
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    char *json = scan_json_to_string(root);
    json_node_free(root);
    char *json_path = g_build_filename(dir, "scan.json", NULL);
    gboolean ok = file_write_all(json_path, json, strlen(json), error);
#ifndef G_OS_WIN32
    if (ok) g_chmod(json_path, 0600);
#endif
    g_free(json_path);
    g_free(json);
    if (ok) {
        char *out_path = g_build_filename(dir, "output.log", NULL);
        ok = file_write_all(out_path, run->output ? run->output : "", run->output ? strlen(run->output) : 0, error);
        if (ok) {
#ifndef G_OS_WIN32
            g_chmod(out_path, 0600);
#endif
        }
        g_free(out_path);
    }
    if (ok) {
        char *err_path = g_build_filename(dir, "stderr.log", NULL);
        ok = file_write_all(err_path, run->stderr_text ? run->stderr_text : "", run->stderr_text ? strlen(run->stderr_text) : 0, error);
        if (ok) {
#ifndef G_OS_WIN32
            g_chmod(err_path, 0600);
#endif
        }
        g_free(err_path);
    }
    g_free(dir);
    return ok;
}

static ScanRun *scan_run_load_file(const char *scan_dir, GError **error) {
    char *json_path = g_build_filename(scan_dir, "scan.json", NULL);
    char *data = file_read_all(json_path, NULL, error);
    g_free(json_path);
    if (!data) return NULL;
    JsonParser *parser = json_parser_new();
    if (!json_parser_load_from_data(parser, data, -1, error)) {
        g_free(data);
        g_object_unref(parser);
        return NULL;
    }
    g_free(data);
    JsonNode *root = json_parser_get_root(parser);
    if (!root || !JSON_NODE_HOLDS_OBJECT(root)) {
        g_object_unref(parser);
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid scan record in %s", scan_dir);
        return NULL;
    }
    JsonObject *o = json_node_get_object(root);
    ScanRun *run = g_new0(ScanRun, 1);
    run->id = g_strdup(obj_str(o, "id"));
    run->project_id = g_strdup(obj_str(o, "project_id"));
    run->target_url = g_strdup(obj_str(o, "target_url"));
    run->display_command = g_strdup(obj_str(o, "display_command"));
    run->argv = g_ptr_array_new_with_free_func(g_free);
    if (json_object_has_member(o, "argv")) {
        JsonNode *an = json_object_get_member(o, "argv");
        if (an && JSON_NODE_HOLDS_ARRAY(an)) {
            JsonArray *a = json_node_get_array(an);
            for (guint i = 0; i < json_array_get_length(a); i++) {
                JsonNode *el = json_array_get_element(a, i);
                if (el && JSON_NODE_HOLDS_VALUE(el) && json_node_get_value_type(el) == G_TYPE_STRING) {
                    g_ptr_array_add(run->argv, g_strdup(json_node_get_string(el)));
                }
            }
        }
    }
    if (json_object_has_member(o, "config")) {
        JsonNode *cn = json_object_get_member(o, "config");
        if (cn && !JSON_NODE_HOLDS_NULL(cn)) run->config_node = json_node_copy(cn);
    }
    if (json_object_has_member(o, "started_at")) run->started_at = json_node_get_int(json_object_get_member(o, "started_at"));
    if (json_object_has_member(o, "ended_at")) run->ended_at = json_node_get_int(json_object_get_member(o, "ended_at"));
    if (json_object_has_member(o, "duration_ms")) run->duration_ms = (guint64)json_node_get_int(json_object_get_member(o, "duration_ms"));
    run->status = g_strdup(obj_str(o, "status"));
    if (!run->status || !*run->status) {
        g_free(run->status);
        run->status = g_strdup("finished");
    }
    if (json_object_has_member(o, "exit_code")) run->exit_code = (int)json_node_get_int(json_object_get_member(o, "exit_code"));
    if (json_object_has_member(o, "exit_code_valid")) {
        JsonNode *vn = json_object_get_member(o, "exit_code_valid");
        if (vn && JSON_NODE_HOLDS_VALUE(vn) && json_node_get_value_type(vn) == G_TYPE_BOOLEAN) run->exit_code_valid = json_node_get_boolean(vn);
    }
    run->output_dir = g_strdup(obj_str(o, "output_dir"));
    run->scope_statement = g_strdup(obj_str(o, "scope_statement"));
    run->error_message = g_strdup(obj_str(o, "error_message"));
    if (json_object_has_member(o, "result")) {
        JsonNode *rn = json_object_get_member(o, "result");
        if (rn && JSON_NODE_HOLDS_OBJECT(rn)) run->result = result_from_json(rn);
    }
    if ((!run->output_dir || !*run->output_dir) && run->result && run->result->output_dir && *run->result->output_dir) {
        g_free(run->output_dir);
        run->output_dir = g_strdup(run->result->output_dir);
    }
    if (!run->id || !*run->id) {
        g_free(run->id);
        char *base = g_path_get_basename(scan_dir);
        run->id = base;
    }
    run->output = NULL;
    run->stderr_text = g_strdup("");
    if (g_strcmp0(run->status, "running") == 0) {
        g_free(run->status);
        run->status = g_strdup("failed");
        g_free(run->error_message);
        run->error_message = g_strdup("The application closed before this scan finished.");
    }
    g_object_unref(parser);
    return run;
}

static gint scan_newest_first(gconstpointer a, gconstpointer b) {
    const ScanRun *ra = *(ScanRun * const *)a;
    const ScanRun *rb = *(ScanRun * const *)b;
    if (ra->started_at != rb->started_at) return ra->started_at < rb->started_at ? 1 : -1;
    return g_strcmp0(rb->id, ra->id);
}

GPtrArray *scan_history_load(const char *data_dir) {
    GPtrArray *scans = g_ptr_array_new_with_free_func((GDestroyNotify)scan_run_free);
    if (!data_dir) return scans;
    char *scans_dir = path_join(data_dir, "scans");
    GDir *dir = g_dir_open(scans_dir, 0, NULL);
    if (dir) {
        const char *entry;
        while ((entry = g_dir_read_name(dir)) != NULL) {
            char *sub = g_build_filename(scans_dir, entry, NULL);
            if (!g_file_test(sub, G_FILE_TEST_IS_DIR)) {
                g_free(sub);
                continue;
            }
            GError *err = NULL;
            ScanRun *run = scan_run_load_file(sub, &err);
            if (run) g_ptr_array_add(scans, run);
            else g_clear_error(&err);
            g_free(sub);
        }
        g_dir_close(dir);
    }
    g_free(scans_dir);
    g_ptr_array_sort(scans, scan_newest_first);
    return scans;
}

gboolean scan_history_delete(const char *data_dir, ScanRun *run, gboolean delete_files, GError **error) {
    if (!run || !data_dir) return TRUE;
    if (!delete_files) return TRUE;
    char *dir = scan_run_dir(data_dir, run->id);
    if (!dir) return TRUE;
    static const char *files[] = { "scan.json", "output.log", "stderr.log", NULL };
    for (int i = 0; files[i]; i++) {
        char *path = g_build_filename(dir, files[i], NULL);
        if (g_file_test(path, G_FILE_TEST_EXISTS)) g_remove(path);
        g_free(path);
    }
    if (g_rmdir(dir) != 0 && error) {
        /* Not fatal: directory may contain sqlmap session artifacts. */
    }
    g_free(dir);
    return TRUE;
}

char *scan_run_load_output(const ScanRun *run, const char *data_dir, gsize *len_out) {
    if (len_out) *len_out = 0;
    if (!run) return g_strdup("");
    if (data_dir && run->id) {
        char *dir = scan_run_dir(data_dir, run->id);
        if (dir) {
            char *path = g_build_filename(dir, "output.log", NULL);
            if (file_exists(path)) {
                char *data = file_read_all(path, len_out, NULL);
                if (data) {
                    g_free(path);
                    g_free(dir);
                    return data;
                }
            }
            g_free(path);
            g_free(dir);
        }
    }
    char *copy = g_strdup(run->output ? run->output : "");
    if (len_out) *len_out = strlen(copy);
    return copy;
}
