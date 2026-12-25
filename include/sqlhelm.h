/*
 * SQLHelm - a GTK3 graphical wrapper for the official sqlmap CLI.
 * Pure C11. Linux and Windows.
 */
#ifndef SQLHELM_H
#define SQLHELM_H

#include <gtk/gtk.h>
#include <gio/gio.h>
#include <glib.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <curl/curl.h>
#include <libxml/parser.h>
#include <libxml/HTMLparser.h>
#include <libxml/tree.h>
#include <libxml/entities.h>
#include <libxml/uri.h>
#include <libxml/xmlsave.h>

#ifdef G_OS_WIN32
#include <windows.h>
#include <direct.h>
#else
#include <unistd.h>
#include <signal.h>
#include <limits.h>
#endif

G_BEGIN_DECLS

#define SQLHELM_APP_ID "org.sqlhelm.app"
#define SQLHELM_VERSION "1.0.0"
#define SQLHELM_APP_NAME "SQLHelm"
#define SQLHELM_MAX_REDIRECTS 5
#define SQLHELM_MAX_FETCH_BYTES (4 * 1024 * 1024)

/* ------------------------------------------------------------------------- */
/* Core enums and forward declarations                                       */
/* ------------------------------------------------------------------------- */

typedef struct _AppState AppState;
typedef struct _AppConfig AppConfig;
typedef struct _ScopeManager ScopeManager;
typedef struct _Project Project;
typedef struct _Target Target;
typedef struct _DiscoveredParam DiscoveredParam;
typedef struct _ParsedUrl ParsedUrl;
typedef struct _QueryParam QueryParam;
typedef struct _HttpRequest HttpRequest;
typedef struct _HttpHeader HttpHeader;
typedef struct _FormField FormField;
typedef struct _FormInfo FormInfo;
typedef struct _FetchResult FetchResult;
typedef struct _FlagDef FlagDef;
typedef struct _FlagValue FlagValue;
typedef struct _FlagStore FlagStore;
typedef struct _ScanPlan ScanPlan;
typedef struct _ScanRun ScanRun;
typedef struct _ScanResult ScanResult;
typedef struct _InjectionFinding InjectionFinding;
typedef struct _EvidenceItem EvidenceItem;
typedef struct _TableRef TableRef;
typedef struct _ColumnRef ColumnRef;
typedef struct _Preset Preset;
typedef struct _TamperScript TamperScript;
typedef struct _SqlmapInfo SqlmapInfo;
typedef struct _ProcessManager ProcessManager;

typedef enum {
    PAGE_DASHBOARD = 0,
    PAGE_TARGETS,
    PAGE_ANALYZER,
    PAGE_FORMS,
    PAGE_PARAMETERS,
    PAGE_SCAN_CONFIG,
    PAGE_TAMPER,
    PAGE_EXECUTION,
    PAGE_RESULTS,
    PAGE_REPORTS,
    PAGE_HISTORY,
    PAGE_SETTINGS,
    PAGE_COUNT
} AppPage;

typedef enum {
    APP_EVENT_CONFIG = 0, /* flag store changed */
    APP_EVENT_DATA,       /* targets, projects, scope, params, forms, scans changed */
    APP_EVENT_COUNT
} AppEvent;

typedef void (*AppListener)(AppState *app, gpointer user_data);

/* ------------------------------------------------------------------------- */
/* Utilities                                                                 */
/* ------------------------------------------------------------------------- */

/* logger.c */
void sqlhelm_log(const char *level, const char *fmt, ...) G_GNUC_PRINTF(2, 3);
char *strip_ansi(const char *input);

/* file_utils.c */
gboolean file_exists(const char *path);
gboolean dir_ensure(const char *path, GError **error);
gboolean file_write_all(const char *path, const char *data, gsize len, GError **error);
char *file_read_all(const char *path, gsize *len_out, GError **error);
char *path_join(const char *a, const char *b);
char *path_expand_user(const char *path);
char *path_dirname_dup(const char *path);
char *format_timestamp_iso(gint64 unix_seconds);
char *format_duration(guint64 ms);
guint64 monotonic_ms(void);
gint64 realtime_now(void);
char *sqlhelm_default_data_dir(void);
char *sqlhelm_resource_path(const char *relative);

/* encoding.c */
char *encoding_url_decode(const char *input, gboolean plus_as_space, gboolean *changed);
char *encoding_url_encode(const char *input, gboolean space_as_plus);
char *encoding_html_decode(const char *input);
char *encoding_base64_encode(const char *input, gsize len);
guchar *encoding_base64_decode(const char *input, gsize *out_len, GError **error);
char *encoding_hex_encode(const guchar *data, gsize len, gboolean spaced);
guchar *encoding_hex_decode(const char *input, gsize *out_len, GError **error);
char *encoding_nested_url_decode(const char *input, int max_depth, int *depth_used, gboolean *changed);
char *encoding_try_base64_text(const char *value);

/* validators.c */
gboolean validators_is_http_url(const char *s);
gboolean validators_is_hostname(const char *s);
const char *validators_guess_type(const char *value);
gboolean validators_is_sensitive_name(const char *name);
char *validators_mask_value(const char *name, const char *value);
gboolean validators_is_ip_literal(const char *host);
gboolean validators_is_special_ip(const char *ip);
gboolean validators_is_number(const char *s, gboolean allow_decimal);
char *validators_mask_secret_text(const char *text);

/* ------------------------------------------------------------------------- */
/* URL parser                                                                */
/* ------------------------------------------------------------------------- */

struct _QueryParam {
    char *name_raw;
    char *value_raw;
    char *name_decoded;
    char *value_decoded;
    char *value_nested_decoded;   /* non-NULL only when nested decoding changed the value */
    char *value_base64_decoded;   /* non-NULL when value looks like printable base64 text */
    gboolean has_equals;
    gboolean is_empty;
    gboolean is_duplicate;
    gboolean name_changed;
    gboolean value_changed;
    int nested_depth;
};

struct _ParsedUrl {
    char *original;
    char *scheme;
    char *userinfo;
    char *host;
    char *port;
    char *path;
    char *query;
    char *fragment;
    gboolean has_authority;
    char *decoded_path;
    char *decoded_query;
    char *decoded_fragment;
    char *decoded_nested_url;
    GPtrArray *params; /* QueryParam* */
};

ParsedUrl *url_parse(const char *url);
ParsedUrl *url_parse_with_depth(const char *url, int max_depth);
void parsed_url_free(ParsedUrl *url);
gboolean url_parse_query(const char *query, int max_depth, GPtrArray **params_out, GError **error);
void url_query_params_free(GPtrArray *params);
char *parsed_url_build(const ParsedUrl *url, gboolean encoded);
char *parsed_url_decoded_string(const ParsedUrl *url);
char *url_resolve_reference(const char *base, const char *ref);
gboolean url_validate_http(const char *url, char **scheme_out, char **host_out, int *port_out, GError **error);
char *url_normalize_host_entry(const char *entry);

/* ------------------------------------------------------------------------- */
/* HTTP request parser                                                       */
/* ------------------------------------------------------------------------- */

struct _HttpHeader {
    char *name;
    char *value;
};

struct _HttpRequest {
    char *raw;
    char *method;
    char *target;
    char *version;
    char *host;
    GPtrArray *headers; /* HttpHeader* */
    char *body;
    char *absolute_url;
    ParsedUrl *url;
    gboolean is_request;
};

HttpRequest *request_parse(const char *raw, GError **error);
HttpRequest *request_from_url(const char *url);
void http_request_free(HttpRequest *req);
char *request_rebuild(const HttpRequest *req);
const char *http_request_header(const HttpRequest *req, const char *name);
void http_request_set_header(HttpRequest *req, const char *name, const char *value);
void http_request_remove_header(HttpRequest *req, const char *name);
gboolean request_is_probably_raw(const char *text);

/* ------------------------------------------------------------------------- */
/* Discovered parameters                                                     */
/* ------------------------------------------------------------------------- */

struct _DiscoveredParam {
    char *name;
    char *value;
    char *location;  /* GET, POST, Cookie, Header, URI */
    char *data_type; /* string, integer, token, email, base64, unknown */
    char *source;
    gboolean selected;
    gboolean custom;
};

DiscoveredParam *discovered_param_new(const char *name, const char *value, const char *location,
                                      const char *source, gboolean selected, gboolean custom);
DiscoveredParam *discovered_param_copy(const DiscoveredParam *p);
void discovered_param_free(DiscoveredParam *p);
gboolean request_extract_parameters(HttpRequest *req, GPtrArray *out, GError **error);
gboolean request_extract_form_body_params(const char *body, GPtrArray *out, const char *source);
char *params_preview_request(const HttpRequest *base, const char *target_url, GPtrArray *params);

/* ------------------------------------------------------------------------- */
/* HTML forms and HTTP client                                                */
/* ------------------------------------------------------------------------- */

struct _FormField {
    char *name;
    char *type;
    char *value;
    char *tag;
    gboolean checked;
    gboolean disabled;
    gboolean required;
    gboolean eligible;
    gboolean selected;
    GPtrArray *options; /* char* for select options */
};

struct _FormInfo {
    char *action;
    char *action_resolved;
    char *method;
    char *id;
    char *name;
    GPtrArray *fields; /* FormField* */
};

GPtrArray *html_parse_forms(const char *html, const char *base_url, GError **error);
void form_info_free(FormInfo *form);
void form_infos_free(GPtrArray *forms);
char *html_resolve_form_action(const char *base_url, const char *action);

struct _FetchResult {
    gboolean success;
    long status_code;
    char *body;
    gsize body_len;
    char *final_url;
    char *request_headers;
    char *response_headers;
    char *error;
};

typedef void (*FetchCallback)(FetchResult *result, gpointer user_data);

void fetch_result_free(FetchResult *result);
gboolean http_fetch_scoped_sync(const ScopeManager *scope, const char *url, FetchResult **out, GError **error);
void http_fetch_scoped_async(const ScopeManager *scope, const char *url, FetchCallback callback, gpointer user_data);
gboolean http_fetch_latest_sqlmap_tag(char **tag_out, char **html_url_out, GError **error);

/* ------------------------------------------------------------------------- */
/* Scope manager                                                             */
/* ------------------------------------------------------------------------- */

struct _ScopeManager {
    GPtrArray *hosts; /* normalized char* patterns */
};

ScopeManager *scope_manager_new(void);
ScopeManager *scope_manager_copy(const ScopeManager *scope);
void scope_manager_free(ScopeManager *scope);
gboolean scope_manager_add_host(ScopeManager *scope, const char *entry, GError **error);
gboolean scope_manager_remove_host(ScopeManager *scope, const char *entry);
gboolean scope_manager_host_allowed(const ScopeManager *scope, const char *host);
gboolean scope_validate_url(const ScopeManager *scope, const char *url, GError **error);
gboolean scope_guard_url(const ScopeManager *scope, const char *url, GError **error);
char *scope_extract_host(const char *url);

/* ------------------------------------------------------------------------- */
/* Flag registry and store                                                   */
/* ------------------------------------------------------------------------- */

typedef enum {
    FLAG_CAT_TARGET = 0,
    FLAG_CAT_REQUEST,
    FLAG_CAT_OPTIMIZATION,
    FLAG_CAT_INJECTION,
    FLAG_CAT_DETECTION,
    FLAG_CAT_ENUMERATION,
    FLAG_CAT_GENERAL,
    FLAG_CAT_MISC,
    FLAG_CAT_FILE_OS,
    FLAG_CAT_COUNT
} FlagCategory;

typedef enum {
    FLAG_BOOL = 0,
    FLAG_INT,
    FLAG_STRING,
    FLAG_ENUM,
    FLAG_MULTI_ENUM,
    FLAG_MULTI_TEXT,
    FLAG_FILE,
    FLAG_DIR,
    FLAG_SECRET
} FlagType;

struct _FlagDef {
    const char *id;
    const char *short_opt;
    const char *long_opt;
    const char *value_name;
    const char *description;
    const char *tooltip;
    FlagCategory category;
    FlagType type;
    const char *default_value;
    const char *allowed; /* comma separated */
    gboolean takes_arg;
    gboolean is_bool;
    gboolean dangerous;
    gboolean prefer_short;
    gboolean repeatable;
    gboolean allow_custom;
    int int_min;
    int int_max;
    const char *requires;  /* comma separated flag ids */
    const char *conflicts; /* comma separated flag ids */
};

struct _FlagValue {
    const FlagDef *def;
    gboolean enabled;
    char *value;
};

struct _FlagStore {
    GPtrArray *values; /* FlagValue* */
    gboolean loading;
};

const FlagDef *flag_registry(gsize *count);
const FlagDef *flag_find_by_id(const char *id);
const FlagDef *flag_find_by_opt(const char *opt);
const char *flag_category_name(FlagCategory category);
const char *flag_category_key(FlagCategory category);
const char *flag_type_name(FlagType type);
const char *flag_primary_opt(const FlagDef *def);

FlagStore *flag_store_new(void);
void flag_store_free(FlagStore *store);
FlagValue *flag_value_get(FlagStore *store, const char *id);
gboolean flag_is_enabled(const FlagStore *store, const char *id);
const char *flag_get_value(const FlagStore *store, const char *id);
gboolean flag_set_bool(FlagStore *store, const char *id, gboolean enabled);
gboolean flag_set_value(FlagStore *store, const char *id, const char *value);
gboolean flag_disable(FlagStore *store, const char *id);
void flag_store_reset_defaults(FlagStore *store);
void flag_store_clear_all(FlagStore *store);
JsonNode *flag_store_to_json(const FlagStore *store);
gboolean flag_store_from_json(FlagStore *store, JsonNode *node, GError **error);
char *flag_store_serialize(const FlagStore *store);
gboolean flag_store_deserialize(FlagStore *store, const char *json, GError **error);
GPtrArray *flag_store_dangerous_enabled(const FlagStore *store); /* const FlagDef* */
GPtrArray *flag_store_snapshot_enabled(const FlagStore *store);  /* FlagDef* owned by registry */

/* ------------------------------------------------------------------------- */
/* Command builder                                                           */
/* ------------------------------------------------------------------------- */

struct _ScanPlan {
    GPtrArray *argv;    /* char*, including executable prefix, NULL terminated via pdata helper */
    char *display;      /* copy-friendly shell representation */
    GPtrArray *errors;  /* char* */
    GPtrArray *warnings;/* char* */
    char *target_url;   /* primary target for records, may be NULL */
};

ScanPlan *command_plan_build(const FlagStore *store, const ScopeManager *scope, gboolean safe_mode,
                             const GPtrArray *launch_prefix);
void scan_plan_free(ScanPlan *plan);
char *command_quote_arg(const char *arg);
char *command_quote_display(const GPtrArray *argv);
char *command_quote_argv(const char *const *argv);
char *command_argv_display_masked(const GPtrArray *argv);
GPtrArray *command_argv_masked_array(const GPtrArray *argv);
gboolean command_scope_validate_flags(const FlagStore *store, const ScopeManager *scope, GPtrArray *errors, char **target_out);

/* ------------------------------------------------------------------------- */
/* SQLMap detection, tamper scripts                                          */
/* ------------------------------------------------------------------------- */

struct _SqlmapInfo {
    gboolean installed;
    char *configured_path;
    char *executable_path;
    char *version;
    char *tamper_dir;
    char *python_version;
    GPtrArray *launch_prefix; /* char* */
    char *error;
};

SqlmapInfo *sqlmap_info_detect(const char *configured_path);
void sqlmap_info_free(SqlmapInfo *info);
gboolean sqlmap_version_is_older(const char *installed, const char *latest);

struct _TamperScript {
    char *name;
    char *description;
    char *path;
};

GPtrArray *tamper_manager_scan(const SqlmapInfo *info, GError **error);
void tamper_scripts_free(GPtrArray *scripts);
gboolean tamper_manager_exists(const GPtrArray *scripts, const char *name);
gboolean tamper_name_is_known_prefix_dbms(const char *name, char **dbms_out);

/* ------------------------------------------------------------------------- */
/* Scan records, results parsing, history                                    */
/* ------------------------------------------------------------------------- */

struct _InjectionFinding {
    char *parameter;
    char *location;
    char *technique;
    char *title;
    char *payload;
    gboolean confirmed;
    char *evidence;
};

struct _EvidenceItem {
    char *label;
    char *content;
};

struct _TableRef {
    char *database;
    char *table;
};

struct _ColumnRef {
    char *database;
    char *table;
    char *column;
    char *type;
};

struct _ScanResult {
    char *target_url;
    char *dbms;
    char *web_server;
    char *current_db;
    char *current_user;
    char *banner;
    char *output_dir;
    char *risk_level;
    int http_requests;
    GPtrArray *findings;   /* InjectionFinding* (confirmed and potential) */
    GPtrArray *info_lines; /* char* */
    GPtrArray *failures;   /* char* */
    GPtrArray *databases;  /* char* */
    GPtrArray *tables;     /* TableRef* */
    GPtrArray *columns;    /* ColumnRef* */
    GPtrArray *evidence;   /* EvidenceItem* */
};

struct _ScanRun {
    char *id;
    char *project_id;
    char *target_url;
    char *display_command;
    GPtrArray *argv;          /* char* */
    JsonNode *config_node;    /* snapshot of flag store at scan start */
    gint64 started_at;
    gint64 ended_at;
    guint64 duration_ms;
    char *status;             /* running, finished, failed, cancelled */
    int exit_code;
    gboolean exit_code_valid;
    char *output;             /* combined stdout + stderr */
    char *stderr_text;
    char *output_dir;
    char *scope_statement;
    char *error_message;
    ScanResult *result;
};

ScanResult *results_parse(const char *output, const char *configured_output_dir);
void scan_result_free(ScanResult *result);
void injection_finding_free(InjectionFinding *finding);
void evidence_item_free(EvidenceItem *item);
ScanRun *scan_run_new(const ScanPlan *plan, const FlagStore *flags, const char *project_id,
                      const char *scope_statement);
void scan_run_free(ScanRun *run);
gboolean scan_run_save(ScanRun *run, const char *data_dir, GError **error);
GPtrArray *scan_history_load(const char *data_dir);
gboolean scan_history_delete(const char *data_dir, ScanRun *run, gboolean delete_files, GError **error);
char *scan_run_load_output(const ScanRun *run, const char *data_dir, gsize *len_out);
char *scan_run_dir(const char *data_dir, const char *scan_id);
char *results_risk_level(const ScanResult *result);
char *results_remediation_text(const ScanResult *result, gboolean html);

/* ------------------------------------------------------------------------- */
/* Process manager (GSubprocess, async I/O)                                  */
/* ------------------------------------------------------------------------- */

typedef void (*ScanOutputFunc)(ScanRun *run, const char *chunk, gboolean is_stderr, gpointer user_data);
typedef void (*ScanFinishedFunc)(ScanRun *run, gpointer user_data);

ProcessManager *process_manager_start(ScanRun *run, ScanOutputFunc output_cb, ScanFinishedFunc finished_cb,
                                      gpointer user_data, GError **error);
gboolean process_manager_cancel(ProcessManager *pm);
gboolean process_manager_is_running(ProcessManager *pm);
void process_manager_free(ProcessManager *pm);
void process_manager_set_output_dir(ProcessManager *pm, const char *output_dir);

/* ------------------------------------------------------------------------- */
/* Configuration, projects, presets                                          */
/* ------------------------------------------------------------------------- */

struct _AppConfig {
    char *data_dir;
    char *sqlmap_path;
    gboolean safe_mode;
    int decode_depth;
    gboolean desktop_notifications;
    ScopeManager *scope;
};

struct _Target {
    char *id;
    char *project_id;
    char *url;
    char *method;
    char *post_data;
    char *headers;
    char *cookies;
    char *description;
    char *notes;
    gboolean authorized;
    gint64 created_at;
};

struct _Project {
    char *id;
    char *name;
    char *description;
    char *scope_statement;
    gboolean authorization_declared;
    GPtrArray *targets;      /* Target* */
    GPtrArray *saved_params; /* DiscoveredParam* */
    gint64 created_at;
};

struct _Preset {
    char *name;
    char *description;
    JsonNode *flags;
    gint64 created_at;
};

Target *target_new(const char *project_id, const char *url);
Target *target_copy(const Target *t);
void target_free(Target *t);
Project *project_new(const char *name, const char *description, const char *scope_statement);
void project_free(Project *p);
Preset *preset_new(const char *name, const char *description, const FlagStore *flags);
Preset *preset_copy(const Preset *p);
void preset_free(Preset *p);
JsonNode *project_to_json(const Project *project);
Project *project_from_json(JsonNode *node, GError **error);
JsonNode *target_to_json(const Target *target);
Target *target_from_json(JsonNode *node, const char *project_id, GError **error);

gboolean config_load_settings(const char *data_dir, AppConfig *config, GError **error);
gboolean config_save_settings(const AppConfig *config, GError **error);
gboolean config_load_projects(const char *data_dir, GPtrArray **projects_out, char **current_id_out, GError **error);
gboolean config_save_projects(const char *data_dir, GPtrArray *projects, const char *current_id, GError **error);
gboolean config_load_presets(const char *data_dir, GPtrArray **presets_out, GError **error);
gboolean config_save_presets(const char *data_dir, GPtrArray *presets, GError **error);
gboolean config_export_project(const char *path, const Project *project, GError **error);
Project *config_import_project(const char *path, GError **error);
char *config_export_project_string(const Project *project);

/* ------------------------------------------------------------------------- */
/* Report generator                                                          */
/* ------------------------------------------------------------------------- */

typedef enum {
    REPORT_HTML = 0,
    REPORT_TXT,
    REPORT_JSON,
    REPORT_CSV
} ReportFormat;

typedef struct {
    gboolean include_raw_output;
    gboolean include_evidence;
    gboolean include_remediation;
    gboolean include_configuration;
} ReportOptions;

char *report_generate(const ScanRun *scan, const Project *project, ReportFormat format, const ReportOptions *options);
const char *report_format_name(ReportFormat format);
const char *report_format_extension(ReportFormat format);
void report_options_default(ReportOptions *options);

/* ------------------------------------------------------------------------- */
/* Application state and UI                                                  */
/* ------------------------------------------------------------------------- */

struct _AppState {
    GtkApplication *gapp;
    GtkWidget *window;
    GtkWidget *stack;
    GtkWidget *sidebar_list;
    GtkWidget *topbar_subtitle;
    GtkWidget *topbar_title;
    GtkWidget *topbar_scope_badge;
    GtkWidget *status_sqlmap;
    GtkWidget *status_scope;
    GtkWidget *status_project;
    GtkWidget *status_safe;
    GtkWidget *notify_revealer;
    GtkWidget *notify_label;
    guint notify_timeout;
    GtkWidget *pages[PAGE_COUNT];

    AppConfig *config;
    GPtrArray *projects; /* Project* */
    char *current_project_id;
    GPtrArray *presets;  /* Preset* */
    FlagStore *flags;
    SqlmapInfo *sqlmap;
    GPtrArray *params;   /* DiscoveredParam* */
    GPtrArray *forms;    /* FormInfo* */
    GPtrArray *tampers;  /* TamperScript* */
    GPtrArray *scans;    /* ScanRun*, newest first */
    ScanRun *active_run;
    ProcessManager *pm;
    char *results_scan_id;
    char *report_scan_id;
    HttpRequest *analyzer_base_request;
    char *analyzer_original;
    int current_page;
    GPtrArray *listeners[APP_EVENT_COUNT]; /* AppListenerEntry* */
    gboolean loading;
};

AppState *app_state_new(GtkApplication *gapp);
void app_state_free(AppState *app);
gboolean app_state_load(AppState *app);
gboolean app_state_save_settings(AppState *app);
gboolean app_state_save_projects(AppState *app);
gboolean app_state_save_presets(AppState *app);
void app_on(AppState *app, AppEvent event, AppListener listener, gpointer user_data);
void app_emit(AppState *app, AppEvent event);
void app_navigate(AppState *app, AppPage page);
void app_notify(AppState *app, const char *kind, const char *fmt, ...) G_GNUC_PRINTF(3, 4);
void app_refresh_chrome(AppState *app);
void app_detect_sqlmap(AppState *app, const char *configured_path, gboolean persist);
Project *app_current_project(AppState *app);
Project *app_find_project(AppState *app, const char *id);
Target *app_find_target(AppState *app, const char *id);
void app_set_current_project(AppState *app, const char *id);
Project *app_create_project(AppState *app, const char *name, const char *description, const char *scope);
void app_delete_project(AppState *app, const char *id);
gboolean app_add_target(AppState *app, Project *project, Target *target, GError **error);
gboolean app_remove_target(AppState *app, const char *target_id);
void app_params_clear(AppState *app);
void app_params_replace(AppState *app, GPtrArray *new_params);
void app_params_add(AppState *app, DiscoveredParam *param);
void app_forms_replace(AppState *app, GPtrArray *forms);
void app_add_scan(AppState *app, ScanRun *run);
ScanRun *app_find_scan(AppState *app, const char *id);
void app_remove_scan(AppState *app, const char *id, gboolean delete_files);
void app_load_target_into_flags(AppState *app, Target *target);
gboolean app_target_url_in_scope(AppState *app, const char *url, GError **error);
gboolean app_authorize_url_host(AppState *app, const char *url, GError **error);

/* Application / main */
int sqlhelm_application_run(int argc, char **argv);

/* UI widgets helpers */
GtkWidget *ui_page_header(const char *title, const char *subtitle);
GtkWidget *ui_card(const char *title, GtkWidget *content);
GtkWidget *ui_label(const char *text, const char *css_class);
GtkWidget *ui_muted(const char *text);
GtkWidget *ui_title(const char *text);
GtkWidget *ui_section_title(const char *text);
GtkWidget *ui_button(const char *label, const char *icon_name);
GtkWidget *ui_primary_button(const char *label, const char *icon_name);
GtkWidget *ui_danger_button(const char *label, const char *icon_name);
GtkWidget *ui_scrolled(GtkWidget *child, GtkPolicyType hpolicy, GtkPolicyType vpolicy);
GtkWidget *ui_entry(const char *placeholder, const char *text);
GtkWidget *ui_text_view(gboolean editable, gboolean monospace);
char *ui_text_view_get_text(GtkWidget *text_view);
void ui_text_view_set_text(GtkWidget *text_view, const char *text);
void ui_text_view_append(GtkWidget *text_view, const char *text);
GtkWidget *ui_hbox(int spacing);
GtkWidget *ui_vbox(int spacing);
GtkWidget *ui_badge(const char *text, const char *kind);
void ui_badge_set(GtkWidget *badge, const char *text, const char *kind);
void ui_clear_container(GtkWidget *container);
void ui_add_class(GtkWidget *widget, const char *css_class);
void ui_set_margins(GtkWidget *widget, int top, int right, int bottom, int left);
void ui_copy_text(GtkWidget *parent, const char *text);
void ui_message(GtkWidget *parent, GtkMessageType type, const char *title, const char *secondary);
gboolean ui_confirm(GtkWidget *parent, const char *title, const char *message, const char *accept_label, gboolean destructive);
char *ui_choose_open_file(GtkWidget *parent, const char *title, const char *filter_name, const char *const *patterns);
char *ui_choose_save_file(GtkWidget *parent, const char *title, const char *suggested_name, const char *filter_name, const char *const *patterns);
GtkWidget *ui_notebook(void);
Project *ui_project_dialog(GtkWindow *parent, Project *existing);
void ui_notebook_append(GtkWidget *notebook, GtkWidget *page, const char *title);
GtkWidget *ui_tree_scrolled(GtkWidget *tree);
void ui_apply_syntax_highlight(GtkTextBuffer *buffer);

/* UI pages */
void main_window_build(AppState *app);
GtkWidget *dashboard_page_new(AppState *app);
GtkWidget *target_manager_page_new(AppState *app);
GtkWidget *request_analyzer_page_new(AppState *app);
GtkWidget *form_discovery_page_new(AppState *app);
GtkWidget *parameter_discovery_page_new(AppState *app);
GtkWidget *scan_config_page_new(AppState *app);
GtkWidget *tamper_manager_page_new(AppState *app);
GtkWidget *execution_view_page_new(AppState *app);
GtkWidget *results_view_page_new(AppState *app);
GtkWidget *reports_page_new(AppState *app);
GtkWidget *history_page_new(AppState *app);
GtkWidget *settings_page_new(AppState *app);

/* Cross-page actions */
void request_analyzer_load_text(AppState *app, const char *text);
void execution_view_confirm_and_start(AppState *app);
void reports_select_scan(AppState *app, const char *scan_id);
void results_select_scan(AppState *app, const char *scan_id);
GtkWidget *encoding_toolkit_dialog_new(GtkWindow *parent);
void request_analyzer_show_diff(GtkWindow *parent, const char *original, const char *modified);

G_END_DECLS

#endif /* SQLHELM_H */
