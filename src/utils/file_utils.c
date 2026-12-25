#include "sqlhelm.h"
#include <string.h>
#include <errno.h>

gboolean file_exists(const char *path) {
    return path && *path && g_file_test(path, G_FILE_TEST_EXISTS);
}

gboolean dir_ensure(const char *path, GError **error) {
    if (!path || !*path) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty directory path");
        return FALSE;
    }
    if (g_mkdir_with_parents(path, 0755) != 0) {
        int e = errno;
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(e),
                    "Could not create directory '%s': %s", path, g_strerror(e));
        return FALSE;
    }
    return TRUE;
}

gboolean file_write_all(const char *path, const char *data, gsize len, GError **error) {
    if (!path || !*path) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty file path");
        return FALSE;
    }
    char *dir = g_path_get_dirname(path);
    gboolean ok = dir_ensure(dir, error);
    g_free(dir);
    if (!ok) return FALSE;
    gssize length = (len == G_MAXSIZE) ? -1 : (gssize)len;
    if (!g_file_set_contents(path, data ? data : "", length, error)) {
        return FALSE;
    }
    return TRUE;
}

char *file_read_all(const char *path, gsize *len_out, GError **error) {
    if (len_out) *len_out = 0;
    gchar *contents = NULL;
    gsize length = 0;
    if (!g_file_get_contents(path, &contents, &length, error)) return NULL;
    if (len_out) *len_out = length;
    return contents;
}

char *path_join(const char *a, const char *b) {
    if (!a || !*a) return g_strdup(b ? b : "");
    if (!b || !*b) return g_strdup(a);
    if (g_path_is_absolute(b)) return g_strdup(b);
    return g_build_filename(a, b, NULL);
}

char *path_expand_user(const char *path) {
    if (!path) return g_strdup("");
    char *trimmed = g_strstrip(g_strdup(path));
    char *out;
    if (g_strcmp0(trimmed, "~") == 0) {
        out = g_strdup(g_get_home_dir());
    } else if (g_str_has_prefix(trimmed, "~/") || g_str_has_prefix(trimmed, "~\\")) {
        out = g_build_filename(g_get_home_dir(), trimmed + 2, NULL);
    } else {
        out = g_strdup(trimmed);
    }
    g_free(trimmed);
    return out;
}

char *path_dirname_dup(const char *path) {
    return g_path_get_dirname(path ? path : ".");
}

char *format_timestamp_iso(gint64 unix_seconds) {
    if (unix_seconds <= 0) unix_seconds = realtime_now();
    GDateTime *dt = g_date_time_new_from_unix_local(unix_seconds);
    if (!dt) return g_strdup("");
    char *s = g_date_time_format(dt, "%Y-%m-%d %H:%M:%S");
    g_date_time_unref(dt);
    return s;
}

char *format_duration(guint64 ms) {
    if (ms < 1000) return g_strdup_printf("%" G_GUINT64_FORMAT " ms", ms);
    guint64 total_s = ms / 1000;
    guint64 tenths = (ms % 1000) / 100;
    if (total_s < 60) return g_strdup_printf("%" G_GUINT64_FORMAT ".%" G_GUINT64_FORMAT "s", total_s, tenths);
    guint64 mins = total_s / 60;
    guint64 secs = total_s % 60;
    if (mins < 60) return g_strdup_printf("%" G_GUINT64_FORMAT "m %02" G_GUINT64_FORMAT "s", mins, secs);
    guint64 hours = mins / 60;
    mins %= 60;
    return g_strdup_printf("%" G_GUINT64_FORMAT "h %02" G_GUINT64_FORMAT "m %02" G_GUINT64_FORMAT "s", hours, mins, secs);
}

guint64 monotonic_ms(void) {
    return (guint64)(g_get_monotonic_time() / 1000);
}

gint64 realtime_now(void) {
    return g_get_real_time() / G_USEC_PER_SEC;
}

char *sqlhelm_default_data_dir(void) {
    const char *env = g_getenv("SQLHELM_DATA_DIR");
    if (env && *env) return path_expand_user(env);
    return g_build_filename(g_get_user_data_dir(), "sqlhelm", NULL);
}

char *sqlhelm_resource_path(const char *relative) {
    if (!relative) return NULL;
    const char *env = g_getenv("SQLHELM_RESOURCES");
    GPtrArray *candidates = g_ptr_array_new_with_free_func(g_free);
    if (env && *env) g_ptr_array_add(candidates, g_build_filename(env, relative, NULL));
    char *cwd = g_get_current_dir();
    g_ptr_array_add(candidates, g_build_filename(cwd, "resources", relative, NULL));
    g_ptr_array_add(candidates, g_build_filename(cwd, "..", "resources", relative, NULL));
    char *exe_dir = NULL;
#ifdef G_OS_WIN32
    gchar *install = g_win32_get_package_installation_directory_of_module(NULL);
    if (install) exe_dir = g_strdup(install);
    g_free(install);
#else
    char *exe = g_file_read_link("/proc/self/exe", NULL);
    if (exe) {
        exe_dir = g_path_get_dirname(exe);
        g_free(exe);
    }
#endif
    if (exe_dir) {
        g_ptr_array_add(candidates, g_build_filename(exe_dir, "resources", relative, NULL));
        g_ptr_array_add(candidates, g_build_filename(exe_dir, "..", "resources", relative, NULL));
        g_ptr_array_add(candidates, g_build_filename(exe_dir, "..", "share", "sqlhelm", "resources", relative, NULL));
        g_ptr_array_add(candidates, g_build_filename(exe_dir, "..", "share", "sqlhelm", relative, NULL));
    }
    g_ptr_array_add(candidates, g_build_filename("/usr/share/sqlhelm/resources", relative, NULL));
    g_ptr_array_add(candidates, g_build_filename("/usr/share/sqlhelm", relative, NULL));
    g_ptr_array_add(candidates, g_build_filename("/usr/local/share/sqlhelm/resources", relative, NULL));
    g_ptr_array_add(candidates, g_build_filename("/usr/local/share/sqlhelm", relative, NULL));
    char *found = NULL;
    for (guint i = 0; i < candidates->len; i++) {
        const char *cand = g_ptr_array_index(candidates, i);
        if (g_file_test(cand, G_FILE_TEST_EXISTS)) {
            found = g_strdup(cand);
            break;
        }
    }
    g_ptr_array_free(candidates, TRUE);
    g_free(cwd);
    g_free(exe_dir);
    return found ? found : g_strdup(relative);
}
