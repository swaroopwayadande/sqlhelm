#include "sqlhelm.h"
#include <stdarg.h>
#include <string.h>

void sqlhelm_log(const char *level, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    GDateTime *dt = g_date_time_new_from_unix_local(now);
    char *ts = dt ? g_date_time_format(dt, "%H:%M:%S") : g_strdup("--:--:--");
    g_printerr("[%s] [%s] %s\n", ts, level ? level : "INFO", msg);
    if (dt) g_date_time_unref(dt);
    g_free(ts);
    g_free(msg);
}

char *strip_ansi(const char *input) {
    if (!input) return g_strdup("");
    GString *out = g_string_sized_new(strlen(input));
    for (size_t i = 0; input[i]; i++) {
        unsigned char c = (unsigned char)input[i];
        if (c == 0x1B) {
            if (input[i + 1] == '[') {
                i += 2;
                while (input[i] && !(input[i] >= '@' && input[i] <= '~')) i++;
                /* loop increment skips the final byte */
            } else if (input[i + 1] == ']') {
                i += 2;
                while (input[i] && input[i] != '\a') {
                    if (input[i] == 0x1B && input[i + 1] == '\\') {
                        i++;
                        break;
                    }
                    i++;
                }
            } else if (input[i + 1] == '(' || input[i + 1] == ')' || input[i + 1] == '#') {
                i += 2;
            } else if (input[i + 1]) {
                i++;
            }
            continue;
        }
        if (c == '\r') {
            if (input[i + 1] == '\n') continue;
            continue;
        }
        if (c == '\b') continue;
        g_string_append_c(out, (char)c);
    }
    return g_string_free(out, FALSE);
}
