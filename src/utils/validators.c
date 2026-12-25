#include "sqlhelm.h"
#include <string.h>
#include <ctype.h>

gboolean validators_is_http_url(const char *s) {
    if (!s || !*s) return FALSE;
    ParsedUrl *u = url_parse(s);
    gboolean ok = u && u->scheme && u->host &&
                  (g_ascii_strcasecmp(u->scheme, "http") == 0 || g_ascii_strcasecmp(u->scheme, "https") == 0);
    parsed_url_free(u);
    return ok;
}

gboolean validators_is_hostname(const char *s) {
    if (!s || !*s) return FALSE;
    if (validators_is_ip_literal(s)) return TRUE;
    size_t len = strlen(s);
    if (len > 253) return FALSE;
    if (s[len - 1] == '.') len--;
    if (len == 0) return FALSE;
    size_t label_len = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63) return FALSE;
            label_len = 0;
        } else if (g_ascii_isalnum(c) || c == '-' || c == '_') {
            if (label_len == 0 && c == '-') return FALSE;
            label_len++;
            if (label_len > 63) return FALSE;
        } else {
            return FALSE;
        }
    }
    if (label_len == 0 || label_len > 63) return FALSE;
    if (s[len - 1] == '-') return FALSE;
    return TRUE;
}

const char *validators_guess_type(const char *value) {
    if (!value || !*value) return "empty";
    size_t len = strlen(value);
    char *trimmed = g_strstrip(g_strdup(value));
    const char *type = "string";
    if (*trimmed == '\0') {
        type = "empty";
    } else if (validators_is_number(trimmed, FALSE)) {
        type = "integer";
    } else if (validators_is_number(trimmed, TRUE)) {
        type = "number";
    } else if (strchr(trimmed, '@') && strchr(trimmed, '.') && !strchr(trimmed, ' ') && len < 320) {
        type = "email";
    } else if ((trimmed[0] == '{' && trimmed[len - 1] == '}') || (trimmed[0] == '[' && trimmed[len - 1] == ']')) {
        type = "json";
    } else if (encoding_try_base64_text(trimmed)) {
        type = "base64";
    } else if (len >= 16 && len <= 256) {
        gboolean tokenish = TRUE;
        for (const char *p = trimmed; *p; p++) {
            if (!(g_ascii_isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '+' || *p == '/' || *p == '=')) {
                tokenish = FALSE;
                break;
            }
        }
        if (tokenish) type = "token";
    }
    g_free(trimmed);
    return type;
}

gboolean validators_is_sensitive_name(const char *name) {
    if (!name) return FALSE;
    char *lower = g_ascii_strdown(name, -1);
    static const char *needles[] = {
        "password", "passwd", "pwd", "secret", "token", "auth", "apikey", "api_key",
        "api-key", "session", "sessid", "csrf", "xsrf", "credit", "cvv", "ssn",
        "bearer", "jwt", "cookie", NULL
    };
    gboolean sensitive = FALSE;
    for (int i = 0; needles[i]; i++) {
        if (strstr(lower, needles[i])) {
            sensitive = TRUE;
            break;
        }
    }
    if (!sensitive) {
        if (g_strcmp0(lower, "pass") == 0 || g_str_has_suffix(lower, "_key") || g_str_has_suffix(lower, "-key") ||
            g_str_has_suffix(lower, "secret")) {
            sensitive = TRUE;
        }
    }
    g_free(lower);
    return sensitive;
}

char *validators_mask_value(const char *name, const char *value) {
    if (!value) return g_strdup("");
    if (*value && validators_is_sensitive_name(name)) return g_strdup("\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2");
    return g_strdup(value);
}

gboolean validators_is_ip_literal(const char *host) {
    if (!host || !*host) return FALSE;
    char *copy = g_strdup(host);
    size_t len = strlen(copy);
    if (len >= 2 && copy[0] == '[' && copy[len - 1] == ']') {
        memmove(copy, copy + 1, len - 2);
        copy[len - 2] = '\0';
    }
    GInetAddress *addr = g_inet_address_new_from_string(copy);
    gboolean ok = addr != NULL;
    if (addr) g_object_unref(addr);
    g_free(copy);
    return ok;
}

gboolean validators_is_special_ip(const char *ip) {
    if (!ip || !*ip) return TRUE;
    char *copy = g_strdup(ip);
    size_t len = strlen(copy);
    if (len >= 2 && copy[0] == '[' && copy[len - 1] == ']') {
        memmove(copy, copy + 1, len - 2);
        copy[len - 2] = '\0';
    }
    GInetAddress *addr = g_inet_address_new_from_string(copy);
    gboolean special = TRUE;
    if (addr) {
        special = g_inet_address_get_is_link_local(addr) ||
                  g_inet_address_get_is_multicast(addr) ||
                  g_inet_address_get_is_any(addr);
        g_object_unref(addr);
    }
    g_free(copy);
    return special;
}

gboolean validators_is_number(const char *s, gboolean allow_decimal) {
    if (!s || !*s) return FALSE;
    const char *p = s;
    if (*p == '+' || *p == '-') p++;
    gboolean digit = FALSE;
    gboolean dot = FALSE;
    for (; *p; p++) {
        if (g_ascii_isdigit(*p)) {
            digit = TRUE;
        } else if (allow_decimal && *p == '.' && !dot) {
            dot = TRUE;
        } else if (allow_decimal && (*p == 'e' || *p == 'E') && digit) {
            p++;
            if (*p == '+' || *p == '-') p++;
            if (!g_ascii_isdigit(*p)) return FALSE;
            while (g_ascii_isdigit(*p)) p++;
            return *p == '\0';
        } else {
            return FALSE;
        }
    }
    return digit;
}

char *validators_mask_secret_text(const char *text) {
    if (!text || !*text) return g_strdup("");
    const char *colon = strchr(text, ':');
    if (colon) {
        return g_strdup_printf("%.*s:********", (int)(colon - text), text);
    }
    return g_strdup("********");
}
