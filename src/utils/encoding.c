#include "sqlhelm.h"
#include <string.h>
#include <ctype.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

char *encoding_url_decode(const char *input, gboolean plus_as_space, gboolean *changed) {
    if (!input) return g_strdup("");
    GString *out = g_string_sized_new(strlen(input) + 1);
    gboolean did_change = FALSE;
    for (size_t i = 0; input[i]; i++) {
        if (input[i] == '%' && input[i + 1] && input[i + 2]) {
            int hi = hex_val(input[i + 1]);
            int lo = hex_val(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                g_string_append_c(out, (char)((hi << 4) | lo));
                i += 2;
                did_change = TRUE;
                continue;
            }
        }
        if (plus_as_space && input[i] == '+') {
            g_string_append_c(out, ' ');
            did_change = TRUE;
        } else {
            g_string_append_c(out, input[i]);
        }
    }
    if (changed) *changed = did_change;
    return g_string_free(out, FALSE);
}

char *encoding_url_encode(const char *input, gboolean space_as_plus) {
    if (!input) return g_strdup("");
    static const char hex[] = "0123456789ABCDEF";
    GString *out = g_string_sized_new(strlen(input) * 2 + 1);
    for (const unsigned char *p = (const unsigned char *)input; *p; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            g_string_append_c(out, (char)c);
        } else if (c == ' ' && space_as_plus) {
            g_string_append_c(out, '+');
        } else {
            g_string_append_c(out, '%');
            g_string_append_c(out, hex[c >> 4]);
            g_string_append_c(out, hex[c & 0x0F]);
        }
    }
    return g_string_free(out, FALSE);
}

static void append_codepoint(GString *out, gunichar cp) {
    if (cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        g_string_append_unichar(out, 0xFFFD);
        return;
    }
    char buf[8];
    int n = g_unichar_to_utf8(cp, buf);
    g_string_append_len(out, buf, n);
}

static const struct {
    const char *name;
    gunichar cp;
} html_named[] = {
    {"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"quot", '"'}, {"apos", '\''},
    {"nbsp", 0x00A0}, {"copy", 0x00A9}, {"reg", 0x00AE}, {"trade", 0x2122},
    {"hellip", 0x2026}, {"mdash", 0x2014}, {"ndash", 0x2013},
    {"lsquo", 0x2018}, {"rsquo", 0x2019}, {"ldquo", 0x201C}, {"rdquo", 0x201D},
    {"laquo", 0x00AB}, {"raquo", 0x00BB}, {"euro", 0x20AC}, {"pound", 0x00A3},
    {"yen", 0x00A5}, {"cent", 0x00A2}, {"sect", 0x00A7}, {"middot", 0x00B7},
    {"times", 0x00D7}, {"divide", 0x00F7}, {"plusmn", 0x00B1}, {"deg", 0x00B0},
    {"bull", 0x2022}, {"larr", 0x2190}, {"rarr", 0x2192}, {"uarr", 0x2191},
    {"darr", 0x2193}, {"harr", 0x2194}, {"le", 0x2264}, {"ge", 0x2265},
    {"ne", 0x2260}, {"infin", 0x221E}, {"frac12", 0x00BD}, {"frac14", 0x00BC},
    {"frac34", 0x00BE}, {"sup2", 0x00B2}, {"sup3", 0x00B3},
    {"Agrave", 0x00C0}, {"Aacute", 0x00C1}, {"Eacute", 0x00C9}, {"eacute", 0x00E9},
    {"ntilde", 0x00F1}, {"Ntilde", 0x00D1}, {"uuml", 0x00FC}, {"Uuml", 0x00DC},
    {"ouml", 0x00F6}, {"Ouml", 0x00D6}, {"auml", 0x00E4}, {"Auml", 0x00C4},
    {"szlig", 0x00DF}, {"ccedil", 0x00E7}, {"Ccedil", 0x00C7},
};

static gboolean lookup_named_entity(const char *name, gunichar *cp) {
    /* HTML entity names are case-sensitive (&eacute; is é, &Eacute; is É). */
    for (size_t i = 0; i < G_N_ELEMENTS(html_named); i++) {
        if (strcmp(name, html_named[i].name) == 0) {
            *cp = html_named[i].cp;
            return TRUE;
        }
    }
    const htmlEntityDesc *desc = htmlEntityLookup((const xmlChar *)name);
    if (desc && desc->value > 0) {
        *cp = desc->value;
        return TRUE;
    }
    /* Be forgiving for unknown casing as a last resort. */
    for (size_t i = 0; i < G_N_ELEMENTS(html_named); i++) {
        if (g_ascii_strcasecmp(name, html_named[i].name) == 0) {
            *cp = html_named[i].cp;
            return TRUE;
        }
    }
    return FALSE;
}

char *encoding_html_decode(const char *input) {
    if (!input) return g_strdup("");
    GString *out = g_string_sized_new(strlen(input) + 8);
    size_t len = strlen(input);
    for (size_t i = 0; i < len; i++) {
        if (input[i] != '&') {
            g_string_append_c(out, input[i]);
            continue;
        }
        size_t semi = 0;
        for (size_t j = i + 1; j < len && j < i + 40; j++) {
            if (input[j] == ';') {
                semi = j;
                break;
            }
            if (g_ascii_isspace(input[j]) || input[j] == '&' || input[j] == '<') break;
        }
        if (semi == 0) {
            g_string_append_c(out, '&');
            continue;
        }
        char *entity = g_strndup(input + i + 1, semi - i - 1);
        gboolean ok = FALSE;
        if (entity[0] == '#') {
            char *end = NULL;
            guint64 value = 0;
            if (entity[1] == 'x' || entity[1] == 'X') {
                if (entity[2]) {
                    value = g_ascii_strtoull(entity + 2, &end, 16);
                    ok = (end && *end == '\0');
                }
            } else if (entity[1]) {
                value = g_ascii_strtoull(entity + 1, &end, 10);
                ok = (end && *end == '\0');
            }
            if (ok && value <= 0x10FFFF) {
                append_codepoint(out, (gunichar)value);
            } else {
                ok = FALSE;
            }
        } else {
            gunichar cp = 0;
            if (lookup_named_entity(entity, &cp)) {
                append_codepoint(out, cp);
                ok = TRUE;
            }
        }
        if (ok) {
            i = semi;
        } else {
            g_string_append_c(out, '&');
        }
        g_free(entity);
    }
    return g_string_free(out, FALSE);
}

char *encoding_base64_encode(const char *input, gsize len) {
    if (!input) return g_strdup("");
    return g_base64_encode((const guchar *)input, len);
}

guchar *encoding_base64_decode(const char *input, gsize *out_len, GError **error) {
    if (out_len) *out_len = 0;
    if (!input) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty Base64 input");
        return NULL;
    }
    GString *clean = g_string_new(NULL);
    for (const char *p = input; *p; p++) {
        if (g_ascii_isspace(*p)) continue;
        if (*p == '-') g_string_append_c(clean, '+');
        else if (*p == '_') g_string_append_c(clean, '/');
        else if (g_ascii_isalnum(*p) || *p == '+' || *p == '/' || *p == '=') g_string_append_c(clean, *p);
        else {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                        "Invalid Base64 character '%c'", *p);
            g_string_free(clean, TRUE);
            return NULL;
        }
    }
    /* Remove existing padding and re-pad. */
    while (clean->len > 0 && clean->str[clean->len - 1] == '=') {
        g_string_truncate(clean, clean->len - 1);
    }
    if (clean->len == 0) {
        g_string_free(clean, TRUE);
        guchar *empty = g_malloc0(1);
        return empty;
    }
    if (clean->len % 4 == 1) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid Base64 length");
        g_string_free(clean, TRUE);
        return NULL;
    }
    while (clean->len % 4 != 0) g_string_append_c(clean, '=');
    gsize decoded_len = 0;
    guchar *decoded = g_base64_decode(clean->str, &decoded_len);
    g_string_free(clean, TRUE);
    if (!decoded) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Base64 decoding failed");
        return NULL;
    }
    guchar *res = g_realloc(decoded, decoded_len + 1);
    res[decoded_len] = '\0';
    if (out_len) *out_len = decoded_len;
    return res;
}

char *encoding_hex_encode(const guchar *data, gsize len, gboolean spaced) {
    static const char hex[] = "0123456789abcdef";
    GString *out = g_string_sized_new(len * (spaced ? 3 : 2) + 1);
    for (gsize i = 0; i < len; i++) {
        if (spaced && i > 0) g_string_append_c(out, ' ');
        g_string_append_c(out, hex[data[i] >> 4]);
        g_string_append_c(out, hex[data[i] & 0x0F]);
    }
    return g_string_free(out, FALSE);
}

guchar *encoding_hex_decode(const char *input, gsize *out_len, GError **error) {
    if (out_len) *out_len = 0;
    if (!input) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty hex input");
        return NULL;
    }
    GString *clean = g_string_new(NULL);
    const char *p = input;
    while (g_ascii_isspace(*p) || *p == ':' || *p == ',') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    for (; *p; p++) {
        if (g_ascii_isspace(*p) || *p == ':' || *p == ',') continue;
        g_string_append_c(clean, *p);
    }
    if (clean->len == 0 || clean->len % 2 != 0) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Hex input must contain an even number of digits");
        g_string_free(clean, TRUE);
        return NULL;
    }
    gsize n = clean->len / 2;
    guchar *out = g_malloc0(n + 1);
    for (gsize i = 0; i < n; i++) {
        int hi = hex_val(clean->str[i * 2]);
        int lo = hex_val(clean->str[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid hex digit");
            g_free(out);
            g_string_free(clean, TRUE);
            return NULL;
        }
        out[i] = (guchar)((hi << 4) | lo);
    }
    g_string_free(clean, TRUE);
    if (out_len) *out_len = n;
    return out;
}

char *encoding_nested_url_decode(const char *input, int max_depth, int *depth_used, gboolean *changed) {
    if (depth_used) *depth_used = 0;
    if (changed) *changed = FALSE;
    if (!input) return g_strdup("");
    if (max_depth < 0) max_depth = 0;
    char *current = g_strdup(input);
    int depth = 0;
    for (int i = 0; i < max_depth; i++) {
        gboolean did = FALSE;
        char *next = encoding_url_decode(current, TRUE, &did);
        if (!did || g_strcmp0(next, current) == 0) {
            g_free(next);
            break;
        }
        g_free(current);
        current = next;
        depth++;
    }
    if (depth_used) *depth_used = depth;
    if (changed) *changed = depth > 0;
    return current;
}

char *encoding_try_base64_text(const char *value) {
    if (!value) return NULL;
    char *trimmed = g_strstrip(g_strdup(value));
    size_t len = strlen(trimmed);
    char *result = NULL;
    if (len >= 8 && len <= 4096) {
        gboolean valid_chars = TRUE;
        int pad = 0;
        for (size_t i = 0; i < len; i++) {
            char c = trimmed[i];
            if (c == '=') {
                pad++;
                if (i < len - 2) valid_chars = FALSE;
            } else if (!(g_ascii_isalnum(c) || c == '+' || c == '/' || c == '-' || c == '_')) {
                valid_chars = FALSE;
                break;
            }
        }
        size_t effective = len - (size_t)pad;
        if (valid_chars && effective >= 4 && (len % 4 == 0 || pad == 0) && effective % 4 != 1) {
            GError *err = NULL;
            gsize out_len = 0;
            guchar *decoded = encoding_base64_decode(trimmed, &out_len, &err);
            if (decoded && out_len >= 2) {
                gboolean printable = g_utf8_validate((const char *)decoded, (gssize)out_len, NULL);
                if (printable) {
                    for (gsize i = 0; i < out_len && printable; i++) {
                        unsigned char c = decoded[i];
                        if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') printable = FALSE;
                        if (c == 0x7F) printable = FALSE;
                    }
                }
                if (printable) {
                    result = g_strndup((const char *)decoded, out_len);
                }
            }
            g_clear_error(&err);
            g_free(decoded);
        }
    }
    g_free(trimmed);
    return result;
}
