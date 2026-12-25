#include "sqlhelm.h"
#include <string.h>

ScopeManager *scope_manager_new(void) {
    ScopeManager *s = g_new0(ScopeManager, 1);
    s->hosts = g_ptr_array_new_with_free_func(g_free);
    return s;
}

ScopeManager *scope_manager_copy(const ScopeManager *scope) {
    ScopeManager *copy = scope_manager_new();
    if (scope && scope->hosts) {
        for (guint i = 0; i < scope->hosts->len; i++) {
            g_ptr_array_add(copy->hosts, g_strdup(g_ptr_array_index(scope->hosts, i)));
        }
    }
    return copy;
}

void scope_manager_free(ScopeManager *scope) {
    if (!scope) return;
    if (scope->hosts) g_ptr_array_free(scope->hosts, TRUE);
    g_free(scope);
}

gboolean scope_manager_add_host(ScopeManager *scope, const char *entry, GError **error) {
    if (!scope) return FALSE;
    char *norm = url_normalize_host_entry(entry);
    if (!norm) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "Invalid host pattern '%s'. Use a hostname, IP address, or wildcard like *.example.com",
                    entry ? entry : "");
        return FALSE;
    }
    for (guint i = 0; i < scope->hosts->len; i++) {
        if (g_strcmp0(g_ptr_array_index(scope->hosts, i), norm) == 0) {
            g_free(norm);
            return TRUE;
        }
    }
    g_ptr_array_add(scope->hosts, norm);
    return TRUE;
}

gboolean scope_manager_remove_host(ScopeManager *scope, const char *entry) {
    if (!scope || !entry) return FALSE;
    char *norm = url_normalize_host_entry(entry);
    if (!norm) norm = g_ascii_strdown(entry, -1);
    gboolean removed = FALSE;
    for (guint i = 0; i < scope->hosts->len; i++) {
        if (g_strcmp0(g_ptr_array_index(scope->hosts, i), norm) == 0) {
            g_ptr_array_remove_index(scope->hosts, i);
            removed = TRUE;
            break;
        }
    }
    g_free(norm);
    return removed;
}

gboolean scope_manager_host_allowed(const ScopeManager *scope, const char *host) {
    if (!scope || !host || !*host) return FALSE;
    char *entry = url_normalize_host_entry(host);
    if (!entry) return FALSE;
    gboolean allowed = FALSE;
    for (guint i = 0; i < scope->hosts->len; i++) {
        const char *pattern = g_ptr_array_index(scope->hosts, i);
        if (g_str_has_prefix(pattern, "*.")) {
            const char *suffix = pattern + 1; /* ".example.com" */
            size_t hl = strlen(entry), sl = strlen(suffix);
            if (hl > sl && g_str_has_suffix(entry, suffix)) {
                allowed = TRUE;
                break;
            }
        } else if (g_strcmp0(pattern, entry) == 0) {
            allowed = TRUE;
            break;
        }
    }
    g_free(entry);
    return allowed;
}

char *scope_extract_host(const char *url) {
    if (!url) return NULL;
    ParsedUrl *u = url_parse(url);
    char *host = NULL;
    if (u && u->host && *u->host) host = g_ascii_strdown(u->host, -1);
    parsed_url_free(u);
    return host;
}

gboolean scope_validate_url(const ScopeManager *scope, const char *url, GError **error) {
    char *scheme = NULL, *host = NULL;
    int port = 0;
    if (!url_validate_http(url, &scheme, &host, &port, error)) return FALSE;
    (void)scheme;
    (void)port;
    if (validators_is_ip_literal(host) && validators_is_special_ip(host)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                    "Scope Guard blocks restricted address '%s' (link-local, multicast or unspecified)", host);
        g_free(scheme);
        g_free(host);
        return FALSE;
    }
    if (!scope || !scope_manager_host_allowed(scope, host)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                    "Scope Guard: host '%s' is not in the authorized allowlist. "
                    "Add it in Target Manager only after confirming you have explicit authorization.", host);
        g_free(scheme);
        g_free(host);
        return FALSE;
    }
    g_free(scheme);
    g_free(host);
    return TRUE;
}

gboolean scope_guard_url(const ScopeManager *scope, const char *url, GError **error) {
    if (!scope_validate_url(scope, url, error)) return FALSE;
    char *host = scope_extract_host(url);
    if (!host) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "URL has no host");
        return FALSE;
    }
    if (validators_is_ip_literal(host)) {
        g_free(host);
        return TRUE;
    }
    GResolver *resolver = g_resolver_get_default();
    GError *local = NULL;
    GList *addrs = g_resolver_lookup_by_name(resolver, host, NULL, &local);
    gboolean ok = TRUE;
    if (!addrs) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_HOST_NOT_FOUND,
                    "Scope Guard could not resolve host '%s': %s", host,
                    local ? local->message : "no addresses returned");
        g_clear_error(&local);
        ok = FALSE;
    } else {
        for (GList *l = addrs; l; l = l->next) {
            GInetAddress *addr = G_INET_ADDRESS(l->data);
            char *ip = g_inet_address_to_string(addr);
            if (ip && validators_is_special_ip(ip)) {
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                            "Scope Guard blocked host '%s': it resolves to restricted address %s", host, ip);
                g_free(ip);
                ok = FALSE;
                break;
            }
            g_free(ip);
        }
        g_resolver_free_addresses(addrs);
    }
    g_object_unref(resolver);
    g_free(host);
    return ok;
}
