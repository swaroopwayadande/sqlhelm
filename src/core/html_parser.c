#include "sqlhelm.h"
#include <string.h>

static void form_field_free(FormField *f) {
    if (!f) return;
    g_free(f->name);
    g_free(f->type);
    g_free(f->value);
    g_free(f->tag);
    if (f->options) g_ptr_array_free(f->options, TRUE);
    g_free(f);
}

void form_info_free(FormInfo *form) {
    if (!form) return;
    g_free(form->action);
    g_free(form->action_resolved);
    g_free(form->method);
    g_free(form->id);
    g_free(form->name);
    if (form->fields) g_ptr_array_free(form->fields, TRUE);
    g_free(form);
}

void form_infos_free(GPtrArray *forms) {
    if (forms) g_ptr_array_free(forms, TRUE);
}

static gboolean node_name_is(xmlNodePtr node, const char *name) {
    return node && node->type == XML_ELEMENT_NODE && g_ascii_strcasecmp((const char *)node->name, name) == 0;
}

static char *node_attr(xmlNodePtr node, const char *name) {
    xmlChar *val = xmlGetProp(node, (const xmlChar *)name);
    if (!val) return NULL;
    char *out = g_strdup((const char *)val);
    xmlFree(val);
    return out;
}

static gboolean node_has_attr(xmlNodePtr node, const char *name) {
    return xmlHasProp(node, (const xmlChar *)name) != NULL;
}

static char *node_text(xmlNodePtr node) {
    xmlChar *content = xmlNodeGetContent(node);
    if (!content) return g_strdup("");
    char *out = g_strdup((const char *)content);
    xmlFree(content);
    return g_strstrip(out);
}

char *html_resolve_form_action(const char *base_url, const char *action) {
    char *trimmed = g_strstrip(g_strdup(action ? action : ""));
    if (g_ascii_strncasecmp(trimmed, "javascript:", 11) == 0 ||
        g_ascii_strncasecmp(trimmed, "mailto:", 7) == 0 ||
        g_ascii_strncasecmp(trimmed, "data:", 5) == 0) {
        return trimmed;
    }
    char *resolved = NULL;
    if (!base_url || !*base_url) {
        resolved = g_strdup(*trimmed ? trimmed : "");
    } else {
        resolved = url_resolve_reference(base_url, trimmed);
    }
    g_free(trimmed);
    /* Strip fragment from resolved action. */
    if (resolved) {
        char *hash = strchr(resolved, '#');
        if (hash) *hash = '\0';
    }
    return resolved;
}

static FormField *parse_input(xmlNodePtr node) {
    char *name = node_attr(node, "name");
    char *type = node_attr(node, "type");
    char *lower_type = type ? g_ascii_strdown(type, -1) : g_strdup("text");
    char *value = node_attr(node, "value");
    FormField *f = g_new0(FormField, 1);
    f->tag = g_strdup("input");
    f->type = lower_type;
    f->name = g_strdup(name && *name ? name : "(unnamed)");
    if (g_strcmp0(f->type, "checkbox") == 0 || g_strcmp0(f->type, "radio") == 0) {
        f->value = g_strdup(value && *value ? value : "on");
    } else {
        f->value = g_strdup(value ? value : "");
    }
    f->checked = node_has_attr(node, "checked");
    f->disabled = node_has_attr(node, "disabled");
    f->required = node_has_attr(node, "required");
    gboolean eligible = name && *name &&
        g_strcmp0(f->type, "submit") != 0 && g_strcmp0(f->type, "button") != 0 &&
        g_strcmp0(f->type, "reset") != 0 && g_strcmp0(f->type, "image") != 0 &&
        g_strcmp0(f->type, "hidden") != 0 && g_strcmp0(f->type, "file") != 0;
    f->eligible = eligible && !f->disabled;
    f->selected = f->eligible;
    g_free(name);
    g_free(type);
    g_free(value);
    return f;
}

static FormField *parse_textarea(xmlNodePtr node) {
    char *name = node_attr(node, "name");
    FormField *f = g_new0(FormField, 1);
    f->tag = g_strdup("textarea");
    f->type = g_strdup("textarea");
    f->name = g_strdup(name && *name ? name : "(unnamed)");
    f->value = node_text(node);
    f->disabled = node_has_attr(node, "disabled");
    f->required = node_has_attr(node, "required");
    f->eligible = name && *name && !f->disabled;
    f->selected = f->eligible;
    g_free(name);
    return f;
}

static FormField *parse_select(xmlNodePtr node) {
    char *name = node_attr(node, "name");
    FormField *f = g_new0(FormField, 1);
    f->tag = g_strdup("select");
    f->type = g_strdup("select");
    f->name = g_strdup(name && *name ? name : "(unnamed)");
    f->options = g_ptr_array_new_with_free_func(g_free);
    f->value = g_strdup("");
    char *first_value = NULL;
    char *selected_value = NULL;
    for (xmlNodePtr child = node->children; child; child = child->next) {
        if (!node_name_is(child, "option")) continue;
        char *oval = node_attr(child, "value");
        char *text = node_text(child);
        char *opt = oval && *oval ? g_strdup(oval) : g_strdup(text);
        g_ptr_array_add(f->options, g_strdup(opt));
        if (!first_value) first_value = g_strdup(opt);
        if (node_has_attr(child, "selected") && !selected_value) selected_value = g_strdup(opt);
        g_free(oval);
        g_free(text);
        g_free(opt);
    }
    if (selected_value) {
        g_free(f->value);
        f->value = selected_value;
    } else if (first_value) {
        g_free(f->value);
        f->value = g_strdup(first_value);
    }
    g_free(first_value);
    f->disabled = node_has_attr(node, "disabled");
    f->required = node_has_attr(node, "required");
    f->eligible = name && *name && !f->disabled;
    f->selected = f->eligible;
    g_free(name);
    return f;
}

static FormField *parse_button(xmlNodePtr node, const char *default_type) {
    char *name = node_attr(node, "name");
    char *type = node_attr(node, "type");
    char *value = node_attr(node, "value");
    char *text = node_text(node);
    FormField *f = g_new0(FormField, 1);
    f->tag = g_strdup((const char *)node->name);
    f->type = type ? g_ascii_strdown(type, -1) : g_strdup(default_type);
    f->name = g_strdup(name && *name ? name : "(unnamed)");
    f->value = g_strdup(value && *value ? value : text);
    f->disabled = node_has_attr(node, "disabled");
    f->eligible = FALSE;
    f->selected = FALSE;
    g_free(name);
    g_free(type);
    g_free(value);
    g_free(text);
    return f;
}

static void collect_fields(xmlNodePtr node, GPtrArray *fields) {
    for (xmlNodePtr child = node->children; child; child = child->next) {
        if (child->type != XML_ELEMENT_NODE) continue;
        if (node_name_is(child, "form")) continue; /* invalid nested form */
        if (node_name_is(child, "input")) {
            g_ptr_array_add(fields, parse_input(child));
        } else if (node_name_is(child, "textarea")) {
            g_ptr_array_add(fields, parse_textarea(child));
        } else if (node_name_is(child, "select")) {
            g_ptr_array_add(fields, parse_select(child));
        } else if (node_name_is(child, "button")) {
            g_ptr_array_add(fields, parse_button(child, "submit"));
        } else {
            collect_fields(child, fields);
        }
    }
}

static FormInfo *parse_form(xmlNodePtr node, const char *base_url) {
    FormInfo *form = g_new0(FormInfo, 1);
    form->fields = g_ptr_array_new_with_free_func((GDestroyNotify)form_field_free);
    char *action = node_attr(node, "action");
    char *method = node_attr(node, "method");
    form->action = g_strdup(action ? action : "");
    form->action_resolved = html_resolve_form_action(base_url, form->action);
    form->method = method ? g_ascii_strup(g_strstrip(method), -1) : g_strdup("GET");
    if (!form->method || !*form->method) {
        g_free(form->method);
        form->method = g_strdup("GET");
    }
    form->id = node_attr(node, "id");
    form->name = node_attr(node, "name");
    collect_fields(node, form->fields);
    g_free(action);
    g_free(method);
    return form;
}

static void walk_forms(xmlNodePtr node, const char *base_url, GPtrArray *forms) {
    for (xmlNodePtr cur = node; cur; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE && node_name_is(cur, "form")) {
            g_ptr_array_add(forms, parse_form(cur, base_url));
        } else if (cur->type == XML_ELEMENT_NODE) {
            walk_forms(cur->children, base_url, forms);
        }
    }
}

GPtrArray *html_parse_forms(const char *html, const char *base_url, GError **error) {
    GPtrArray *forms = g_ptr_array_new_with_free_func((GDestroyNotify)form_info_free);
    if (!html) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty HTML document");
        return forms;
    }
    htmlDocPtr doc = htmlReadMemory(html, (int)strlen(html), base_url, NULL,
                                    HTML_PARSE_RECOVER | HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING | HTML_PARSE_NONET);
    if (!doc) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Could not parse HTML document");
        return forms;
    }
    xmlNodePtr root = xmlDocGetRootElement(doc);
    if (root) walk_forms(root, base_url, forms);
    xmlFreeDoc(doc);
    return forms;
}
