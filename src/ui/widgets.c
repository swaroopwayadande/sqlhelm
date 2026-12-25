#include "sqlhelm.h"
#include <string.h>

void ui_add_class(GtkWidget *widget, const char *css_class) {
    if (!widget || !css_class) return;
    GtkStyleContext *ctx = gtk_widget_get_style_context(widget);
    if (ctx) gtk_style_context_add_class(ctx, css_class);
}

void ui_set_margins(GtkWidget *widget, int top, int right, int bottom, int left) {
    if (!widget) return;
    gtk_widget_set_margin_top(widget, top);
    gtk_widget_set_margin_bottom(widget, bottom);
    gtk_widget_set_margin_start(widget, left);
    gtk_widget_set_margin_end(widget, right);
}

GtkWidget *ui_hbox(int spacing) {
    return gtk_box_new(GTK_ORIENTATION_HORIZONTAL, spacing);
}

GtkWidget *ui_vbox(int spacing) {
    return gtk_box_new(GTK_ORIENTATION_VERTICAL, spacing);
}

GtkWidget *ui_label(const char *text, const char *css_class) {
    GtkWidget *l = gtk_label_new(text ? text : "");
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    if (css_class) ui_add_class(l, css_class);
    return l;
}

GtkWidget *ui_muted(const char *text) {
    GtkWidget *l = ui_label(text, "muted");
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(l), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(l), 100);
    return l;
}

GtkWidget *ui_title(const char *text) {
    return ui_label(text, "page-title");
}

GtkWidget *ui_section_title(const char *text) {
    return ui_label(text, "section-title");
}

GtkWidget *ui_page_header(const char *title, const char *subtitle) {
    GtkWidget *box = ui_vbox(4);
    ui_add_class(box, "page-header");
    GtkWidget *t = ui_title(title);
    gtk_box_pack_start(GTK_BOX(box), t, FALSE, FALSE, 0);
    if (subtitle) {
        GtkWidget *s = ui_muted(subtitle);
        gtk_box_pack_start(GTK_BOX(box), s, FALSE, FALSE, 0);
    }
    return box;
}

GtkWidget *ui_card(const char *title, GtkWidget *content) {
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    ui_add_class(card, "card");
    if (title && *title) {
        GtkWidget *t = ui_label(title, "card-title");
        gtk_box_pack_start(GTK_BOX(card), t, FALSE, FALSE, 0);
    }
    if (content) {
        gtk_widget_set_hexpand(content, TRUE);
        gtk_box_pack_start(GTK_BOX(card), content, TRUE, TRUE, 0);
    }
    return card;
}

static GtkWidget *button_with_icon(const char *label, const char *icon_name) {
    GtkWidget *btn = gtk_button_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    if (icon_name && *icon_name) {
        GtkWidget *img = gtk_image_new_from_icon_name(icon_name, GTK_ICON_SIZE_BUTTON);
        gtk_box_pack_start(GTK_BOX(box), img, FALSE, FALSE, 0);
    }
    if (label && *label) {
        GtkWidget *l = gtk_label_new(label);
        gtk_box_pack_start(GTK_BOX(box), l, FALSE, FALSE, 0);
    }
    gtk_container_add(GTK_CONTAINER(btn), box);
    gtk_widget_set_valign(btn, GTK_ALIGN_CENTER);
    ui_add_class(btn, "btn");
    return btn;
}

GtkWidget *ui_button(const char *label, const char *icon_name) {
    return button_with_icon(label, icon_name);
}

GtkWidget *ui_primary_button(const char *label, const char *icon_name) {
    GtkWidget *b = button_with_icon(label, icon_name);
    ui_add_class(b, "btn-primary");
    return b;
}

GtkWidget *ui_danger_button(const char *label, const char *icon_name) {
    GtkWidget *b = button_with_icon(label, icon_name);
    ui_add_class(b, "btn-danger");
    return b;
}

GtkWidget *ui_scrolled(GtkWidget *child, GtkPolicyType hpolicy, GtkPolicyType vpolicy) {
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), hpolicy, vpolicy);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(sw), GTK_SHADOW_NONE);
    if (child) gtk_container_add(GTK_CONTAINER(sw), child);
    gtk_widget_set_hexpand(sw, TRUE);
    gtk_widget_set_vexpand(sw, TRUE);
    ui_add_class(sw, "scrolled");
    return sw;
}

GtkWidget *ui_entry(const char *placeholder, const char *text) {
    GtkWidget *e = gtk_entry_new();
    if (placeholder) gtk_entry_set_placeholder_text(GTK_ENTRY(e), placeholder);
    if (text) gtk_entry_set_text(GTK_ENTRY(e), text);
    gtk_widget_set_hexpand(e, TRUE);
    ui_add_class(e, "entry");
    return e;
}

GtkWidget *ui_text_view(gboolean editable, gboolean monospace) {
    GtkWidget *tv = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(tv), editable);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(tv), editable);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(tv), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(tv), 8);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(tv), 8);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(tv), 6);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(tv), 6);
    ui_add_class(tv, "text-view");
    if (monospace) ui_add_class(tv, "mono");
    return tv;
}

char *ui_text_view_get_text(GtkWidget *text_view) {
    if (!text_view || !GTK_IS_TEXT_VIEW(text_view)) return g_strdup("");
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(text_view));
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buf, &start, &end);
    return gtk_text_buffer_get_text(buf, &start, &end, FALSE);
}

void ui_text_view_set_text(GtkWidget *text_view, const char *text) {
    if (!text_view || !GTK_IS_TEXT_VIEW(text_view)) return;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(text_view));
    gtk_text_buffer_set_text(buf, text ? text : "", -1);
}

void ui_text_view_append(GtkWidget *text_view, const char *text) {
    if (!text_view || !GTK_IS_TEXT_VIEW(text_view) || !text) return;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(text_view));
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);
    gtk_text_buffer_insert(buf, &end, text, -1);
    GtkTextMark *mark = gtk_text_buffer_get_mark(buf, "insert");
    gtk_text_buffer_get_end_iter(buf, &end);
    gtk_text_buffer_move_mark(buf, mark, &end);
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(text_view), mark);
}

static const char *badge_kinds[] = { "info", "success", "warning", "error", "danger", "neutral", "accent", NULL };

void ui_badge_set(GtkWidget *badge, const char *text, const char *kind) {
    if (!badge) return;
    gtk_label_set_text(GTK_LABEL(badge), text ? text : "");
    GtkStyleContext *sc = gtk_widget_get_style_context(badge);
    for (int i = 0; badge_kinds[i]; i++) gtk_style_context_remove_class(sc, badge_kinds[i]);
    gtk_style_context_add_class(sc, kind ? kind : "neutral");
}

GtkWidget *ui_badge(const char *text, const char *kind) {
    GtkWidget *l = gtk_label_new(text ? text : "");
    ui_add_class(l, "badge");
    ui_badge_set(l, text, kind ? kind : "neutral");
    gtk_widget_set_halign(l, GTK_ALIGN_START);
    gtk_widget_set_valign(l, GTK_ALIGN_CENTER);
    return l;
}

void ui_clear_container(GtkWidget *container) {
    if (!container || !GTK_IS_CONTAINER(container)) return;
    GList *children = gtk_container_get_children(GTK_CONTAINER(container));
    for (GList *l = children; l; l = l->next) gtk_widget_destroy(GTK_WIDGET(l->data));
    g_list_free(children);
}

void ui_copy_text(GtkWidget *parent, const char *text) {
    (void)parent;
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text ? text : "", -1);
}

void ui_message(GtkWidget *parent, GtkMessageType type, const char *title, const char *secondary) {
    GtkWindow *win = (parent && GTK_IS_WINDOW(parent)) ? GTK_WINDOW(parent) :
                     (parent ? GTK_WINDOW(gtk_widget_get_toplevel(parent)) : NULL);
    GtkWidget *d = gtk_message_dialog_new(win, GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                          type, GTK_BUTTONS_OK, "%s", title ? title : "");
    if (secondary && *secondary) gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", secondary);
    gtk_window_set_title(GTK_WINDOW(d), SQLHELM_APP_NAME);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
}

gboolean ui_confirm(GtkWidget *parent, const char *title, const char *message, const char *accept_label, gboolean destructive) {
    GtkWindow *win = (parent && GTK_IS_WINDOW(parent)) ? GTK_WINDOW(parent) :
                     (parent ? GTK_WINDOW(gtk_widget_get_toplevel(parent)) : NULL);
    GtkWidget *d = gtk_message_dialog_new(win, GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                          GTK_MESSAGE_QUESTION, GTK_BUTTONS_NONE, "%s", title ? title : "Confirm");
    if (message && *message) gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", message);
    gtk_dialog_add_button(GTK_DIALOG(d), "_Cancel", GTK_RESPONSE_CANCEL);
    gtk_dialog_add_button(GTK_DIALOG(d), accept_label ? accept_label : "_Confirm", GTK_RESPONSE_ACCEPT);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    if (destructive) {
        GtkWidget *accept = gtk_dialog_get_widget_for_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT);
        if (accept) ui_add_class(accept, "destructive-action");
    }
    gtk_window_set_title(GTK_WINDOW(d), SQLHELM_APP_NAME);
    int resp = gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    return resp == GTK_RESPONSE_ACCEPT;
}

static void add_file_filters(GtkFileChooser *chooser, const char *filter_name, const char *const *patterns) {
    if (!patterns || !patterns[0]) return;
    GtkFileFilter *filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, filter_name ? filter_name : "Files");
    for (int i = 0; patterns[i]; i++) gtk_file_filter_add_pattern(filter, patterns[i]);
    gtk_file_chooser_add_filter(chooser, filter);
    GtkFileFilter *all = gtk_file_filter_new();
    gtk_file_filter_set_name(all, "All files");
    gtk_file_filter_add_pattern(all, "*");
    gtk_file_chooser_add_filter(chooser, all);
}

char *ui_choose_open_file(GtkWidget *parent, const char *title, const char *filter_name, const char *const *patterns) {
    GtkWindow *win = (parent && GTK_IS_WINDOW(parent)) ? GTK_WINDOW(parent) :
                     (parent ? GTK_WINDOW(gtk_widget_get_toplevel(parent)) : NULL);
    GtkWidget *d = gtk_file_chooser_dialog_new(title ? title : "Open File", win, GTK_FILE_CHOOSER_ACTION_OPEN,
                                               "_Cancel", GTK_RESPONSE_CANCEL, "_Open", GTK_RESPONSE_ACCEPT, NULL);
    add_file_filters(GTK_FILE_CHOOSER(d), filter_name, patterns);
    char *result = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        result = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
    }
    gtk_widget_destroy(d);
    return result;
}

char *ui_choose_save_file(GtkWidget *parent, const char *title, const char *suggested_name, const char *filter_name, const char *const *patterns) {
    GtkWindow *win = (parent && GTK_IS_WINDOW(parent)) ? GTK_WINDOW(parent) :
                     (parent ? GTK_WINDOW(gtk_widget_get_toplevel(parent)) : NULL);
    GtkWidget *d = gtk_file_chooser_dialog_new(title ? title : "Save File", win, GTK_FILE_CHOOSER_ACTION_SAVE,
                                               "_Cancel", GTK_RESPONSE_CANCEL, "_Save", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(d), TRUE);
    if (suggested_name && *suggested_name) gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(d), suggested_name);
    add_file_filters(GTK_FILE_CHOOSER(d), filter_name, patterns);
    char *result = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        result = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
    }
    gtk_widget_destroy(d);
    return result;
}

GtkWidget *ui_notebook(void) {
    GtkWidget *nb = gtk_notebook_new();
    gtk_notebook_set_scrollable(GTK_NOTEBOOK(nb), TRUE);
    gtk_notebook_set_show_border(GTK_NOTEBOOK(nb), FALSE);
    ui_add_class(nb, "notebook");
    gtk_widget_set_hexpand(nb, TRUE);
    gtk_widget_set_vexpand(nb, TRUE);
    return nb;
}

void ui_notebook_append(GtkWidget *notebook, GtkWidget *page, const char *title) {
    if (!notebook || !page) return;
    GtkWidget *label = gtk_label_new(title ? title : "");
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), page, label);
}

GtkWidget *ui_tree_scrolled(GtkWidget *tree) {
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(sw), GTK_SHADOW_NONE);
    if (tree) gtk_container_add(GTK_CONTAINER(sw), tree);
    gtk_widget_set_hexpand(sw, TRUE);
    gtk_widget_set_vexpand(sw, TRUE);
    ui_add_class(sw, "tree-scrolled");
    return sw;
}

void ui_apply_syntax_highlight(GtkTextBuffer *buffer) {
    if (!buffer) return;
    GtkTextTagTable *table = gtk_text_buffer_get_tag_table(buffer);
    const struct { const char *name; const char *color; gboolean bold; } specs[] = {
        { "syn-request", "#5fe1f0", TRUE },
        { "syn-header", "#8fc7ff", TRUE },
        { "syn-value", "#e6e9ef", FALSE },
        { "syn-body", "#c9b6ff", FALSE },
        { "syn-comment", "#7c8a9e", FALSE },
        { "syn-error", "#ff6b78", FALSE },
    };
    GtkTextTag *tags[G_N_ELEMENTS(specs)];
    for (gsize i = 0; i < G_N_ELEMENTS(specs); i++) {
        GtkTextTag *tag = gtk_text_tag_table_lookup(table, specs[i].name);
        if (!tag) {
            tag = gtk_text_buffer_create_tag(buffer, specs[i].name, "foreground", specs[i].color, NULL);
            if (specs[i].bold) g_object_set(tag, "weight", PANGO_WEIGHT_BOLD, NULL);
        }
        tags[i] = tag;
    }
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buffer, &start, &end);
    gtk_text_buffer_remove_all_tags(buffer, &start, &end);

    int line_no = 0;
    gboolean in_body = FALSE;
    GtkTextIter line_start;
    gtk_text_buffer_get_start_iter(buffer, &line_start);
    while (!gtk_text_iter_is_end(&line_start)) {
        GtkTextIter line_end = line_start;
        if (!gtk_text_iter_ends_line(&line_end)) gtk_text_iter_forward_to_line_end(&line_end);
        char *text = gtk_text_buffer_get_text(buffer, &line_start, &line_end, FALSE);
        gboolean empty = text[0] == '\0';
        if (!in_body && empty && line_no > 0) {
            in_body = TRUE;
        } else if (!empty) {
            GtkTextIter tag_start = line_start;
            if (in_body) {
                gtk_text_buffer_apply_tag(buffer, tags[3], &line_start, &line_end);
            } else if (line_no == 0) {
                gtk_text_buffer_apply_tag(buffer, tags[0], &line_start, &line_end);
            } else if (text[0] == '#' || (text[0] == '/' && text[1] == '/')) {
                gtk_text_buffer_apply_tag(buffer, tags[4], &line_start, &line_end);
            } else {
                char *colon = strchr(text, ':');
                if (colon) {
                    int name_len = (int)(colon - text) + 1;
                    GtkTextIter mid = line_start;
                    gtk_text_iter_forward_chars(&mid, name_len);
                    gtk_text_buffer_apply_tag(buffer, tags[1], &tag_start, &mid);
                    gtk_text_buffer_apply_tag(buffer, tags[2], &mid, &line_end);
                } else {
                    gtk_text_buffer_apply_tag(buffer, tags[2], &line_start, &line_end);
                }
            }
        }
        g_free(text);
        line_no++;
        if (!gtk_text_iter_forward_line(&line_start)) break;
    }
}

Project *ui_project_dialog(GtkWindow *parent, Project *existing) {
    GtkWidget *dialog = gtk_dialog_new_with_buttons(existing ? "Edit Project" : "New Project", parent,
                                                    GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                                    "_Cancel", GTK_RESPONSE_CANCEL,
                                                    existing ? "_Save" : "_Create", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 540, -1);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = ui_vbox(10);
    ui_set_margins(box, 16, 16, 16, 16);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Project name", "field-label"), FALSE, FALSE, 0);
    GtkWidget *name_entry = ui_entry("e.g. Acme staging web app", existing ? existing->name : "");
    gtk_box_pack_start(GTK_BOX(box), name_entry, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Description", "field-label"), FALSE, FALSE, 0);
    GtkWidget *desc_entry = ui_entry("Optional notes about this engagement", existing ? existing->description : "");
    gtk_box_pack_start(GTK_BOX(box), desc_entry, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Scope / authorization statement", "field-label"), FALSE, FALSE, 0);
    GtkWidget *scope_view = ui_text_view(TRUE, FALSE);
    gtk_widget_set_size_request(scope_view, -1, 90);
    ui_text_view_set_text(scope_view, existing ? existing->scope_statement : "");
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(scope_view, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), ui_muted("Describe the systems in scope, the testing window and who authorized the assessment. This text is included in reports."), FALSE, FALSE, 0);

    GtkWidget *auth_check = gtk_check_button_new_with_label("Authorization for this engagement is documented (scope statement above)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(auth_check), existing ? existing->authorization_declared : FALSE);
    gtk_box_pack_start(GTK_BOX(box), auth_check, FALSE, FALSE, 0);

    GtkWidget *error_label = ui_label("", "error-text");
    gtk_box_pack_start(GTK_BOX(box), error_label, FALSE, FALSE, 0);
    gtk_widget_show_all(dialog);

    Project *result = NULL;
    for (;;) {
        int resp = gtk_dialog_run(GTK_DIALOG(dialog));
        if (resp != GTK_RESPONSE_ACCEPT) break;
        char *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(name_entry))));
        if (!*name) {
            gtk_label_set_text(GTK_LABEL(error_label), "Project name cannot be empty.");
            g_free(name);
            continue;
        }
        char *desc = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(desc_entry))));
        char *scope = ui_text_view_get_text(scope_view);
        g_strstrip(scope);
        gboolean auth = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(auth_check));
        if (existing) {
            g_free(existing->name); existing->name = name;
            g_free(existing->description); existing->description = desc;
            g_free(existing->scope_statement); existing->scope_statement = scope;
            existing->authorization_declared = auth;
            result = existing;
        } else {
            Project *p = project_new(name, desc, scope);
            p->authorization_declared = auth;
            result = p;
            g_free(name);
            g_free(desc);
            g_free(scope);
        }
        break;
    }
    gtk_widget_destroy(dialog);
    return result;
}
