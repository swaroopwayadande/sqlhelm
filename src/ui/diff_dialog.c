#include "sqlhelm.h"
#include <string.h>

typedef struct {
    char kind; /* ' ', '-', '+' */
    char *line;
} DiffOp;

static void diff_op_free(gpointer p) {
    DiffOp *op = p;
    if (!op) return;
    g_free(op->line);
    g_free(op);
}

static char *trim_trailing_newline(const char *text) {
    char *copy = g_strdup(text ? text : "");
    gsize len = strlen(copy);
    while (len > 0 && (copy[len - 1] == '\n' || copy[len - 1] == '\r')) copy[--len] = '\0';
    return copy;
}

static GPtrArray *split_lines(const char *text, guint *count_out) {
    char *copy = trim_trailing_newline(text);
    GPtrArray *lines = g_ptr_array_new_with_free_func(g_free);
    if (*copy) {
        char **parts = g_strsplit(copy, "\n", -1);
        for (int i = 0; parts[i]; i++) {
            gsize len = strlen(parts[i]);
            if (len > 0 && parts[i][len - 1] == '\r') parts[i][len - 1] = '\0';
            g_ptr_array_add(lines, g_strdup(parts[i]));
        }
        g_strfreev(parts);
    }
    g_free(copy);
    if (count_out) *count_out = lines->len;
    return lines;
}

static void on_diff_close(GtkDialog *dialog, int response, gpointer user_data) {
    (void)response;
    (void)user_data;
    gtk_widget_destroy(GTK_WIDGET(dialog));
}

void request_analyzer_show_diff(GtkWindow *parent, const char *original, const char *modified) {
    guint n = 0, m = 0;
    GPtrArray *a = split_lines(original, &n);
    GPtrArray *b = split_lines(modified, &m);
    gboolean truncated = FALSE;
    if (n > 1500) { n = 1500; truncated = TRUE; }
    if (m > 1500) { m = 1500; truncated = TRUE; }

    size_t width = (size_t)m + 1;
    int *lcs = g_new0(int, ((size_t)n + 1) * width);
    for (int i = (int)n - 1; i >= 0; i--) {
        for (int j = (int)m - 1; j >= 0; j--) {
            const char *la = g_ptr_array_index(a, i);
            const char *lb = g_ptr_array_index(b, j);
            if (g_strcmp0(la, lb) == 0) lcs[(size_t)i * width + j] = lcs[(size_t)(i + 1) * width + (j + 1)] + 1;
            else {
                int down = lcs[(size_t)(i + 1) * width + j];
                int right = lcs[(size_t)i * width + (j + 1)];
                lcs[(size_t)i * width + j] = down >= right ? down : right;
            }
        }
    }

    GPtrArray *ops = g_ptr_array_new_with_free_func(diff_op_free);
    int i = 0, j = 0;
    while (i < (int)n && j < (int)m) {
        const char *la = g_ptr_array_index(a, i);
        const char *lb = g_ptr_array_index(b, j);
        if (g_strcmp0(la, lb) == 0) {
            DiffOp *op = g_new0(DiffOp, 1); op->kind = ' '; op->line = g_strdup(la);
            g_ptr_array_add(ops, op); i++; j++;
        } else if (lcs[(size_t)(i + 1) * width + j] >= lcs[(size_t)i * width + (j + 1)]) {
            DiffOp *op = g_new0(DiffOp, 1); op->kind = '-'; op->line = g_strdup(la);
            g_ptr_array_add(ops, op); i++;
        } else {
            DiffOp *op = g_new0(DiffOp, 1); op->kind = '+'; op->line = g_strdup(lb);
            g_ptr_array_add(ops, op); j++;
        }
    }
    while (i < (int)n) {
        DiffOp *op = g_new0(DiffOp, 1); op->kind = '-'; op->line = g_strdup(g_ptr_array_index(a, i));
        g_ptr_array_add(ops, op); i++;
    }
    while (j < (int)m) {
        DiffOp *op = g_new0(DiffOp, 1); op->kind = '+'; op->line = g_strdup(g_ptr_array_index(b, j));
        g_ptr_array_add(ops, op); j++;
    }
    g_free(lcs);

    GString *out = g_string_new(NULL);
    guint added = 0, removed = 0, unchanged = 0;
    for (guint k = 0; k < ops->len; k++) {
        DiffOp *op = g_ptr_array_index(ops, k);
        if (op->kind == '+') added++;
        else if (op->kind == '-') removed++;
        else unchanged++;
        g_string_append_printf(out, "%c %s\n", op->kind, op->line ? op->line : "");
    }
    if (ops->len == 0) g_string_append(out, "(both texts are empty)\n");

    GtkWidget *dialog = gtk_dialog_new_with_buttons("Request Diff", parent,
                                                    GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                                    "_Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 900, 620);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 14, 14, 10, 14);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);

    char *summary = g_strdup_printf("%u line%s added, %u removed, %u unchanged%s",
                                    added, added == 1 ? "" : "s", removed, unchanged,
                                    truncated ? "  ·  input truncated to 1500 lines per side" : "");
    gtk_box_pack_start(GTK_BOX(box), ui_label(summary, "section-title"), FALSE, FALSE, 0);
    g_free(summary);
    GtkWidget *legend = ui_label("Legend:  '-' only in baseline    '+' only in modified    ' ' unchanged", "muted");
    gtk_box_pack_start(GTK_BOX(box), legend, FALSE, FALSE, 0);

    GtkWidget *view = ui_text_view(FALSE, TRUE);
    ui_add_class(view, "output-view");
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    gtk_text_buffer_create_tag(buf, "diff-add", "background", "#153427", "foreground", "#8CEBAA", NULL);
    gtk_text_buffer_create_tag(buf, "diff-del", "background", "#3A1A1E", "foreground", "#FFA0A9", NULL);
    gtk_text_buffer_create_tag(buf, "diff-same", "foreground", "#8C99AC", NULL);
    for (guint k = 0; k < ops->len; k++) {
        DiffOp *op = g_ptr_array_index(ops, k);
        char *line = g_strdup_printf("%c %s\n", op->kind, op->line ? op->line : "");
        GtkTextIter end;
        gtk_text_buffer_get_end_iter(buf, &end);
        const char *tag = op->kind == '+' ? "diff-add" : op->kind == '-' ? "diff-del" : "diff-same";
        gtk_text_buffer_insert_with_tags_by_name(buf, &end, line, -1, tag, NULL);
        g_free(line);
    }
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    g_signal_connect(dialog, "response", G_CALLBACK(on_diff_close), NULL);
    gtk_widget_show_all(dialog);
    gtk_dialog_run(GTK_DIALOG(dialog));
    g_string_free(out, TRUE);
    g_ptr_array_free(ops, TRUE);
    g_ptr_array_free(a, TRUE);
    g_ptr_array_free(b, TRUE);
}
