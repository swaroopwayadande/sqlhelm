#include "sqlhelm.h"
#include <string.h>

typedef struct {
    GtkWidget *dialog;
    GtkWidget *op_combo;
    GtkWidget *input_view;
    GtkWidget *output_view;
    GtkWidget *status;
} ToolkitDialog;

static void toolkit_set_status(ToolkitDialog *td, const char *text, gboolean error) {
    gtk_label_set_text(GTK_LABEL(td->status), text ? text : "");
    GtkStyleContext *sc = gtk_widget_get_style_context(td->status);
    gtk_style_context_remove_class(sc, "error-text");
    gtk_style_context_remove_class(sc, "success-text");
    gtk_style_context_remove_class(sc, "muted");
    gtk_style_context_add_class(sc, error ? "error-text" : "muted");
}

static void toolkit_run(ToolkitDialog *td) {
    char *input = ui_text_view_get_text(td->input_view);
    int op = gtk_combo_box_get_active(GTK_COMBO_BOX(td->op_combo));
    char *out = NULL;
    char *err_text = NULL;
    GError *err = NULL;
    switch (op) {
        case 0: { /* URL decode */
            gboolean changed = FALSE;
            out = encoding_url_decode(input, TRUE, &changed);
            char *msg = g_strdup_printf("%s  ·  %" G_GSIZE_FORMAT " -> %" G_GSIZE_FORMAT " chars", changed ? "Decoded" : "No percent-escapes found", strlen(input), out ? strlen(out) : 0);
            toolkit_set_status(td, msg, FALSE);
            g_free(msg);
            break;
        }
        case 1: { /* URL decode keep plus */
            gboolean changed = FALSE;
            out = encoding_url_decode(input, FALSE, &changed);
            char *msg = g_strdup_printf("%s  ·  %" G_GSIZE_FORMAT " -> %" G_GSIZE_FORMAT " chars", changed ? "Decoded (plus signs preserved)" : "No percent-escapes found", strlen(input), out ? strlen(out) : 0);
            toolkit_set_status(td, msg, FALSE);
            g_free(msg);
            break;
        }
        case 2: /* URL encode (plus) */
            out = encoding_url_encode(input, TRUE);
            toolkit_set_status(td, "URL-encoded (spaces as '+')", FALSE);
            break;
        case 3: /* URL encode (%20) */
            out = encoding_url_encode(input, FALSE);
            toolkit_set_status(td, "URL-encoded (spaces as %20)", FALSE);
            break;
        case 4: /* HTML entity decode */
            out = encoding_html_decode(input);
            toolkit_set_status(td, "HTML entities decoded", FALSE);
            break;
        case 5: { /* Base64 encode */
            out = encoding_base64_encode(input, strlen(input));
            toolkit_set_status(td, "Base64-encoded", FALSE);
            break;
        }
        case 6: { /* Base64 decode */
            gsize len = 0;
            guchar *bytes = encoding_base64_decode(input, &len, &err);
            if (!bytes) {
                err_text = g_strdup_printf("Invalid Base64 input: %s", err ? err->message : "decode failed");
            } else {
                out = g_utf8_make_valid((const char *)bytes, (gssize)len);
                g_free(bytes);
                toolkit_set_status(td, "Base64-decoded", FALSE);
            }
            break;
        }
        case 7: { /* Hex encode */
            out = encoding_hex_encode((const guchar *)input, strlen(input), TRUE);
            toolkit_set_status(td, "Hex-encoded", FALSE);
            break;
        }
        case 8: { /* Hex decode */
            gsize len = 0;
            guchar *bytes = encoding_hex_decode(input, &len, &err);
            if (!bytes) {
                err_text = g_strdup_printf("Invalid hex input: %s", err ? err->message : "decode failed");
            } else {
                out = g_utf8_make_valid((const char *)bytes, (gssize)len);
                g_free(bytes);
                toolkit_set_status(td, "Hex-decoded", FALSE);
            }
            break;
        }
        case 9: { /* Nested URL decode */
            int depth = 0;
            gboolean changed = FALSE;
            int max_depth = 6;
            out = encoding_nested_url_decode(input, max_depth, &depth, &changed);
            char *msg = g_strdup_printf("%s  ·  %d decoding layer%s applied", changed ? "Nested decode complete" : "Nothing to decode", depth, depth == 1 ? "" : "s");
            toolkit_set_status(td, msg, FALSE);
            g_free(msg);
            break;
        }
        case 10: /* Base64 auto-detect attempt */
            out = encoding_try_base64_text(input);
            if (out) toolkit_set_status(td, "Value looked like Base64 text and was decoded", FALSE);
            else { out = g_strdup(input); toolkit_set_status(td, "Value does not look like printable Base64 text", FALSE); }
            break;
        default:
            out = g_strdup(input);
            toolkit_set_status(td, "Unknown operation", TRUE);
            break;
    }
    if (err_text) {
        toolkit_set_status(td, err_text, TRUE);
        g_free(err_text);
    }
    g_clear_error(&err);
    ui_text_view_set_text(td->output_view, out ? out : "");
    g_free(out);
    g_free(input);
}

static void on_run(GtkButton *button, gpointer user_data) {
    (void)button;
    toolkit_run(user_data);
}

static void on_copy(GtkButton *button, gpointer user_data) {
    (void)button;
    ToolkitDialog *td = user_data;
    char *out = ui_text_view_get_text(td->output_view);
    if (*out) {
        ui_copy_text(td->dialog, out);
        toolkit_set_status(td, "Output copied to clipboard.", FALSE);
    } else {
        toolkit_set_status(td, "Nothing to copy yet. Run an operation first.", TRUE);
    }
    g_free(out);
}

static void on_swap(GtkButton *button, gpointer user_data) {
    (void)button;
    ToolkitDialog *td = user_data;
    char *out = ui_text_view_get_text(td->output_view);
    if (*out) {
        ui_text_view_set_text(td->input_view, out);
        ui_text_view_set_text(td->output_view, "");
        toolkit_set_status(td, "Output moved to input.", FALSE);
    }
    g_free(out);
}

static void on_clear(GtkButton *button, gpointer user_data) {
    (void)button;
    ToolkitDialog *td = user_data;
    ui_text_view_set_text(td->input_view, "");
    ui_text_view_set_text(td->output_view, "");
    toolkit_set_status(td, "Cleared.", FALSE);
}

static void on_response(GtkDialog *dialog, int response, gpointer user_data) {
    (void)response;
    (void)user_data;
    gtk_widget_destroy(GTK_WIDGET(dialog));
}

GtkWidget *encoding_toolkit_dialog_new(GtkWindow *parent) {
    ToolkitDialog *td = g_new0(ToolkitDialog, 1);
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Encoding Toolkit", parent,
                                                    GTK_DIALOG_DESTROY_WITH_PARENT,
                                                    "_Close", GTK_RESPONSE_CLOSE, NULL);
    td->dialog = dialog;
    gtk_window_set_default_size(GTK_WINDOW(dialog), 660, 560);
    g_object_set_data_full(G_OBJECT(dialog), "toolkit", td, g_free);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = ui_vbox(8);
    ui_set_margins(box, 14, 14, 10, 14);
    gtk_box_pack_start(GTK_BOX(area), box, TRUE, TRUE, 0);

    GtkWidget *op_row = ui_hbox(8);
    gtk_box_pack_start(GTK_BOX(op_row), ui_label("Operation", "field-label"), FALSE, FALSE, 0);
    td->op_combo = gtk_combo_box_text_new();
    const char *ops[] = {
        "URL decode (+ as space)",
        "URL decode (+ preserved)",
        "URL encode (space as +)",
        "URL encode (space as %20)",
        "HTML entity decode",
        "Base64 encode",
        "Base64 decode",
        "Hex encode",
        "Hex decode",
        "Nested URL decode (up to 6 layers)",
        "Auto-detect Base64 text",
        NULL
    };
    for (int i = 0; ops[i]; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(td->op_combo), ops[i]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(td->op_combo), 0);
    gtk_widget_set_hexpand(td->op_combo, TRUE);
    gtk_box_pack_start(GTK_BOX(op_row), td->op_combo, TRUE, TRUE, 0);
    GtkWidget *run_btn = ui_primary_button("Run", "media-playhead-start-symbolic");
    g_signal_connect(run_btn, "clicked", G_CALLBACK(on_run), td);
    gtk_box_pack_start(GTK_BOX(op_row), run_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), op_row, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(box), ui_label("Input", "field-label"), FALSE, FALSE, 0);
    td->input_view = ui_text_view(TRUE, TRUE);
    gtk_widget_set_size_request(td->input_view, -1, 110);
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(td->input_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    GtkWidget *out_header = ui_hbox(6);
    gtk_box_pack_start(GTK_BOX(out_header), ui_label("Output", "field-label"), FALSE, FALSE, 0);
    GtkWidget *swap_btn = ui_button("Use Output as Input", "go-up-symbolic");
    g_signal_connect(swap_btn, "clicked", G_CALLBACK(on_swap), td);
    gtk_box_pack_end(GTK_BOX(out_header), swap_btn, FALSE, FALSE, 0);
    GtkWidget *copy_btn = ui_button("Copy Output", "edit-copy-symbolic");
    g_signal_connect(copy_btn, "clicked", G_CALLBACK(on_copy), td);
    gtk_box_pack_end(GTK_BOX(out_header), copy_btn, FALSE, FALSE, 0);
    GtkWidget *clear_btn = ui_button("Clear", "edit-clear-symbolic");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear), td);
    gtk_box_pack_end(GTK_BOX(out_header), clear_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), out_header, FALSE, FALSE, 0);
    td->output_view = ui_text_view(FALSE, TRUE);
    gtk_widget_set_size_request(td->output_view, -1, 110);
    gtk_box_pack_start(GTK_BOX(box), ui_scrolled(td->output_view, GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC), TRUE, TRUE, 0);

    td->status = ui_label("Enter text, choose an operation and click Run.", "muted");
    gtk_label_set_line_wrap(GTK_LABEL(td->status), TRUE);
    gtk_box_pack_start(GTK_BOX(box), td->status, FALSE, FALSE, 0);

    g_signal_connect(dialog, "response", G_CALLBACK(on_response), NULL);
    gtk_widget_show_all(dialog);
    return dialog;
}
