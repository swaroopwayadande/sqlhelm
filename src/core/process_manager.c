#include "sqlhelm.h"
#include <string.h>

typedef struct _ChunkMsg {
    ProcessManager *pm;
    char *text;
    gboolean is_stderr;
} ChunkMsg;

struct _ProcessManager {
    gint ref_count;
    GSubprocess *proc;
    ScanRun *run;
    ScanOutputFunc output_cb;
    ScanFinishedFunc finished_cb;
    gpointer user_data;
    GThread *out_thread;
    GThread *err_thread;
    GThread *wait_thread;
    gint64 cancel_deadline_ms;
    gboolean cancel_requested;
    gboolean finished;
    gboolean freed_main_ref;
    guint kill_timer_id;
    gint64 started_mono_ms;
};

static void pm_unref(ProcessManager *pm) {
    if (!pm) return;
    if (g_atomic_int_dec_and_test(&pm->ref_count)) {
        if (pm->proc) g_object_unref(pm->proc);
        g_free(pm);
    }
}

static void pm_ref(ProcessManager *pm) {
    g_atomic_int_inc(&pm->ref_count);
}

static gboolean deliver_chunk(gpointer data) {
    ChunkMsg *msg = data;
    ProcessManager *pm = msg->pm;
    ScanRun *run = pm->run;
    if (run && msg->text) {
        if (msg->is_stderr) {
            char *joined = g_strconcat(run->stderr_text ? run->stderr_text : "", msg->text, NULL);
            g_free(run->stderr_text);
            run->stderr_text = joined;
        }
        char *joined = g_strconcat(run->output ? run->output : "", msg->text, NULL);
        g_free(run->output);
        run->output = joined;
        if (pm->output_cb) pm->output_cb(run, msg->text, msg->is_stderr, pm->user_data);
    }
    g_free(msg->text);
    g_free(msg);
    pm_unref(pm);
    return G_SOURCE_REMOVE;
}

static void post_chunk(ProcessManager *pm, const char *data, gsize len, gboolean is_stderr) {
    if (len == 0) return;
    ChunkMsg *msg = g_new0(ChunkMsg, 1);
    msg->pm = pm;
    pm_ref(pm);
    char *valid = g_utf8_make_valid(data, (gssize)len);
    msg->text = valid ? valid : g_strndup(data, len);
    msg->is_stderr = is_stderr;
    g_main_context_invoke(NULL, deliver_chunk, msg);
}

typedef struct {
    ProcessManager *pm;
    GInputStream *stream;
    gboolean is_stderr;
} ReaderArgs;

static gpointer reader_thread(gpointer data) {
    ReaderArgs *args = data;
    ProcessManager *pm = args->pm;
    GInputStream *stream = args->stream;
    gboolean is_stderr = args->is_stderr;
    g_free(args);
    char buf[4096];
    for (;;) {
        GError *err = NULL;
        gssize n = g_input_stream_read(stream, buf, sizeof(buf), NULL, &err);
        if (n > 0) {
            post_chunk(pm, buf, (gsize)n, is_stderr);
        } else {
            if (err) g_clear_error(&err);
            break;
        }
    }
    g_object_unref(stream);
    pm_unref(pm);
    return NULL;
}

static gboolean finish_idle(gpointer data) {
    ProcessManager *pm = data;
    ScanRun *run = pm->run;
    gboolean was_cancelled = pm->cancel_requested;
    if (run) {
        if (g_subprocess_get_if_exited(pm->proc)) {
            run->exit_code = g_subprocess_get_exit_status(pm->proc);
            run->exit_code_valid = TRUE;
        } else if (g_subprocess_get_if_signaled(pm->proc)) {
            run->exit_code = -1;
            run->exit_code_valid = FALSE;
        }
        run->ended_at = realtime_now();
        run->duration_ms = pm->started_mono_ms > 0 ? (guint64)(monotonic_ms() - pm->started_mono_ms) : 0;
        if (was_cancelled) {
            g_free(run->status);
            run->status = g_strdup("cancelled");
        }
        if (pm->kill_timer_id) {
            g_source_remove(pm->kill_timer_id);
            pm->kill_timer_id = 0;
        }
    }
    pm->finished = TRUE;
    ScanFinishedFunc cb = pm->finished_cb;
    gpointer ud = pm->user_data;
    pm_unref(pm); /* release the monitor thread's reference after callbacks? keep until after */
    /* We need pm alive through callback; the caller's main reference keeps it alive unless the
       callback frees the manager, which is supported because we no longer touch pm afterwards. */
    if (cb) cb(run, ud);
    return G_SOURCE_REMOVE;
}

static gboolean force_kill_cb(gpointer data) {
    ProcessManager *pm = data;
    pm->kill_timer_id = 0;
    if (!pm->finished && pm->proc) {
        g_subprocess_force_exit(pm->proc);
    }
    pm_unref(pm);
    return G_SOURCE_REMOVE;
}

static gpointer wait_thread(gpointer data) {
    ProcessManager *pm = data;
    g_subprocess_wait(pm->proc, NULL, NULL);
    if (pm->out_thread) g_thread_join(pm->out_thread);
    if (pm->err_thread) g_thread_join(pm->err_thread);
    pm->out_thread = NULL;
    pm->err_thread = NULL;
    /* Deliver any trailing chunks before the finish notification. */
    g_main_context_invoke(NULL, finish_idle, pm);
    /* finish_idle consumed this thread's reference. */
    return NULL;
}

ProcessManager *process_manager_start(ScanRun *run, ScanOutputFunc output_cb, ScanFinishedFunc finished_cb,
                                      gpointer user_data, GError **error) {
    if (!run || !run->argv || run->argv->len == 0) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "No command configured for scan");
        return NULL;
    }
    /* run->argv must be NULL terminated. */
    gboolean has_null = FALSE;
    for (guint i = 0; i < run->argv->len; i++) {
        if (g_ptr_array_index(run->argv, i) == NULL) {
            has_null = TRUE;
            break;
        }
    }
    if (!has_null) g_ptr_array_add(run->argv, NULL);
    if (run->argv->len < 2 || g_ptr_array_index(run->argv, 0) == NULL) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Command is empty");
        return NULL;
    }

    GSubprocessLauncher *launcher = g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE);
#ifdef G_OS_WIN32
    g_subprocess_launcher_set_stdin_file_path(launcher, "NUL");
#else
    g_subprocess_launcher_set_stdin_file_path(launcher, "/dev/null");
#endif
    g_subprocess_launcher_setenv(launcher, "PYTHONUNBUFFERED", "1", TRUE);
    g_subprocess_launcher_setenv(launcher, "PYTHONIOENCODING", "utf-8", TRUE);
    /* Never inherit a pager or interactive terminal formatting. */
    g_subprocess_launcher_setenv(launcher, "TERM", "dumb", TRUE);
    GError *local = NULL;
    GSubprocess *proc = g_subprocess_launcher_spawnv(launcher, (const gchar *const *)run->argv->pdata, &local);
    g_object_unref(launcher);
    if (!proc) {
        g_propagate_error(error, local);
        return NULL;
    }
    ProcessManager *pm = g_new0(ProcessManager, 1);
    pm->ref_count = 1; /* main reference held by caller */
    pm->proc = proc;
    pm->run = run;
    pm->output_cb = output_cb;
    pm->finished_cb = finished_cb;
    pm->user_data = user_data;
    pm->started_mono_ms = monotonic_ms();

    GInputStream *out_stream = g_subprocess_get_stdout_pipe(proc);
    GInputStream *err_stream = g_subprocess_get_stderr_pipe(proc);
    if (out_stream) {
        ReaderArgs *ra = g_new0(ReaderArgs, 1);
        ra->pm = pm;
        ra->stream = g_object_ref(out_stream);
        ra->is_stderr = FALSE;
        pm_ref(pm);
        pm->out_thread = g_thread_new("sqlmap-stdout", reader_thread, ra);
    }
    if (err_stream) {
        ReaderArgs *ra = g_new0(ReaderArgs, 1);
        ra->pm = pm;
        ra->stream = g_object_ref(err_stream);
        ra->is_stderr = TRUE;
        pm_ref(pm);
        pm->err_thread = g_thread_new("sqlmap-stderr", reader_thread, ra);
    }
    pm_ref(pm); /* monitor thread reference */
    pm->wait_thread = g_thread_new("sqlmap-wait", wait_thread, pm);
    return pm;
}

gboolean process_manager_cancel(ProcessManager *pm) {
    if (!pm || pm->finished || !pm->proc) return FALSE;
    if (pm->cancel_requested) return TRUE;
    pm->cancel_requested = TRUE;
#ifndef G_OS_WIN32
    g_subprocess_send_signal(pm->proc, SIGTERM);
#else
    g_subprocess_force_exit(pm->proc);
#endif
    /* If sqlmap does not exit promptly, force it after 3 seconds. */
    pm_ref(pm);
    pm->kill_timer_id = g_timeout_add_seconds(3, force_kill_cb, pm);
    return TRUE;
}

gboolean process_manager_is_running(ProcessManager *pm) {
    return pm && !pm->finished && pm->proc;
}

void process_manager_free(ProcessManager *pm) {
    if (!pm) return;
    if (!pm->finished) {
        /* Detach callbacks and the scan record so a late finish cannot touch
           freed UI state or a freed ScanRun. The process is terminated. */
        pm->output_cb = NULL;
        pm->finished_cb = NULL;
        pm->user_data = NULL;
        pm->run = NULL;
        process_manager_cancel(pm);
    }
    pm_unref(pm);
}

void process_manager_set_output_dir(ProcessManager *pm, const char *output_dir) {
    if (!pm || !output_dir) return;
    if (pm->run) {
        g_free(pm->run->output_dir);
        pm->run->output_dir = g_strdup(output_dir);
    }
}
