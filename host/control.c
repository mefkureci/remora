#include "control.h"
#include "hook_defs.h"
#include <sddl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONTROL_LINE_MAX   8192
#define EVENT_SLOTS        20000
#define EVENT_BYTES_MAX    (64u * 1024 * 1024)
#define REPLY_BYTES_MAX    (1024u * 1024)

/* ------------------------------------------------------------------ */
/* String builder / JSON                                                */
/* ------------------------------------------------------------------ */

static BOOL sb_reserve(StrBuf *sb, size_t extra) {
    if (sb->failed) return FALSE;
    if (sb->len + extra + 1 <= sb->cap) return TRUE;
    size_t cap = sb->cap ? sb->cap : 1024;
    while (cap < sb->len + extra + 1) cap *= 2;
    char *p = (char *)realloc(sb->data, cap);
    if (!p) { sb->failed = TRUE; return FALSE; }
    sb->data = p;
    sb->cap = cap;
    return TRUE;
}

static void sb_put(StrBuf *sb, const char *data, size_t len) {
    if (!sb_reserve(sb, len)) return;
    memcpy(sb->data + sb->len, data, len);
    sb->len += len;
    sb->data[sb->len] = 0;
}

void SbAppend(StrBuf *sb, const char *text) { sb_put(sb, text, strlen(text)); }

void SbFmt(StrBuf *sb, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf(tmp, sizeof(tmp) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) n = sizeof(tmp) - 1;
    sb_put(sb, tmp, (size_t)n);
}

void SbJson(StrBuf *sb, const char *text) {
    sb_put(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[2] = { '\\', (char)*p };
            sb_put(sb, esc, 2);
        } else if (*p < 0x20) {
            SbFmt(sb, "\\u%04x", *p);
        } else {
            sb_put(sb, (const char *)p, 1);
        }
    }
    sb_put(sb, "\"", 1);
}

void SbHex(StrBuf *sb, const void *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    const BYTE *p = (const BYTE *)data;
    if (!sb_reserve(sb, len * 2)) return;
    for (size_t i = 0; i < len; i++) {
        sb->data[sb->len++] = digits[p[i] >> 4];
        sb->data[sb->len++] = digits[p[i] & 15];
    }
    sb->data[sb->len] = 0;
}

/* ------------------------------------------------------------------ */
/* Event store: ring of recent events, addressed by sequence number     */
/* ------------------------------------------------------------------ */

typedef struct {
    UINT64 seq;
    IPC_MSG_HEADER hdr;
    const char *type;
    BYTE *data;          /* NUL-terminated copy */
    DWORD len;
    char module[MODMAP_NAME_MAX];   /* of the caller; "" if none */
    UINT64 rva;
    BOOL dynamic;                   /* caller is code outside any image */
} ControlEvent;

static ControlEvent *g_events;
static UINT64 g_first_seq = 1;   /* oldest event still stored */
static UINT64 g_next_seq = 1;
static size_t g_event_bytes;
static BOOL g_enabled;

BOOL ControlEnabled(void) { return g_enabled; }
UINT64 ControlLastSeq(void) { return g_next_seq - 1; }

static void drop_oldest(void) {
    ControlEvent *e = &g_events[g_first_seq % EVENT_SLOTS];
    g_event_bytes -= e->len;
    free(e->data);
    e->data = NULL;
    g_first_seq++;
}

static void record(const char *type, const IPC_MSG_HEADER *hdr, const void *data, DWORD len,
                   const char *module, UINT64 rva, BOOL dynamic) {
    if (!g_enabled) return;
    BYTE *copy = (BYTE *)malloc((size_t)len + 1);
    if (!copy) return;
    if (len) memcpy(copy, data, len);
    copy[len] = 0;
    while (g_next_seq - g_first_seq >= EVENT_SLOTS ||
           (g_first_seq < g_next_seq && g_event_bytes + len > EVENT_BYTES_MAX))
        drop_oldest();
    ControlEvent *e = &g_events[g_next_seq % EVENT_SLOTS];
    memset(e, 0, sizeof(*e));
    e->seq = g_next_seq++;
    if (hdr) e->hdr = *hdr;
    else e->hdr.hook_id = HOOK_COUNT;
    e->type = type;
    e->data = copy;
    e->len = len;
    lstrcpynA(e->module, module, sizeof(e->module));
    e->rva = rva;
    e->dynamic = dynamic;
    g_event_bytes += len;
}

void ControlRecordInfo(const char *type, const char *text) {
    record(type, NULL, text, (DWORD)strlen(text), "", 0, FALSE);
}

void ControlRecordIpc(const IPC_MSG_HEADER *hdr, const void *extra, const char *module, UINT64 rva, BOOL dynamic) {
    const char *type;
    switch (hdr->msg_type) {
    case MSG_HOOK_CALL:      type = "call"; break;
    case MSG_LOG_TEXT:       type = "call"; break;
    case MSG_HOOK_RETURN:    type = "return"; break;
    case MSG_HOOK_BUFFER:    type = "buffer"; break;
    case MSG_JAIL_ASK:       type = "ask"; break;
    case MSG_HOOK_CALLSTACK: type = "stack"; break;
    case MSG_HOOK_READY:     type = "ready"; break;
    case MSG_DLL_LOADED:
        type = (extra && hdr->extra_len > 6 && memcmp(extra, "[diag]", 6) == 0) ? "diag" : "dll";
        break;
    default: return;
    }
    record(type, hdr, extra, extra ? hdr->extra_len : 0, module, rva, dynamic);
}

static void write_event(StrBuf *sb, const ControlEvent *e) {
    const IPC_MSG_HEADER *h = &e->hdr;
    SbFmt(sb, "{\"seq\":%I64u,\"type\":\"%s\"", e->seq, e->type);
    if (h->hook_id < HOOK_DEF_COUNT && h->msg_type != MSG_DLL_LOADED && h->msg_type != MSG_HOOK_READY)
        SbFmt(sb, ",\"api\":\"%s\"", g_hook_defs[h->hook_id].api_name);
    if (h->tid) SbFmt(sb, ",\"tid\":%u", h->tid);
    if (h->ret_addr) {
        SbFmt(sb, ",\"caller\":\"0x%I64X\"", h->ret_addr);
        if (e->module[0]) {
            SbAppend(sb, ",\"module\":");
            SbJson(sb, e->module);
            SbFmt(sb, ",\"rva\":\"0x%I64X\"", e->rva);
        } else {
            SbFmt(sb, ",\"module\":null,\"no_module\":\"%s\"", e->dynamic ? "dynamic" : "gone");
        }
    }
    if (h->msg_type == MSG_HOOK_BUFFER) {
        SbFmt(sb, ",\"direction\":\"%s\",\"total\":%I64u,\"captured\":%u,\"hex\":\"",
            h->args[0] == BUFFER_INPUT ? "input" : h->args[0] == BUFFER_OUTPUT ? "output" : "key",
            h->args[1], e->len);
        SbHex(sb, e->data, e->len);
        SbAppend(sb, "\"");
    } else if (h->msg_type == MSG_HOOK_CALLSTACK) {
        SbAppend(sb, ",\"frames\":[");
        for (DWORD i = 0; i < e->len / sizeof(UINT64); i++) {
            UINT64 addr;
            memcpy(&addr, e->data + i * sizeof(addr), sizeof(addr));
            SbFmt(sb, "%s\"0x%I64X\"", i ? "," : "", addr);
        }
        SbAppend(sb, "]");
    } else {
        if (h->msg_type == MSG_HOOK_CALL) {
            SbAppend(sb, ",\"args\":[");
            for (DWORD i = 0; i < h->arg_count && i < IPC_MAX_ARGS; i++)
                SbFmt(sb, "%s\"0x%I64X\"", i ? "," : "", h->args[i]);
            SbAppend(sb, "]");
        }
        if (h->msg_type == MSG_HOOK_RETURN) SbFmt(sb, ",\"value\":\"0x%I64X\"", h->ret_value);
        if (h->msg_type == MSG_DLL_LOADED && h->args[0]) SbFmt(sb, ",\"base\":\"0x%I64X\"", h->args[0]);
        if (e->len) {
            SbAppend(sb, ",\"text\":");
            SbJson(sb, (const char *)e->data);
        }
    }
    SbAppend(sb, "}");
}

void ControlWriteEvents(StrBuf *sb, UINT64 since, DWORD max, const char *api, const char *type) {
    UINT64 seq = since + 1;
    UINT64 lost = 0;
    if (seq < g_first_seq) { lost = g_first_seq - seq; seq = g_first_seq; }
    DWORD n = 0;
    SbAppend(sb, "\"events\":[");
    for (; seq < g_next_seq && n < max && sb->len < REPLY_BYTES_MAX; seq++) {
        const ControlEvent *e = &g_events[seq % EVENT_SLOTS];
        if (type[0] ? strcmp(type, e->type) != 0 : strcmp("diag", e->type) == 0) continue;
        if (api[0] && (e->hdr.hook_id >= HOOK_DEF_COUNT ||
                       _stricmp(api, g_hook_defs[e->hdr.hook_id].api_name) != 0)) continue;
        if (n++) SbAppend(sb, ",");
        write_event(sb, e);
    }
    /* next = pass as "since" to continue; more = stored events remain */
    SbFmt(sb, "],\"next\":%I64u,\"more\":%s,\"lost\":%I64u",
        seq - 1, seq < g_next_seq ? "true" : "false", lost);
}

/* ------------------------------------------------------------------ */
/* Pipe server                                                          */
/* ------------------------------------------------------------------ */

static HWND g_ctl_wnd;
static UINT g_ctl_msg;
static HANDLE g_ctl_pipe;

static void serve_one(void) {
    char line[CONTROL_LINE_MAX];
    DWORD len = 0, got;
    char *nl = NULL;
    while (len < sizeof(line) - 1) {
        if (!ReadFile(g_ctl_pipe, line + len, sizeof(line) - 1 - len, &got, NULL) || got == 0) return;
        len += got;
        line[len] = 0;
        if ((nl = strchr(line, '\n')) != NULL) break;
    }
    ControlRequest req = {0};
    if (!nl) {
        SbAppend(&req.out, "{\"ok\":false,\"error\":\"request too long\"}");
    } else {
        *nl = 0;
        if (nl > line && nl[-1] == '\r') nl[-1] = 0;
        char *p = line;
        while (req.count < CONTROL_MAX_FIELDS) {
            req.fields[req.count++] = p;
            p = strchr(p, '\t');
            if (!p) break;
            *p++ = 0;
        }
        for (int i = req.count; i < CONTROL_MAX_FIELDS; i++) req.fields[i] = "";
        SendMessage(g_ctl_wnd, g_ctl_msg, 0, (LPARAM)&req);
    }
    if (req.out.failed || !req.out.data) {
        static const char oom[] = "{\"ok\":false,\"error\":\"no reply\"}\n";
        WriteFile(g_ctl_pipe, oom, sizeof(oom) - 1, &got, NULL);
    } else {
        SbAppend(&req.out, "\n");
        for (size_t off = 0; off < req.out.len; off += got) {
            size_t n = req.out.len - off;
            if (n > 65536) n = 65536;
            if (!WriteFile(g_ctl_pipe, req.out.data + off, (DWORD)n, &got, NULL) || got == 0) break;
        }
    }
    FlushFileBuffers(g_ctl_pipe);
    free(req.out.data);
}

static DWORD WINAPI control_thread(LPVOID param) {
    (void)param;
    for (;;) {
        if (ConnectNamedPipe(g_ctl_pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED)
            serve_one();
        else
            Sleep(10);
        DisconnectNamedPipe(g_ctl_pipe);
    }
}

BOOL ControlStart(HWND hWnd, UINT msg_id, const char *pipe_name) {
    char full[160];
    _snprintf(full, sizeof(full) - 1, "\\\\.\\pipe\\%s", pipe_name);
    full[sizeof(full) - 1] = 0;

    /* Current user only, local machine only, and fail if the name is taken. */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
        return FALSE;
    g_ctl_pipe = CreateNamedPipeA(full, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 65536, 65536, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    if (g_ctl_pipe == INVALID_HANDLE_VALUE) return FALSE;

    g_events = (ControlEvent *)calloc(EVENT_SLOTS, sizeof(ControlEvent));
    if (!g_events) { CloseHandle(g_ctl_pipe); return FALSE; }
    g_ctl_wnd = hWnd;
    g_ctl_msg = msg_id;
    g_enabled = TRUE;
    HANDLE t = CreateThread(NULL, 0, control_thread, NULL, 0, NULL);
    if (!t) { g_enabled = FALSE; CloseHandle(g_ctl_pipe); return FALSE; }
    CloseHandle(t);
    return TRUE;
}
