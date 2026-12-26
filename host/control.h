#ifndef CONTROL_H
#define CONTROL_H

#include <windows.h>
#include "ipc_common.h"
#include "modmap.h"

/*
 * Local control channel for scripts and assistants. Off unless Remora is
 * started with --control. One request per connection: a single line of
 * tab-separated fields in, a single line of JSON out. See docs/ASSISTANT.md.
 *
 * Everything except the pipe thread runs on the UI thread, so the event
 * store needs no locking.
 */
#define CONTROL_DEFAULT_PIPE "remora_control"
#define CONTROL_MAX_FIELDS   10

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    BOOL   failed;
} StrBuf;

void SbAppend(StrBuf *sb, const char *text);
void SbFmt(StrBuf *sb, const char *fmt, ...);
void SbJson(StrBuf *sb, const char *text);           /* quoted and escaped */
void SbHex(StrBuf *sb, const void *data, size_t len); /* bare hex digits */

typedef struct {
    char  *fields[CONTROL_MAX_FIELDS];
    int    count;
    StrBuf out;
} ControlRequest;

/* The window receives msg_id with lParam = ControlRequest* via SendMessage. */
BOOL ControlStart(HWND hWnd, UINT msg_id, const char *pipe_name);
BOOL ControlEnabled(void);

/* module is "" when the caller belongs to no known module */
void ControlRecordIpc(const IPC_MSG_HEADER *hdr, const void *extra, const char *module, UINT64 rva,
                      BOOL dynamic);
void ControlRecordInfo(const char *type, const char *text);
UINT64 ControlLastSeq(void);
/* api: exact name or "" for all; type: event type or "" for all. */
void ControlWriteEvents(StrBuf *sb, UINT64 since, DWORD max, const char *api, const char *type);

#endif
