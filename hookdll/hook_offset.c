/*
 * User-defined hooks on internal functions (not exports), given by module+offset
 * or by a byte signature. Each installs an inline hook whose generated stub
 * captures the four register arguments and the caller, reports them, then
 * continues into the original function via the engine's trampoline.
 *
 * Config: remora_hooks.ini next to hookdll.dll, or the path in REMORA_HOOKS.
 * One hook per line:
 *     module+0xRVA   [name=LABEL] [args=N]
 *     module:sig=AA BB ?? CC   [name=LABEL] [args=N]
 *   module empty or "exe"/"main" means the target executable itself.
 * Lines starting with ; or # are comments. Only 64-bit register args (max 4)
 * are captured; stack arguments and return values are not.
 */
#include <windows.h>
#include <intrin.h>
#include <strsafe.h>
#include "hookengine.h"
#include "ipc_client.h"
#include "hook_defs.h"

extern IpcClient g_ipc;
extern void tls_set_in_hook(int val);
extern int RemoraIsInHook(void);
extern void send_diag_ex(const char *text);   /* defined in dllmain.c */

#define OFFSET_HOOK_MAX 64
#define OFFSET_ARGS_MAX 4

typedef struct {
    char   label[64];
    int    arg_count;
    InlineHook hook;
} OffsetHook;

static OffsetHook g_offhooks[OFFSET_HOOK_MAX];
static int g_offhook_count;
static BYTE *g_stub_page;
static DWORD g_stub_used;

/* Called from each generated stub. args points at [rcx,rdx,r8,r9]. */
void OffsetHookLog(UINT64 index, UINT64 *args, void *caller) {
    if (RemoraIsInHook()) return;
    if (index >= (UINT64)g_offhook_count) return;
    tls_set_in_hook(1);
    OffsetHook *h = &g_offhooks[index];
    char text[320];
    int pos = 0;
    StringCchPrintfA(text, sizeof(text), "%s(", h->label);
    pos = (int)strlen(text);
    for (int i = 0; i < h->arg_count && i < OFFSET_ARGS_MAX; i++) {
        StringCchPrintfA(text + pos, sizeof(text) - pos, "%sarg%d=0x%I64X",
            i ? ", " : "", i, args[i]);
        pos = (int)strlen(text);
    }
    StringCchCatA(text, sizeof(text), ")");

    IPC_MSG_HEADER msg = {0};
    msg.msg_type = MSG_LOG_TEXT;
    msg.hook_id = HOOK_COUNT;        /* sentinel: host shows it, no category/jail */
    msg.tid = GetCurrentThreadId();
    msg.ret_addr = (UINT64)caller;
    msg.extra_len = (DWORD)strlen(text) + 1;
    IpcClientSend(&g_ipc, &msg, text, msg.extra_len);
    tls_set_in_hook(0);
}

/* Write the capture stub for hook `index` at `s`, continuing to `tramp`. */
#define STUB_SLOT 0x70
static void emit_stub_at(BYTE *s, int index, void *tramp) {
    DWORD o = 0;
    #define EMIT(...) do { const BYTE b_[] = { __VA_ARGS__ }; memcpy(s + o, b_, sizeof(b_)); o += sizeof(b_); } while (0)
    EMIT(0x48, 0x83, 0xEC, 0x48);                 /* sub rsp, 0x48          */
    EMIT(0x48, 0x89, 0x4C, 0x24, 0x28);           /* mov [rsp+0x28], rcx    */
    EMIT(0x48, 0x89, 0x54, 0x24, 0x30);           /* mov [rsp+0x30], rdx    */
    EMIT(0x4C, 0x89, 0x44, 0x24, 0x38);           /* mov [rsp+0x38], r8     */
    EMIT(0x4C, 0x89, 0x4C, 0x24, 0x40);           /* mov [rsp+0x40], r9     */
    EMIT(0x48, 0xB9); *(UINT64 *)(s + o) = (UINT64)(unsigned)index; o += 8;  /* mov rcx, index */
    EMIT(0x48, 0x8D, 0x54, 0x24, 0x28);           /* lea rdx, [rsp+0x28]    */
    EMIT(0x4C, 0x8B, 0x44, 0x24, 0x48);           /* mov r8, [rsp+0x48]  (caller) */
    EMIT(0x48, 0xB8); *(UINT64 *)(s + o) = (UINT64)(UINT_PTR)OffsetHookLog; o += 8; /* mov rax, OffsetHookLog */
    EMIT(0xFF, 0xD0);                             /* call rax               */
    EMIT(0x48, 0x8B, 0x4C, 0x24, 0x28);           /* mov rcx, [rsp+0x28]    */
    EMIT(0x48, 0x8B, 0x54, 0x24, 0x30);           /* mov rdx, [rsp+0x30]    */
    EMIT(0x4C, 0x8B, 0x44, 0x24, 0x38);           /* mov r8, [rsp+0x38]     */
    EMIT(0x4C, 0x8B, 0x4C, 0x24, 0x40);           /* mov r9, [rsp+0x40]     */
    EMIT(0x48, 0x83, 0xC4, 0x48);                 /* add rsp, 0x48          */
    EMIT(0x48, 0xB8); *(UINT64 *)(s + o) = (UINT64)(UINT_PTR)tramp; o += 8;  /* mov rax, tramp */
    EMIT(0xFF, 0xE0);                             /* jmp rax                */
    #undef EMIT
}

/* Parse "AA BB ?? CC" into bytes + mask; returns length or 0 on error. */
static int parse_sig(const char *s, BYTE *pat, BYTE *mask, int max) {
    int n = 0;
    while (*s && n < max) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        if (s[0] == '?' ) {
            pat[n] = 0; mask[n] = 0; n++;
            s++; if (*s == '?') s++;
            continue;
        }
        unsigned v;
        if (sscanf(s, "%2x", &v) != 1) return 0;
        pat[n] = (BYTE)v; mask[n] = 1; n++;
        s += 2;
    }
    return n;
}

/* Scan a module's committed executable pages for the pattern. */
static BYTE *scan_module(HMODULE mod, const BYTE *pat, const BYTE *mask, int len) {
    if (!mod || len <= 0) return NULL;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *base = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    BYTE *end = base + nt->OptionalHeader.SizeOfImage;
    for (BYTE *p = base; p < end; ) {
        if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        BYTE *region_end = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
        BOOL exec = mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
        if (exec) {
            BYTE *stop = region_end < end ? region_end : end;
            for (BYTE *q = (BYTE *)mbi.BaseAddress; q + len <= stop; q++) {
                int i = 0;
                for (; i < len; i++)
                    if (mask[i] && q[i] != pat[i]) break;
                if (i == len) return q;
            }
        }
        p = region_end;
    }
    return NULL;
}

static void trim(char *s) {
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
}

/* value of key=... in a line fragment, written to out; returns TRUE if found. */
static BOOL opt(const char *line, const char *key, char *out, int outsz) {
    char pat[32];
    StringCchPrintfA(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(line, pat);
    if (!p) return FALSE;
    p += strlen(pat);
    int n = 0;
    while (*p && *p != ' ' && *p != '\t' && n < outsz - 1) out[n++] = *p++;
    out[n] = 0;
    return TRUE;
}

static void install_line(char *line) {
    trim(line);
    if (!line[0] || line[0] == ';' || line[0] == '#') return;
    if (g_offhook_count >= OFFSET_HOOK_MAX) return;

    char modname[128] = "";
    void *addr = NULL;
    char buf[64];

    /* module is the text up to '+' or ':' */
    char *plus = strchr(line, '+');
    char *sig = strstr(line, ":sig=");
    if (sig) {
        int mlen = (int)(sig - line);
        if (mlen >= (int)sizeof(modname)) mlen = sizeof(modname) - 1;
        memcpy(modname, line, mlen); modname[mlen] = 0;
        trim(modname);
        char sigtext[256];
        StringCchCopyA(sigtext, sizeof(sigtext), sig + 5);
        char *sp = strstr(sigtext, " name="); if (sp) *sp = 0;
        sp = strstr(sigtext, " args="); if (sp) *sp = 0;
        BYTE pat[128], mask[128];
        int len = parse_sig(sigtext, pat, mask, sizeof(pat));
        HMODULE mod = (!modname[0] || !_stricmp(modname, "exe") || !_stricmp(modname, "main"))
            ? GetModuleHandleA(NULL) : GetModuleHandleA(modname);
        addr = scan_module(mod, pat, mask, len);
    } else if (plus) {
        int mlen = (int)(plus - line);
        if (mlen >= (int)sizeof(modname)) mlen = sizeof(modname) - 1;
        memcpy(modname, line, mlen); modname[mlen] = 0;
        trim(modname);
        UINT64 off = _strtoui64(plus + 1, NULL, 0);
        HMODULE mod = (!modname[0] || !_stricmp(modname, "exe") || !_stricmp(modname, "main"))
            ? GetModuleHandleA(NULL) : GetModuleHandleA(modname);
        if (mod) addr = (BYTE *)mod + off;
    } else {
        return;
    }

    OffsetHook *h = &g_offhooks[g_offhook_count];
    memset(h, 0, sizeof(*h));
    h->arg_count = opt(line, "args", buf, sizeof(buf)) ? atoi(buf) : OFFSET_ARGS_MAX;
    if (h->arg_count < 0) h->arg_count = 0;
    if (h->arg_count > OFFSET_ARGS_MAX) h->arg_count = OFFSET_ARGS_MAX;
    if (opt(line, "name", buf, sizeof(buf)))
        StringCchCopyA(h->label, sizeof(h->label), buf);
    else
        StringCchPrintfA(h->label, sizeof(h->label), "%s+0x%p",
            modname[0] ? modname : "exe", addr);

    char diag[256];
    if (!addr) {
        StringCchPrintfA(diag, sizeof(diag), "[diag] OffsetHook: could not resolve '%s'", line);
        send_diag_ex(diag);
        return;
    }
    /* Reserve a stub slot, install the inline hook pointing at it, then write
       the stub now that the trampoline to continue to is known. */
    if (g_stub_used + STUB_SLOT > 0x1000) { send_diag_ex("[diag] OffsetHook: stub page full"); return; }
    BYTE *stub = g_stub_page + g_stub_used;
    g_stub_used += STUB_SLOT;
    if (!HookEngineInstall(&h->hook, addr, stub)) {
        StringCchPrintfA(diag, sizeof(diag), "[diag] OffsetHook: install failed at %p (%s)", addr, h->label);
        send_diag_ex(diag);
        g_stub_used -= STUB_SLOT;
        return;
    }
    emit_stub_at(stub, g_offhook_count, HookEngineGetOriginal(&h->hook));
    FlushInstructionCache(GetCurrentProcess(), stub, STUB_SLOT);
    StringCchPrintfA(diag, sizeof(diag), "[diag] OffsetHook: %s @ %p (args=%d)",
        h->label, addr, h->arg_count);
    send_diag_ex(diag);
    g_offhook_count++;
    /* Tell the host this stub memory is ours (hidden-code scan). */
    StringCchPrintfA(diag, sizeof(diag), "[diag] OwnMemory: 0x%I64X", (UINT64)(UINT_PTR)stub);
    send_diag_ex(diag);
}

void InstallOffsetHooks(void) {
    char path[MAX_PATH];
    if (!GetEnvironmentVariableA("REMORA_HOOKS", path, sizeof(path))) {
        HMODULE self = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)InstallOffsetHooks, &self);
        GetModuleFileNameA(self, path, sizeof(path));
        char *slash = strrchr(path, '\\');
        if (slash) StringCchCopyA(slash + 1, sizeof(path) - (slash + 1 - path), "remora_hooks.ini");
    }
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;

    g_stub_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_stub_page) { CloseHandle(f); return; }

    char buf[8192];
    DWORD got = 0;
    ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(f);
    buf[got] = 0;

    char diag[64];
    StringCchPrintfA(diag, sizeof(diag), "[diag] OffsetHooks: reading %s", path);
    send_diag_ex(diag);

    char *line = buf, *nl;
    while (line && *line) {
        nl = strchr(line, '\n');
        if (nl) *nl = 0;
        install_line(line);
        line = nl ? nl + 1 : NULL;
    }
}
