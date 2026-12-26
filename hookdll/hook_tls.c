/*
 * TLS (Schannel/SSPI), certificate and Authenticode hooks.
 *
 * Plaintext is captured before EncryptMessage (it encrypts in place) and
 * after DecryptMessage. Statically linked TLS stacks (OpenSSL etc.) do not
 * go through these exports and are not covered.
 */
#define SECURITY_WIN32
#include <windows.h>
#include <intrin.h>
#include <stdarg.h>
#include <sspi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <strsafe.h>
#include "hook_defs.h"
#include "jail_defs.h"
#include "eat_hook.h"
#include "ipc_client.h"

extern JailAction RemoraGetJailRaw(DWORD hook_id);
extern JailAction RemoraAskJail(DWORD hook_id, const char *extra_text, void *ret_addr);
extern JailAction RemoraEvalRules(DWORD hook_id, const char *str_field, UINT64 num_field);
extern int RemoraIsInHook(void);
extern void tls_set_in_hook(int val);
extern void *g_hook_handlers[];
extern IpcClient g_ipc;
extern void RemoraSendBuffer(DWORD hook_id, int buf_type, const void *data, DWORD data_len);

typedef SECURITY_STATUS (WINAPI *fn_InitSecCtx)(PCredHandle, PCtxtHandle, void *, ULONG, ULONG, ULONG,
    PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, ULONG *, PTimeStamp);
typedef SECURITY_STATUS (WINAPI *fn_EncryptMessage)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
typedef SECURITY_STATUS (WINAPI *fn_DecryptMessage)(PCtxtHandle, PSecBufferDesc, ULONG, ULONG *);
typedef PSecurityFunctionTableA (WINAPI *fn_InitSecurityInterfaceA)(void);
typedef PSecurityFunctionTableW (WINAPI *fn_InitSecurityInterfaceW)(void);
typedef BOOL (WINAPI *fn_CertVerifyPolicy)(LPCSTR, PCCERT_CHAIN_CONTEXT, PCERT_CHAIN_POLICY_PARA, PCERT_CHAIN_POLICY_STATUS);
typedef BOOL (WINAPI *fn_CertGetProp)(PCCERT_CONTEXT, DWORD, void *, DWORD *);
typedef LONG (WINAPI *fn_WinVerifyTrust)(HWND, GUID *, LPVOID);

static void send_log(DWORD hook_id, void *ret_addr, const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    StringCchVPrintfA(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    IPC_MSG_HEADER msg = {0};
    msg.msg_type = MSG_LOG_TEXT;
    msg.hook_id = hook_id;
    msg.tid = GetCurrentThreadId();
    msg.ret_addr = (UINT64)ret_addr;
    msg.extra_len = (DWORD)strlen(buf) + 1;
    IpcClientSend(&g_ipc, &msg, buf, msg.extra_len);
}

static JailAction policy(DWORD hook_id, const char *str, UINT64 num, const char *what, void *caller) {
    JailAction action = RemoraEvalRules(hook_id, str, num);
    if ((int)action < 0)
        action = RemoraGetJailRaw(hook_id);
    if (action == JAIL_ASK)
        action = RemoraAskJail(hook_id, what, caller);
    return action;
}

static void w2a(LPCWSTR in, char *out, int size) {
    out[0] = 0;
    if (in && !WideCharToMultiByte(CP_UTF8, 0, in, -1, out, size, NULL, NULL))
        out[size - 1] = 0;
}

static DWORD secbuf_data_size(PSecBufferDesc d) {
    DWORD total = 0;
    for (ULONG i = 0; d && i < d->cBuffers; i++)
        if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_DATA)
            total += d->pBuffers[i].cbBuffer;
    return total;
}

static void secbuf_capture(DWORD hook_id, int type, PSecBufferDesc d) {
    for (ULONG i = 0; d && i < d->cBuffers; i++)
        if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_DATA)
            RemoraSendBuffer(hook_id, type, d->pBuffers[i].pvBuffer, d->pBuffers[i].cbBuffer);
}

/* ==================== Schannel / SSPI ==================== */

static SECURITY_STATUS init_ctx(DWORD id, const char *name, const char *target, void *caller,
    PCredHandle cred, PCtxtHandle ctx, void *raw_target, ULONG req, ULONG r1, ULONG rep,
    PSecBufferDesc in, ULONG r2, PCtxtHandle new_ctx, PSecBufferDesc out, ULONG *attr, PTimeStamp exp) {
    fn_InitSecCtx orig = (fn_InitSecCtx)EatHookGetOriginal(id);
    char what[640];
    StringCchPrintfA(what, sizeof(what), "%s(target=\"%s\", flags=0x%X, %s)",
        name, target, req, ctx ? "continue" : "new");
    JailAction action = policy(id, target, req, what, caller);
    if (action >= JAIL_BLOCK) return SEC_E_INTERNAL_ERROR;
    SECURITY_STATUS ret = orig(cred, ctx, raw_target, req, r1, rep, in, r2, new_ctx, out, attr, exp);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        send_log(id, caller, "%s -> 0x%08X%s", what, (unsigned)ret,
            ret == SEC_E_OK ? " (handshake done)" :
            ret == SEC_I_CONTINUE_NEEDED ? " (continue)" : "");
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

static SECURITY_STATUS WINAPI hook_InitializeSecurityContextA(PCredHandle cred, PCtxtHandle ctx, SEC_CHAR *target,
    ULONG req, ULONG r1, ULONG rep, PSecBufferDesc in, ULONG r2, PCtxtHandle new_ctx,
    PSecBufferDesc out, ULONG *attr, PTimeStamp exp) {
    if (RemoraIsInHook())
        return ((fn_InitSecCtx)EatHookGetOriginal(HOOK_InitializeSecurityContextA))(
            cred, ctx, target, req, r1, rep, in, r2, new_ctx, out, attr, exp);
    return init_ctx(HOOK_InitializeSecurityContextA, "InitializeSecurityContextA", target ? target : "",
        _ReturnAddress(), cred, ctx, target, req, r1, rep, in, r2, new_ctx, out, attr, exp);
}

static SECURITY_STATUS WINAPI hook_InitializeSecurityContextW(PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR *target,
    ULONG req, ULONG r1, ULONG rep, PSecBufferDesc in, ULONG r2, PCtxtHandle new_ctx,
    PSecBufferDesc out, ULONG *attr, PTimeStamp exp) {
    if (RemoraIsInHook())
        return ((fn_InitSecCtx)EatHookGetOriginal(HOOK_InitializeSecurityContextW))(
            cred, ctx, target, req, r1, rep, in, r2, new_ctx, out, attr, exp);
    char name[512];
    w2a(target, name, sizeof(name));
    return init_ctx(HOOK_InitializeSecurityContextW, "InitializeSecurityContextW", name,
        _ReturnAddress(), cred, ctx, target, req, r1, rep, in, r2, new_ctx, out, attr, exp);
}

static SECURITY_STATUS WINAPI hook_EncryptMessage(PCtxtHandle ctx, ULONG qop, PSecBufferDesc msg, ULONG seq) {
    fn_EncryptMessage orig = (fn_EncryptMessage)EatHookGetOriginal(HOOK_EncryptMessage);
    if (RemoraIsInHook()) return orig(ctx, qop, msg, seq);
    void *caller = _ReturnAddress();
    DWORD len = secbuf_data_size(msg);
    char what[128];
    StringCchPrintfA(what, sizeof(what), "EncryptMessage(ctx=0x%I64X, %u bytes)", (UINT64)(UINT_PTR)ctx, len);
    JailAction action = policy(HOOK_EncryptMessage, "", len, what, caller);
    if (action >= JAIL_BLOCK) return SEC_E_INTERNAL_ERROR;
    if (action >= JAIL_LOG) {
        tls_set_in_hook(1);
        secbuf_capture(HOOK_EncryptMessage, BUFFER_INPUT, msg);
        tls_set_in_hook(0);
    }
    SECURITY_STATUS ret = orig(ctx, qop, msg, seq);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        send_log(HOOK_EncryptMessage, caller, "%s -> 0x%08X", what, (unsigned)ret);
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

static SECURITY_STATUS WINAPI hook_DecryptMessage(PCtxtHandle ctx, PSecBufferDesc msg, ULONG seq, ULONG *qop) {
    fn_DecryptMessage orig = (fn_DecryptMessage)EatHookGetOriginal(HOOK_DecryptMessage);
    if (RemoraIsInHook()) return orig(ctx, msg, seq, qop);
    void *caller = _ReturnAddress();
    char what[128];
    StringCchPrintfA(what, sizeof(what), "DecryptMessage(ctx=0x%I64X)", (UINT64)(UINT_PTR)ctx);
    JailAction action = policy(HOOK_DecryptMessage, "", secbuf_data_size(msg), what, caller);
    if (action >= JAIL_BLOCK) return SEC_E_INTERNAL_ERROR;
    SECURITY_STATUS ret = orig(ctx, msg, seq, qop);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        BOOL ok = (ret == SEC_E_OK || ret == SEC_I_RENEGOTIATE || ret == SEC_I_CONTEXT_EXPIRED);
        send_log(HOOK_DecryptMessage, caller, "%s -> 0x%08X, %u bytes", what, (unsigned)ret,
            ok ? secbuf_data_size(msg) : 0);
        if (ok)
            secbuf_capture(HOOK_DecryptMessage, BUFFER_OUTPUT, msg);
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

/*
 * InitSecurityInterface hands out a table of raw function pointers, which
 * bypasses EAT and IAT. Redirect the entries we care about in the table.
 */
static void patch_slot(void **slot, DWORD id) {
    void *handler = g_hook_handlers[id];
    if (!*slot || *slot == handler) return;
    EatHookSetOriginal(id, *slot);
    DWORD old;
    if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &old)) return;
    InterlockedExchangePointer(slot, handler);
    VirtualProtect(slot, sizeof(*slot), old, &old);
}

static PSecurityFunctionTableA WINAPI hook_InitSecurityInterfaceA(void) {
    PSecurityFunctionTableA t = ((fn_InitSecurityInterfaceA)EatHookGetOriginal(HOOK_InitSecurityInterfaceA))();
    if (!t || RemoraIsInHook()) return t;
    void *caller = _ReturnAddress();
    tls_set_in_hook(1);
    patch_slot((void **)&t->InitializeSecurityContextA, HOOK_InitializeSecurityContextA);
    patch_slot((void **)&t->EncryptMessage, HOOK_EncryptMessage);
    patch_slot((void **)&t->DecryptMessage, HOOK_DecryptMessage);
    if (RemoraGetJailRaw(HOOK_InitSecurityInterfaceA) >= JAIL_LOG)
        send_log(HOOK_InitSecurityInterfaceA, caller, "InitSecurityInterfaceA() -> 0x%I64X", (UINT64)(UINT_PTR)t);
    tls_set_in_hook(0);
    return t;
}

static PSecurityFunctionTableW WINAPI hook_InitSecurityInterfaceW(void) {
    PSecurityFunctionTableW t = ((fn_InitSecurityInterfaceW)EatHookGetOriginal(HOOK_InitSecurityInterfaceW))();
    if (!t || RemoraIsInHook()) return t;
    void *caller = _ReturnAddress();
    tls_set_in_hook(1);
    patch_slot((void **)&t->InitializeSecurityContextW, HOOK_InitializeSecurityContextW);
    patch_slot((void **)&t->EncryptMessage, HOOK_EncryptMessage);
    patch_slot((void **)&t->DecryptMessage, HOOK_DecryptMessage);
    if (RemoraGetJailRaw(HOOK_InitSecurityInterfaceW) >= JAIL_LOG)
        send_log(HOOK_InitSecurityInterfaceW, caller, "InitSecurityInterfaceW() -> 0x%I64X", (UINT64)(UINT_PTR)t);
    tls_set_in_hook(0);
    return t;
}

/* ==================== Certificates ==================== */

static BOOL WINAPI hook_CertVerifyCertificateChainPolicy(LPCSTR oid, PCCERT_CHAIN_CONTEXT chain,
    PCERT_CHAIN_POLICY_PARA para, PCERT_CHAIN_POLICY_STATUS status) {
    fn_CertVerifyPolicy orig = (fn_CertVerifyPolicy)EatHookGetOriginal(HOOK_CertVerifyCertificateChainPolicy);
    if (RemoraIsInHook()) return orig(oid, chain, para, status);
    void *caller = _ReturnAddress();
    char oid_str[64], server[256] = "", what[448];
    if ((ULONG_PTR)oid <= 0xFFFF)
        StringCchPrintfA(oid_str, sizeof(oid_str), "%s%u",
            oid == CERT_CHAIN_POLICY_SSL ? "SSL:" : "#", (unsigned)(ULONG_PTR)oid);
    else
        StringCchCopyNA(oid_str, sizeof(oid_str), oid, sizeof(oid_str) - 1);
    if (oid == CERT_CHAIN_POLICY_SSL && para && para->pvExtraPolicyPara)
        w2a(((HTTPSPolicyCallbackData *)para->pvExtraPolicyPara)->pwszServerName, server, sizeof(server));
    StringCchPrintfA(what, sizeof(what), "CertVerifyCertificateChainPolicy(%s, server=\"%s\")", oid_str, server);
    JailAction action = policy(HOOK_CertVerifyCertificateChainPolicy, server, 0, what, caller);
    if (action >= JAIL_BLOCK) return FALSE;
    BOOL ret = orig(oid, chain, para, status);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        send_log(HOOK_CertVerifyCertificateChainPolicy, caller, "%s -> %s, policy_error=0x%08X",
            what, ret ? "TRUE" : "FALSE", (ret && status) ? status->dwError : 0);
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

static const char *cert_prop_name(DWORD prop) {
    switch (prop) {
    case 3:   return "SHA1_HASH";
    case 4:   return "MD5_HASH";
    case 15:  return "SIGNATURE_HASH";
    case 20:  return "KEY_IDENTIFIER";
    case 25:  return "SUBJECT_PUBLIC_KEY_MD5_HASH";
    case 107: return "SHA256_HASH";
    default:  return NULL;
    }
}

static BOOL WINAPI hook_CertGetCertificateContextProperty(PCCERT_CONTEXT cert, DWORD prop, void *data, DWORD *size) {
    fn_CertGetProp orig = (fn_CertGetProp)EatHookGetOriginal(HOOK_CertGetCertificateContextProperty);
    if (RemoraIsInHook()) return orig(cert, prop, data, size);
    void *caller = _ReturnAddress();
    const char *name = cert_prop_name(prop);
    char what[128];
    StringCchPrintfA(what, sizeof(what), "CertGetCertificateContextProperty(%s, id=%u)", name ? name : "other", prop);
    JailAction action = policy(HOOK_CertGetCertificateContextProperty, name ? name : "", prop, what, caller);
    if (action >= JAIL_BLOCK) return FALSE;
    BOOL ret = orig(cert, prop, data, size);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        /* Fingerprints are short: put them straight into the log line. */
        char hex[2 * 64 + 1] = "";
        if (ret && name && data && size && *size <= 64)
            for (DWORD i = 0; i < *size; i++)
                StringCchPrintfA(hex + i * 2, 3, "%02X", ((BYTE *)data)[i]);
        send_log(HOOK_CertGetCertificateContextProperty, caller, "%s -> %s%s%s",
            what, ret ? "TRUE" : "FALSE", hex[0] ? ", " : "", hex);
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

/* ==================== Authenticode ==================== */

static LONG WINAPI hook_WinVerifyTrust(HWND hwnd, GUID *action_id, LPVOID data) {
    fn_WinVerifyTrust orig = (fn_WinVerifyTrust)EatHookGetOriginal(HOOK_WinVerifyTrust);
    if (RemoraIsInHook()) return orig(hwnd, action_id, data);
    void *caller = _ReturnAddress();
    WINTRUST_DATA *wd = (WINTRUST_DATA *)data;
    char path[MAX_PATH * 2] = "", what[MAX_PATH * 2 + 64];
    if (wd && wd->dwUnionChoice == WTD_CHOICE_FILE && wd->pFile)
        w2a(wd->pFile->pcwszFilePath, path, sizeof(path));
    StringCchPrintfA(what, sizeof(what), "WinVerifyTrust(\"%s\", state=%u)", path, wd ? wd->dwStateAction : 0);
    JailAction action = policy(HOOK_WinVerifyTrust, path, 0, what, caller);
    if (action >= JAIL_BLOCK) return (LONG)0x800B010BL; /* TRUST_E_FAIL */
    LONG ret = orig(hwnd, action_id, data);
    if (action >= JAIL_LOG) {
        DWORD err = GetLastError();
        tls_set_in_hook(1);
        send_log(HOOK_WinVerifyTrust, caller, "%s -> 0x%08X%s", what, (unsigned)ret, ret == 0 ? " (trusted)" : "");
        tls_set_in_hook(0);
        SetLastError(err);
    }
    return ret;
}

void RegisterTlsHooks(void) {
    g_hook_handlers[HOOK_InitializeSecurityContextA] = hook_InitializeSecurityContextA;
    g_hook_handlers[HOOK_InitializeSecurityContextW] = hook_InitializeSecurityContextW;
    g_hook_handlers[HOOK_EncryptMessage] = hook_EncryptMessage;
    g_hook_handlers[HOOK_DecryptMessage] = hook_DecryptMessage;
    g_hook_handlers[HOOK_InitSecurityInterfaceA] = hook_InitSecurityInterfaceA;
    g_hook_handlers[HOOK_InitSecurityInterfaceW] = hook_InitSecurityInterfaceW;
    g_hook_handlers[HOOK_CertVerifyCertificateChainPolicy] = hook_CertVerifyCertificateChainPolicy;
    g_hook_handlers[HOOK_CertGetCertificateContextProperty] = hook_CertGetCertificateContextProperty;
    g_hook_handlers[HOOK_WinVerifyTrust] = hook_WinVerifyTrust;
}
