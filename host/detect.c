#include "detect.h"
#include "lang.h"
#include <stdio.h>
#include <string.h>

const char *DetectConfidenceName(DetectConfidence c) {
    switch (c) {
    case DETECT_HIGH:   return "high";
    case DETECT_MEDIUM: return "medium";
    default:            return "low";
    }
}

static DWORD hook_calls(const SummaryAccumulator *acc, int id) {
    return (id >= 0 && id < HOOK_COUNT) ? acc->calls_per_hook[id] : 0;
}

/* Registry writes into the certificate stores that hold trusted roots. Adding a
   root there is how a tool makes its own TLS interception look trusted. */
static BOOL cert_root_written(const SummaryAccumulator *acc) {
    /* Installing a root creates a leaf keyed by the certificate's thumbprint,
       e.g. ...\\SystemCertificates\\ROOT\\Certificates\\<40 hex>. Ordinary
       Schannel validation only opens the "Certificates" container itself, with
       no leaf under it, so the trailing "Certificates\\" is what tells an
       installed certificate apart from normal chain building.
       Blind spot: a program that opens the store by handle and then creates the
       leaf by a relative name leaves only "<thumbprint>" in the log, with no
       store path to match -- that case is not caught here. */
    for (int i = 0; i < acc->reg_count; i++) {
        const SummaryRegEntry *r = &acc->regs[i];
        const char *k = r->key;
        if (r->set_count == 0 && r->create_count == 0) continue;
        if (!strstr(k, "SystemCertificates")) continue;
        if (strstr(k, "\\ROOT\\Certificates\\") || strstr(k, "\\Root\\Certificates\\") ||
            strstr(k, "\\AuthRoot\\Certificates\\") || strstr(k, "\\CA\\Certificates\\") ||
            strstr(k, "\\Disallowed\\Certificates\\"))
            return TRUE;
    }
    return FALSE;
}

static BOOL persistence_key(const SummaryAccumulator *acc) {
    for (int i = 0; i < acc->reg_count; i++) {
        const SummaryRegEntry *r = &acc->regs[i];
        if (r->set_count == 0 && r->create_count == 0) continue;
        if (strstr(r->key, "\\Run") || strstr(r->key, "\\RunOnce") || strstr(r->key, "\\Services"))
            return TRUE;
    }
    return FALSE;
}

static BOOL dropped_to_temp(const SummaryAccumulator *acc) {
    for (int i = 0; i < acc->file_count; i++) {
        if (acc->files[i].write_count == 0) continue;
        const char *p = acc->files[i].path;
        if (strstr(p, "Temp") || strstr(p, "temp") || strstr(p, "AppData"))
            return TRUE;
    }
    return FALSE;
}

static int total_file_deletes(const SummaryAccumulator *acc) {
    int n = 0;
    for (int i = 0; i < acc->file_count; i++) n += acc->files[i].delete_count;
    return n;
}

static int total_file_writes(const SummaryAccumulator *acc) {
    int n = 0;
    for (int i = 0; i < acc->file_count; i++) n += acc->files[i].write_count;
    return n;
}

static DetectFinding *add(DetectFinding *out, int *n, int max, const char *id,
                          const char *title, DetectConfidence conf) {
    if (*n >= max) return NULL;
    DetectFinding *f = &out[(*n)++];
    memset(f, 0, sizeof(*f));
    f->id = id;
    f->title = title;
    f->confidence = conf;
    return f;
}

static void ev(DetectFinding *f, const char *fmt, ...) {
    if (!f || f->evidence_count >= DETECT_MAX_EVIDENCE) return;
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf(f->evidence[f->evidence_count], sizeof(f->evidence[0]) - 1, fmt, ap);
    va_end(ap);
    f->evidence[f->evidence_count][sizeof(f->evidence[0]) - 1] = 0;
    f->evidence_count++;
}

int DetectRun(const SummaryAccumulator *acc, DetectFinding *out, int max) {
    int n = 0;

    DWORD remote_write = hook_calls(acc, HOOK_VirtualAllocEx) + hook_calls(acc, HOOK_WriteProcessMemory);
    DWORD remote_exec  = hook_calls(acc, HOOK_CreateRemoteThread) +
                         hook_calls(acc, HOOK_CreateRemoteThreadEx) + hook_calls(acc, HOOK_QueueUserAPC);
    DWORD tls_calls = hook_calls(acc, HOOK_EncryptMessage) + hook_calls(acc, HOOK_DecryptMessage) +
                      hook_calls(acc, HOOK_InitializeSecurityContextW) +
                      hook_calls(acc, HOOK_InitializeSecurityContextA);
    int net_like = acc->net_count + acc->http_count;

    /* 1. Writing code into another process and running it. Each half can be
          innocent; together they are the classic injection sequence. */
    if (remote_write > 0 && remote_exec > 0) {
        DetectFinding *f = add(out, &n, max, "self-injection",
            "Code injection into another process", DETECT_HIGH);
        ev(f, "wrote remote memory: %u call(s)", remote_write);
        ev(f, "started remote execution: %u call(s)", remote_exec);
    }

    /* 2. Adding a trusted root plus doing TLS = preparing to intercept HTTPS. */
    if (cert_root_written(acc)) {
        DetectConfidence c = (tls_calls > 0 || net_like > 0) ? DETECT_HIGH : DETECT_MEDIUM;
        DetectFinding *f = add(out, &n, max, "rogue-ca",
            "Rogue root certificate / HTTPS interception prep", c);
        ev(f, "wrote into a trusted-root certificate store");
        if (tls_calls > 0) ev(f, "TLS/Schannel activity: %u call(s)", tls_calls);
        if (net_like > 0)  ev(f, "network endpoints contacted: %d", net_like);
    }

    /* 3. Allocate executable memory and then flip memory to executable: the
          footprint left by an unpacker as it reveals the real code. */
    if (acc->valloc_exec_count > 0 && acc->vprot_rw_to_rx > 0) {
        DetectFinding *f = add(out, &n, max, "runtime-unpack",
            "Runtime unpacking (allocate-then-execute)", DETECT_MEDIUM);
        ev(f, "executable allocations: %d", acc->valloc_exec_count);
        ev(f, "protection changed to RX/RWX: %d", acc->vprot_rw_to_rx);
    }

    /* 4. Writes an executable into a temp path and launches it: dropper. */
    if (dropped_to_temp(acc) && (acc->proc_created_count > 0)) {
        DetectFinding *f = add(out, &n, max, "dropper",
            "Dropper (writes a file to a temp path and runs it)", DETECT_MEDIUM);
        ev(f, "file written under Temp/AppData");
        ev(f, "child process created");
    }

    /* 5. Autostart persistence. */
    if (persistence_key(acc)) {
        DetectFinding *f = add(out, &n, max, "persistence",
            "Autostart persistence (Run/Services key)", DETECT_MEDIUM);
        ev(f, "wrote a Run/RunOnce/Services registry key");
    }

    /* 6. Heavy file encryption with deletes: looks like ransomware. */
    if (acc->encrypt_calls >= 5 && total_file_writes(acc) >= 5) {
        DetectConfidence c = total_file_deletes(acc) > 0 ? DETECT_HIGH : DETECT_MEDIUM;
        DetectFinding *f = add(out, &n, max, "ransom-like",
            "Ransomware-like file encryption", c);
        ev(f, "encrypt calls: %d", acc->encrypt_calls);
        ev(f, "files written: %d", total_file_writes(acc));
        if (total_file_deletes(acc) > 0) ev(f, "files deleted: %d", total_file_deletes(acc));
    }

    /* 7. Encrypt then send: data theft shape. Skip if ransomware already fired,
          which covers the same encryption more specifically. */
    if (acc->encrypt_calls > 0 && net_like > 0 &&
        !(acc->encrypt_calls >= 5 && total_file_writes(acc) >= 5)) {
        DetectFinding *f = add(out, &n, max, "exfil",
            "Encrypt-then-send (possible data exfiltration)", DETECT_MEDIUM);
        ev(f, "encrypt calls: %d", acc->encrypt_calls);
        ev(f, "network endpoints contacted: %d", net_like);
    }

    /* 8. Terminating other processes (e.g. killing AV or a sibling). */
    if (acc->proc_terminated_count > 0) {
        DetectFinding *f = add(out, &n, max, "proc-kill",
            "Terminates other processes", DETECT_LOW);
        ev(f, "TerminateProcess targets: %d", acc->proc_terminated_count);
    }

    /* Order by confidence (high first); few items, simple insertion sort. */
    for (int i = 1; i < n; i++) {
        DetectFinding tmp = out[i];
        int j = i - 1;
        while (j >= 0 && out[j].confidence < tmp.confidence) { out[j + 1] = out[j]; j--; }
        out[j + 1] = tmp;
    }
    return n;
}
