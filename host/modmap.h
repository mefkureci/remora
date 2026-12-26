#ifndef MODMAP_H
#define MODMAP_H

#include <windows.h>

#define MODMAP_NAME_MAX 64

/*
 * Turns addresses in the target into module + RVA, which stays valid across
 * runs (ASLR changes the absolute address). Used from the IPC thread as
 * messages arrive, because the target may be gone when the UI shows them.
 */
void ModMapReset(void);                  /* before a new target's IPC server starts */
void ModMapPreload(DWORD pid);           /* learn every module loaded so far */
void ModMapLoaded(DWORD pid, UINT64 base); /* a module was just loaded at base */
typedef enum {
    MODMAP_FOUND,
    MODMAP_DYNAMIC,   /* memory outside any program image: unpacked, injected or JIT code */
    MODMAP_GONE       /* already unmapped (DLL unloaded, target exited): origin unknown */
} ModMapResult;

/* name is "" unless the result is MODMAP_FOUND. */
ModMapResult ModMapResolve(DWORD pid, UINT64 addr, char name[MODMAP_NAME_MAX], UINT64 *rva);

#endif
