#ifndef MODMAP_H
#define MODMAP_H

#include <windows.h>

#define MODMAP_NAME_MAX 64

/*
 * Names of the images in the target, by base address. Module + RVA stays valid
 * across runs while ASLR changes the absolute address. Used from the IPC thread
 * as messages arrive, because the target may be gone when the UI shows them.
 */
void ModMapReset(void);                  /* before a new target's IPC server starts */
void ModMapPreload(DWORD pid);           /* learn every module loaded so far */
void ModMapLoaded(DWORD pid, UINT64 base); /* a module was just loaded at base */
/* Name of the image at base; "" if it was unloaded before we could ask. */
void ModMapName(DWORD pid, UINT64 base, char name[MODMAP_NAME_MAX]);

#endif
