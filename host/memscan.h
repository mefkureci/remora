#ifndef MEMSCAN_H
#define MEMSCAN_H

#include <windows.h>

/* Memory that can hold code or a whole program without being a loaded module. */
typedef struct {
    UINT64 base;            /* start of the finding */
    UINT64 region_size;     /* bytes to the end of that memory region */
    DWORD  protect;
    DWORD  type;            /* MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE */
    BOOL   executable;
    BOOL   has_pe;          /* PE header found at base */
    BOOL   mz_erased;       /* PE header is there, but its MZ mark was wiped */
    WORD   machine;         /* from the PE header, else 0 */
    DWORD  image_size;      /* SizeOfImage from the PE header, else 0 */
    char   file[MAX_PATH];  /* backing file of mapped/image memory, if any */
} MemFinding;

/* Returns the number of findings written to out (at most max). */
int MemScanHidden(HANDLE hProcess, MemFinding *out, int max);

#endif
