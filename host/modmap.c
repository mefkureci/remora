#include "modmap.h"
#include <psapi.h>
#include <string.h>

#define MODMAP_MAX 1024

typedef struct {
    UINT64 base;
    UINT64 size;
    char   name[MODMAP_NAME_MAX];
} ModEntry;

static ModEntry g_mods[MODMAP_MAX];
static int g_mod_count;
static HANDLE g_mod_process;

void ModMapReset(void) {
    if (g_mod_process) CloseHandle(g_mod_process);
    g_mod_process = NULL;
    g_mod_count = 0;
}

static BOOL open_process(DWORD pid) {
    if (!g_mod_process && pid)
        g_mod_process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    return g_mod_process != NULL;
}

static void forget(UINT64 base, UINT64 size) {
    int kept = 0;
    for (int i = 0; i < g_mod_count; i++)
        if (base >= g_mods[i].base + g_mods[i].size || g_mods[i].base >= base + size)
            g_mods[kept++] = g_mods[i];
    g_mod_count = kept;
}

static const ModEntry *find_module(UINT64 addr) {
    for (int i = 0; i < g_mod_count; i++)
        if (addr >= g_mods[i].base && addr - g_mods[i].base < g_mods[i].size) return &g_mods[i];
    return NULL;
}

/* Ask Windows what is mapped at addr, instead of relying on the loader's
   module list being up to date. */
static const ModEntry *learn(UINT64 addr, ModMapResult *why) {
    MEMORY_BASIC_INFORMATION mbi;
    char path[MAX_PATH];
    ModEntry m;
    *why = MODMAP_GONE;
    if (VirtualQueryEx(g_mod_process, (void *)(UINT_PTR)addr, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT) return NULL;
    if (mbi.Type != MEM_IMAGE) { *why = MODMAP_DYNAMIC; return NULL; }
    BYTE *base = (BYTE *)mbi.AllocationBase;
    if (!GetMappedFileNameA(g_mod_process, base, path, sizeof(path))) return NULL;
    path[sizeof(path) - 1] = 0;

    memset(&m, 0, sizeof(m));
    m.base = (UINT64)(UINT_PTR)base;
    for (BYTE *p = base; VirtualQueryEx(g_mod_process, p, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                         mbi.AllocationBase == base; p = (BYTE *)mbi.BaseAddress + mbi.RegionSize)
        m.size = (UINT64)(UINT_PTR)mbi.BaseAddress + mbi.RegionSize - m.base;
    const char *slash = strrchr(path, '\\');
    lstrcpynA(m.name, slash ? slash + 1 : path, sizeof(m.name));

    forget(m.base, m.size);
    if (g_mod_count >= MODMAP_MAX) return NULL;
    *why = MODMAP_FOUND;
    g_mods[g_mod_count] = m;
    return &g_mods[g_mod_count++];
}

void ModMapPreload(DWORD pid) {
    HMODULE mods[MODMAP_MAX];
    DWORD needed = 0;
    ModMapResult why;
    if (!open_process(pid) || !EnumProcessModules(g_mod_process, mods, sizeof(mods), &needed)) return;
    for (DWORD i = 0; i < needed / sizeof(HMODULE) && i < MODMAP_MAX; i++)
        if (!find_module((UINT64)(UINT_PTR)mods[i]))
            learn((UINT64)(UINT_PTR)mods[i], &why);
}

void ModMapLoaded(DWORD pid, UINT64 base) {
    /* Always asked again: another module may have been here before. */
    ModMapResult why;
    if (open_process(pid)) learn(base, &why);
}

ModMapResult ModMapResolve(DWORD pid, UINT64 addr, char name[MODMAP_NAME_MAX], UINT64 *rva) {
    ModMapResult why = MODMAP_GONE;
    const ModEntry *m = find_module(addr);
    name[0] = 0;
    if (!m && open_process(pid)) m = learn(addr, &why);
    if (!m) return why;
    memcpy(name, m->name, MODMAP_NAME_MAX);
    *rva = addr - m->base;
    return MODMAP_FOUND;
}
