#include "memscan.h"
#include <psapi.h>
#include <string.h>

#define PAGE 0x1000
#define EXEC_MASK (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

/* Validate the PE header at offset nt within one page of data. */
static BOOL pe_header(const BYTE *page, SIZE_T len, DWORD nt, MemFinding *f) {
    WORD machine, opt_size, magic;
    DWORD sig;
    if (nt < 0x40 || nt + 24 + 60 > len) return FALSE;
    memcpy(&sig, page + nt, 4);
    memcpy(&machine, page + nt + 4, 2);
    memcpy(&opt_size, page + nt + 20, 2);
    memcpy(&magic, page + nt + 24, 2);
    if (sig != IMAGE_NT_SIGNATURE) return FALSE;
    if (machine != IMAGE_FILE_MACHINE_AMD64 && machine != IMAGE_FILE_MACHINE_I386) return FALSE;
    if (opt_size < 0x60 || (magic != 0x10B && magic != 0x20B)) return FALSE;
    f->has_pe = TRUE;
    f->machine = machine;
    memcpy(&f->image_size, page + nt + 24 + 56, 4);
    return TRUE;
}

static BOOL find_pe(const BYTE *page, SIZE_T len, BOOL region_start, MemFinding *f) {
    if (len < 0x200) return FALSE;
    if (page[0] == 'M' && page[1] == 'Z') {
        DWORD nt;
        memcpy(&nt, page + 0x3C, 4);
        return nt < len && pe_header(page, len, nt, f);
    }
    /* Loaders often wipe "MZ"; only look for that where an allocation starts. */
    if (region_start)
        for (DWORD nt = 0x40; nt < 0x400 && nt + 84 <= len; nt += 4)
            if (page[nt] == 'P' && page[nt + 1] == 'E' && pe_header(page, len, nt, f)) {
                f->mz_erased = TRUE;
                return TRUE;
            }
    return FALSE;
}

static BOOL is_module(const HMODULE *mods, DWORD count, const void *base) {
    for (DWORD i = 0; i < count; i++)
        if ((const void *)mods[i] == base) return TRUE;
    return FALSE;
}

int MemScanHidden(HANDLE hProcess, MemFinding *out, int max) {
    HMODULE mods[1024];
    DWORD needed = 0, mod_count = 0;
    int n = 0;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 256 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 0;
    if (EnumProcessModulesEx(hProcess, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        mod_count = needed / sizeof(HMODULE);
        if (mod_count > 1024) mod_count = 1024;
    }

    MEMORY_BASIC_INFORMATION mbi;
    BYTE *addr = NULL;
    while (n < max && VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        BYTE *base = (BYTE *)mbi.BaseAddress;
        addr = base + mbi.RegionSize;
        if (mbi.State != MEM_COMMIT) continue;

        MemFinding f;
        memset(&f, 0, sizeof(f));
        f.protect = mbi.Protect;
        f.type = mbi.Type;
        f.executable = (mbi.Protect & EXEC_MASK) != 0;
        if (mbi.Type != MEM_PRIVATE)
            GetMappedFileNameA(hProcess, base, f.file, sizeof(f.file));

        if (mbi.Type == MEM_IMAGE) {
            /* Image memory that the loader does not list: unlinked or hollowed.
               Without a module list there is nothing to compare against. */
            if (f.executable && mod_count > 0 && !is_module(mods, mod_count, mbi.AllocationBase)) {
                f.base = (UINT64)(UINT_PTR)base;
                f.region_size = mbi.RegionSize;
                out[n++] = f;
            }
            continue;
        }
        /* Files mapped as plain data (resources, version checks) are normal. */
        if (mbi.Type == MEM_MAPPED && f.file[0] && !f.executable) continue;

        int before = n;
        if (!(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            for (SIZE_T off = 0; off < mbi.RegionSize && n < max; off += 256 * PAGE) {
                SIZE_T want = mbi.RegionSize - off, got = 0;
                if (want > 256 * PAGE) want = 256 * PAGE;
                if (!ReadProcessMemory(hProcess, base + off, buf, want, &got)) continue;
                for (SIZE_T p = 0; p < got && n < max; p += PAGE) {
                    MemFinding pe = f;
                    SIZE_T len = (got - p < PAGE) ? got - p : PAGE;
                    if (find_pe(buf + p, len, base + off + p == (BYTE *)mbi.AllocationBase, &pe)) {
                        pe.base = (UINT64)(UINT_PTR)(base + off + p);
                        pe.region_size = mbi.RegionSize - off - p;
                        out[n++] = pe;
                    }
                }
            }
        }
        if (f.executable && n < max && (n == before || out[before].base != (UINT64)(UINT_PTR)base)) {
            f.base = (UINT64)(UINT_PTR)base;
            f.region_size = mbi.RegionSize;
            out[n++] = f;
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    return n;
}
