#ifndef PE_DEFS_H
#define PE_DEFS_H

/*
 * Bitness-agnostic PE header reader.
 *
 * host/process.c previously assumed every target was PE32+ (64-bit) and
 * read the optional header as IMAGE_NT_HEADERS64 unconditionally. That
 * breaks for a 32-bit (PE32) target: the optional header layout differs
 * (ImageBase/SizeOfImage/AddressOfEntryPoint sit at different offsets),
 * so reading it as PE32+ silently produces garbage instead of failing.
 *
 * PeParseHeaders() looks at IMAGE_OPTIONAL_HEADER.Magic to pick the right
 * layout and returns the three fields callers actually need, regardless
 * of target bitness. It only reads from the caller-provided buffer (no
 * process handle involved), so it works the same whether the headers
 * came from a 32-bit or 64-bit target.
 */

#include <windows.h>
#include <string.h>

typedef struct {
    BOOL   is_pe32;           /* TRUE = PE32 (32-bit image), FALSE = PE32+ (64-bit image) */
    UINT64 image_base;
    DWORD  size_of_image;
    UINT64 entry_point_rva;
    UINT64 entry_point_va;    /* image_base + entry_point_rva */
} PeInfo;

/*
 * headers: raw bytes starting at IMAGE_DOS_HEADER.
 * headers_len: number of valid bytes available at `headers`.
 * Returns FALSE (and leaves *out zeroed) if the buffer isn't a PE image
 * or doesn't contain enough of the optional header to read safely.
 */
static __inline BOOL PeParseHeaders(const BYTE *headers, DWORD headers_len, PeInfo *out) {
    memset(out, 0, sizeof(*out));

    if (headers_len < sizeof(IMAGE_DOS_HEADER))
        return FALSE;

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)headers;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    if (dos->e_lfanew < 0)
        return FALSE;

    /* Common NT header prefix: 4-byte signature + IMAGE_FILE_HEADER, then
     * the optional header starts. Validate the prefix fits before reading
     * the signature/magic that decides which layout follows. */
    UINT64 nt_off = (UINT64)(DWORD)dos->e_lfanew;
    UINT64 opt_off = nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (opt_off + sizeof(WORD) > headers_len)
        return FALSE;

    const DWORD *nt_sig = (const DWORD *)(headers + nt_off);
    if (*nt_sig != IMAGE_NT_SIGNATURE)
        return FALSE;

    const BYTE *opt = headers + opt_off;
    WORD magic = *(const WORD *)opt;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (opt_off + sizeof(IMAGE_OPTIONAL_HEADER64) > headers_len)
            return FALSE;
        const IMAGE_OPTIONAL_HEADER64 *oh = (const IMAGE_OPTIONAL_HEADER64 *)opt;
        out->is_pe32 = FALSE;
        out->image_base = oh->ImageBase;
        out->size_of_image = oh->SizeOfImage;
        out->entry_point_rva = oh->AddressOfEntryPoint;
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (opt_off + sizeof(IMAGE_OPTIONAL_HEADER32) > headers_len)
            return FALSE;
        const IMAGE_OPTIONAL_HEADER32 *oh = (const IMAGE_OPTIONAL_HEADER32 *)opt;
        out->is_pe32 = TRUE;
        out->image_base = oh->ImageBase;
        out->size_of_image = oh->SizeOfImage;
        out->entry_point_rva = oh->AddressOfEntryPoint;
    } else {
        return FALSE;
    }

    out->entry_point_va = out->image_base + out->entry_point_rva;
    return TRUE;
}

#endif
