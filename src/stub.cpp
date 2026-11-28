
#define NOMINMAX
#include <windows.h>

#include "lzma/Bra.h"

#define MC_MAGIC 0x4B50434Du
#define MC_PROBS (7164u * 2u)

struct McCab {
    unsigned magic, rawSize, compSize, flags;
};

extern "C" int mc_lzma(const unsigned char* in, unsigned inLen, unsigned char* out, unsigned outLen, unsigned short* probs);

extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n >= 8) { *(unsigned long long*)d = *(const unsigned long long*)s; d += 8; s += 8; n -= 8; }
    while (n--) *d++ = *s++;
    return dst;
}

extern "C" void* memset(void* dst, int v, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    while (n--) *d++ = (unsigned char)v;
    return dst;
}

static void mc_fail(unsigned stage) {
    static const char msg[] = "[!] minchi: packed payload did not load\n";
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    DWORD wrote = 0;
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, msg, sizeof(msg) - 1, &wrote, nullptr);
    ExitProcess(stage);
}

extern "C" __declspec(noreturn) void __cdecl stubMain() {
    wchar_t path[300];
    unsigned len = GetModuleFileNameW(nullptr, path, 300);
    if (!len || len >= 300) mc_fail(1);

    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) mc_fail(1);

    McCab cab{};
    LARGE_INTEGER at;
    DWORD got = 0;
    at.QuadPart = -(LONGLONG)sizeof(cab);
    if (!SetFilePointerEx(f, at, nullptr, FILE_END) ||
        !ReadFile(f, &cab, sizeof(cab), &got, nullptr) || got != sizeof(cab)) mc_fail(1);
    if (cab.magic != MC_MAGIC || !cab.rawSize || cab.rawSize > (32u << 20) ||
        !cab.compSize || cab.compSize > (32u << 20)) mc_fail(2);

    unsigned char* comp = (unsigned char*)VirtualAlloc(nullptr, cab.compSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char* raw = (unsigned char*)VirtualAlloc(nullptr, cab.rawSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned short* probs = (unsigned short*)VirtualAlloc(nullptr, MC_PROBS, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!comp || !raw || !probs) mc_fail(3);
    at.QuadPart = -(LONGLONG)(sizeof(cab) + cab.compSize);
    if (!SetFilePointerEx(f, at, nullptr, FILE_END) ||
        !ReadFile(f, comp, cab.compSize, &got, nullptr) || got != cab.compSize) mc_fail(3);
    CloseHandle(f);

    if (mc_lzma(comp, cab.compSize, raw, cab.rawSize, probs)) mc_fail(4);
    VirtualFree(comp, 0, MEM_RELEASE);
    VirtualFree(probs, 0, MEM_RELEASE);

    { UInt32 st = 0; z7_BranchConvSt_X86_Dec(raw, cab.rawSize, 0, &st); }

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)raw;
    if (dos->e_magic != 0x5A4D) mc_fail(5);
    IMAGE_NT_HEADERS* nth = (IMAGE_NT_HEADERS*)(raw + dos->e_lfanew);
    if (nth->Signature != 0x4550) mc_fail(5);

    unsigned long long size = nth->OptionalHeader.SizeOfImage;
    unsigned long long want = nth->OptionalHeader.ImageBase;
    unsigned char* img = (unsigned char*)VirtualAlloc((void*)(ULONG_PTR)want, (SIZE_T)size,
                                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned long long delta = 0;
    if (!img) {
        img = (unsigned char*)VirtualAlloc(nullptr, (SIZE_T)size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!img) mc_fail(5);
        delta = (unsigned long long)(ULONG_PTR)img - want;
    }

    memcpy(img, raw, nth->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nth);
    unsigned nsec = nth->FileHeader.NumberOfSections;

    for (unsigned i = 0; i < nsec; ++i) {
        unsigned nraw = sec[i].SizeOfRawData;
        if (!nraw) continue;
        if (sec[i].Misc.VirtualSize && nraw > sec[i].Misc.VirtualSize) nraw = sec[i].Misc.VirtualSize;
        memcpy(img + sec[i].VirtualAddress, raw + sec[i].PointerToRawData, nraw);
    }

    if (delta) {
        IMAGE_DATA_DIRECTORY* rel = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        unsigned char* p = img + rel->VirtualAddress;
        unsigned char* end = p + rel->Size;
        while (rel->Size && p + 8 <= end) {
            IMAGE_BASE_RELOCATION* blk = (IMAGE_BASE_RELOCATION*)p;
            if (!blk->SizeOfBlock) break;
            unsigned count = (blk->SizeOfBlock - 8) / 2;
            unsigned short* ent = (unsigned short*)(p + 8);
            for (unsigned i = 0; i < count; ++i) {
                if ((ent[i] >> 12) == IMAGE_REL_BASED_DIR64) {
                    unsigned long long* q = (unsigned long long*)(img + blk->VirtualAddress + (ent[i] & 0xFFF));
                    *q += delta;
                }
            }
            p += blk->SizeOfBlock;
        }
    }

    IMAGE_DATA_DIRECTORY* imp = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp->Size) {
        IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(img + imp->VirtualAddress);
        for (; d->Name; ++d) {
            HMODULE mod = LoadLibraryA((const char*)(img + d->Name));
            if (!mod) mc_fail(6);
            unsigned long long* lookup = (unsigned long long*)(img + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
            unsigned long long* iat = (unsigned long long*)(img + d->FirstThunk);
            for (; *lookup; ++lookup, ++iat) {
                const char* nm;
                if (*lookup >> 63) nm = (const char*)(ULONG_PTR)(*lookup & 0xFFFF);
                else nm = (const char*)(img + (unsigned)(*lookup) + 2);
                void* fn = (void*)GetProcAddress(mod, nm);
                if (!fn) mc_fail(6);
                *iat = (unsigned long long)(ULONG_PTR)fn;
            }
        }
    }

    for (unsigned i = 0; i < nsec; ++i) {
        if (!sec[i].Misc.VirtualSize) continue;
        unsigned ch = sec[i].Characteristics;
        DWORD prot = PAGE_READONLY;
        if (ch & IMAGE_SCN_MEM_EXECUTE) prot = (ch & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        else if (ch & IMAGE_SCN_MEM_WRITE) prot = PAGE_READWRITE;
        DWORD old = 0;
        VirtualProtect(img + sec[i].VirtualAddress, sec[i].Misc.VirtualSize, prot, &old);
    }

    ((void (__cdecl*)())(img + nth->OptionalHeader.AddressOfEntryPoint))();
    ExitProcess(0);
}
