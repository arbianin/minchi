
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initializer_list>

#include "lzma/LzmaLib.h"
#include "lzma/Bra.h"

#define MAGIC 0x4B50434Du

struct McCab {
    unsigned magic, rawSize, compSize, flags;
};

extern "C" int mc_lzma(const unsigned char* in, unsigned inLen, unsigned char* out, unsigned outLen, unsigned short* probs);

static bool readAll(const char* path, unsigned char** out, unsigned* len) {
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (64 << 20)) { CloseHandle(f); return false; }
    unsigned char* p = (unsigned char*)malloc((size_t)sz.QuadPart);
    DWORD got = 0;
    bool ok = p && ReadFile(f, p, (DWORD)sz.QuadPart, &got, nullptr) && got == sz.QuadPart;
    CloseHandle(f);
    if (!ok) { free(p); return false; }
    *out = p;
    *len = (unsigned)sz.QuadPart;
    return true;
}

static bool writeAll(const char* path, const unsigned char* p, unsigned len) {
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    bool ok = WriteFile(f, p, len, &put, nullptr) && put == len;
    CloseHandle(f);
    return ok;
}

int main(int argc, char** argv) {
    if (argc < 4) { printf("usage: pack stub.exe payload.exe out.exe\n"); return 2; }

    unsigned char *stub = nullptr, *pay = nullptr;
    unsigned stubLen = 0, payLen = 0;
    if (!readAll(argv[1], &stub, &stubLen)) { printf("pack: cannot read %s\n", argv[1]); return 3; }
    if (!readAll(argv[2], &pay, &payLen)) { printf("pack: cannot read %s\n", argv[2]); return 3; }

    unsigned char* fsrc = (unsigned char*)malloc(payLen);
    unsigned char* fback = (unsigned char*)malloc(payLen);
    unsigned char* comp = (unsigned char*)malloc(payLen + payLen / 2 + 4096);
    unsigned char* best = (unsigned char*)malloc(payLen + payLen / 2 + 4096);
    unsigned short* probs = (unsigned short*)calloc(7164, 2);
    if (!fsrc || !fback || !comp || !best || !probs) { printf("pack: oom\n"); return 3; }

    UInt32 st = 0;
    memcpy(fsrc, pay, payLen);
    z7_BranchConvSt_X86_Enc(fsrc, payLen, 0, &st);

    unsigned bestLen = 0;
    for (int fb : { 64, 128, 273 }) {
        size_t destLen = payLen + payLen / 2 + 4096, propsLen = 8;
        unsigned char props[8]{};
        if (LzmaCompress(comp, &destLen, fsrc, payLen, props, &propsLen, 9, 1u << 18, 3, 0, 0, fb, 1) != SZ_OK)
            continue;

        if (mc_lzma(comp, (unsigned)destLen, fback, payLen, probs)) { printf("pack: decode failed fb=%d\n", fb); return 3; }
        UInt32 st2 = 0;
        z7_BranchConvSt_X86_Dec(fback, payLen, 0, &st2);
        if (memcmp(fback, pay, payLen)) { printf("pack: round-trip mismatch fb=%d\n", fb); return 3; }
        if (!bestLen || destLen < bestLen) { bestLen = (unsigned)destLen; memcpy(best, comp, destLen); }
    }
    if (!bestLen) { printf("pack: lzma encode failed\n"); return 3; }

    unsigned char* out = (unsigned char*)malloc((size_t)stubLen + bestLen + sizeof(McCab) + 64);
    if (!out) { printf("pack: oom\n"); return 3; }
    memcpy(out, stub, stubLen);
    memcpy(out + stubLen, best, bestLen);
    McCab cab{};
    cab.magic = MAGIC;
    cab.rawSize = payLen;
    cab.compSize = bestLen;
    memcpy(out + stubLen + bestLen, &cab, sizeof(cab));
    unsigned total = stubLen + bestLen + (unsigned)sizeof(cab);

    if (!writeAll(argv[3], out, total)) { printf("pack: cannot write %s\n", argv[3]); return 3; }

    printf("pack: payload %u -> %u B (%.1f%%)  stub %u B  total %u B\n",
           payLen, bestLen, 100.0 * bestLen / payLen, stubLen, total);
    return 0;
}
