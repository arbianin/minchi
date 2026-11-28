
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h>
#include <tlhelp32.h>
#include "rt.h"

#include "../offsets.hpp"

struct TimerRes {
    bool on;
    TimerRes() : on(timeBeginPeriod(1) == TIMERR_NOERROR) {}
    ~TimerRes() { if (on) timeEndPeriod(1); }
};

typedef LONG NTSTATUS;
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#endif
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)

typedef struct _MC_UNICODE_STRING { USHORT Length, MaximumLength; PWSTR Buffer; } MC_UNICODE_STRING;
typedef struct _MC_OBJECT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; MC_UNICODE_STRING* ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} MC_OBJECT_ATTRIBUTES;
typedef struct _MC_CLIENT_ID { HANDLE UniqueProcess, UniqueThread; } MC_CLIENT_ID;
typedef struct _MC_PBI {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} MC_PBI;

typedef NTSTATUS(NTAPI* pNtOpenProcess)(PHANDLE, ACCESS_MASK, MC_OBJECT_ATTRIBUTES*, MC_CLIENT_ID*);
typedef NTSTATUS(NTAPI* pNtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* pNtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

static pNtOpenProcess           ntOpenProcess;
static pNtReadVirtualMemory     ntReadVirtualMemory;
static pNtWriteVirtualMemory    ntWriteVirtualMemory;
static pNtQueryInformationProcess ntQueryInformationProcess;
static pNtQuerySystemInformation  ntQuerySystemInformation;

extern "C" char* __wrap___cxa_demangle(const char*, char*, size_t*, int* status) {
    if (status) *status = -1;
    return nullptr;
}

static uint32_t g_ssnOpen, g_ssnRead, g_ssnWrite, g_ssnQip, g_ssnQsi;
static int      g_directSyscalls = 0;
static unsigned char* g_stubPage = nullptr;
static size_t   g_stubUsed = 0;
static bool     g_stubRx = false;

static uint32_t ssnOf(HMODULE ntdll, const char* name) {
    auto fn = (const unsigned char*)GetProcAddress(ntdll, name);
    if (!fn) return 0;
    if (fn[0] == 0xE9 || fn[0] == 0xEB) return 0;
    for (int i = 0; i < 32; ++i) {
        if (fn[i] != 0xB8) continue;
        uint32_t v = 0;
        memcpy(&v, fn + i + 1, 4);

        for (int j = i + 5; j < i + 20; ++j) {
            if (fn[j] == 0xC3) break;
            if (fn[j] == 0x0F && fn[j + 1] == 0x05) return v;
        }
        return 0;
    }
    return 0;
}

static void* makeStub(uint32_t ssn) {
    if (!g_stubPage) {
        g_stubPage = (unsigned char*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_stubPage) return nullptr;
        g_stubUsed = 0;
        g_stubRx = false;
    }
    if (g_stubRx || g_stubUsed + 16 > 0x1000) return nullptr;
    unsigned char* p = g_stubPage + g_stubUsed;
    g_stubUsed += 16;
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1;
    p[3] = 0xB8;
    memcpy(p + 4, &ssn, 4);
    p[8] = 0x0F; p[9] = 0x05;
    p[10] = 0xC3;
    return p;
}

static void sealStubs() {
    if (g_stubPage && !g_stubRx) {
        DWORD old = 0;
        VirtualProtect(g_stubPage, 0x1000, PAGE_EXECUTE_READ, &old);
        FlushInstructionCache(GetCurrentProcess(), g_stubPage, 0x1000);
        g_stubRx = true;
    }
}

static bool initSyscalls() {
    static bool done = false;
    static bool ok = false;
    if (done) return ok;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;

    g_ssnOpen  = ssnOf(ntdll, "NtOpenProcess");
    g_ssnRead  = ssnOf(ntdll, "NtReadVirtualMemory");
    g_ssnWrite = ssnOf(ntdll, "NtWriteVirtualMemory");
    g_ssnQip   = ssnOf(ntdll, "NtQueryInformationProcess");
    g_ssnQsi   = ssnOf(ntdll, "NtQuerySystemInformation");

    void* sOpen  = g_ssnOpen  ? makeStub(g_ssnOpen)  : nullptr;
    void* sRead  = g_ssnRead  ? makeStub(g_ssnRead)  : nullptr;
    void* sWrite = g_ssnWrite ? makeStub(g_ssnWrite) : nullptr;
    void* sQip   = g_ssnQip   ? makeStub(g_ssnQip)   : nullptr;
    void* sQsi   = g_ssnQsi   ? makeStub(g_ssnQsi)   : nullptr;
    sealStubs();

    auto fp = [&](const char* name) { return (void*)(uintptr_t)GetProcAddress(ntdll, name); };
    ntOpenProcess  = (pNtOpenProcess)(sOpen  ? sOpen  : fp("NtOpenProcess"));
    ntReadVirtualMemory = (pNtReadVirtualMemory)(sRead ? sRead : fp("NtReadVirtualMemory"));
    ntWriteVirtualMemory = (pNtWriteVirtualMemory)(sWrite ? sWrite : fp("NtWriteVirtualMemory"));
    ntQueryInformationProcess = (pNtQueryInformationProcess)(sQip ? sQip : fp("NtQueryInformationProcess"));
    ntQuerySystemInformation = (pNtQuerySystemInformation)(sQsi ? sQsi : fp("NtQuerySystemInformation"));

    g_directSyscalls = (sOpen ? 1 : 0) + (sRead ? 1 : 0) + (sWrite ? 1 : 0) +
                       (sQip ? 1 : 0) + (sQsi ? 1 : 0);
    done = true;
    ok = ntOpenProcess && ntReadVirtualMemory && ntWriteVirtualMemory &&
         ntQueryInformationProcess && ntQuerySystemInformation;
    return ok;
}

static bool ntReadRaw(HANDLE h, uintptr_t addr, void* out, size_t size) {
    if (!h || addr < 0x10000) return false;
    SIZE_T got = 0;
    NTSTATUS st = ntReadVirtualMemory(h, (PVOID)addr, out, size, &got);
    return NT_SUCCESS(st) && got == size;
}

template <class T> static T rdAt(const unsigned char* p) {
    T v{};
    memcpy(&v, p, sizeof(T));
    return v;
}

static DWORD findPidNt(const char* exe, DWORD prefer = 0) {
    if (!ntQuerySystemInformation) return 0;
    wchar_t want[MAX_PATH]{};
    if (!MultiByteToWideChar(CP_UTF8, 0, exe, -1, want, MAX_PATH)) return 0;

    unsigned char* buf = (unsigned char*)mc_alloc(1 << 20);
    if (!buf) return 0;
    const size_t cap = 1 << 20;
    ULONG need = 0;
    NTSTATUS st = ntQuerySystemInformation(5, buf, (ULONG)cap, &need);
    if (!NT_SUCCESS(st)) { mc_free(buf); return 0; }

    const unsigned char* base = buf;
    size_t limit = cap;
    DWORD first = 0;
    for (size_t off = 0; off + 0x60 <= limit;) {
        const unsigned char* p = base + off;
        ULONG next = rdAt<ULONG>(p);
        USHORT len = rdAt<USHORT>(p + 0x38);
        PWSTR nm = rdAt<PWSTR>(p + 0x40);
        DWORD pid = (DWORD)(uintptr_t)rdAt<HANDLE>(p + 0x50);
        if (pid && len >= 2 && nm && !_wcsicmp(nm, want)) {
            if (pid == prefer) { mc_free(buf); return pid; }
            if (!first) first = pid;
        }
        if (!next) break;
        off += next;
    }
    mc_free(buf);
    return first;
}

static DWORD findPidToolhelp(const char* exe, DWORD prefer = 0) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            char nm[MAX_PATH]{};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nm, MAX_PATH, nullptr, nullptr);
            if (!_stricmp(nm, exe)) {
                if (pe.th32ProcessID == prefer) { pid = prefer; break; }
                if (!pid) pid = pe.th32ProcessID;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static DWORD findPid(const char* exe, DWORD prefer = 0) {
    DWORD pid = findPidNt(exe, prefer);
    if (!pid) pid = findPidToolhelp(exe, prefer);
    return pid;
}

static bool moduleFromPeb(HANDLE h, uintptr_t& base, size_t& size) {
    MC_PBI pbi{};
    ULONG ret = 0;
    if (!NT_SUCCESS(ntQueryInformationProcess(h, 0, &pbi, sizeof(pbi), &ret))) return false;
    uintptr_t peb = (uintptr_t)pbi.PebBaseAddress;
    if (!peb) return false;
    uintptr_t imageBase = 0;
    if (!ntReadRaw(h, peb + 0x10, &imageBase, sizeof(imageBase))) return false;
    if (imageBase < 0x10000) return false;

    IMAGE_DOS_HEADER dos{};
    if (!ntReadRaw(h, imageBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    IMAGE_NT_HEADERS64 nth{};
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;
    if (!ntReadRaw(h, imageBase + dos.e_lfanew, &nth, sizeof(nth))) return false;
    if (nth.Signature != IMAGE_NT_SIGNATURE) return false;
    if (nth.OptionalHeader.SizeOfImage < 0x1000) return false;
    base = imageBase;
    size = nth.OptionalHeader.SizeOfImage;
    return true;
}

static bool moduleFromToolhelp(DWORD pid, const char* exe, uintptr_t& base, size_t& size) {
    HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (ms == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    if (Module32FirstW(ms, &me)) {
        do {
            char nm[MAX_PATH]{};
            WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, nm, MAX_PATH, nullptr, nullptr);
            if (!_stricmp(nm, exe)) {
                base = (uintptr_t)me.modBaseAddr;
                size = me.modBaseSize;
                ok = size > 0x1000;
                break;
            }
        } while (Module32NextW(ms, &me));
    }
    CloseHandle(ms);
    return ok;
}

static const char* selfExeName() {
    static char out[MAX_PATH]{};
    static bool done = false;
    if (done) return out;
    done = true;
    wchar_t p[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, p, MAX_PATH)) return out;
    const wchar_t* slash = nullptr;
    for (const wchar_t* c = p; *c; ++c) if (*c == L'\\') slash = c;
    WideCharToMultiByte(CP_UTF8, 0, slash ? slash + 1 : p, -1, out, MAX_PATH, nullptr, nullptr);
    return out;
}

struct Vec3 {
    float x = 0, y = 0, z = 0;
    Vec3() = default;
    Vec3(float a, float b, float c) : x(a), y(b), z(c) {}
    Vec3 operator-(const Vec3& o) const { return { x - o.x, y - o.y, z - o.z }; }
    Vec3 operator+(const Vec3& o) const { return { x + o.x, y + o.y, z + o.z }; }
    Vec3 operator*(float s) const { return { x * s, y * s, z * s }; }
    float dot(const Vec3& o) const { return x * o.x + y * o.y + z * o.z; }
    float len() const { return sqrtf(dot(*this)); }
    Vec3 norm() const { float l = len(); return l > 1e-6f ? *this * (1.f / l) : Vec3{}; }
    bool zero() const { return x == 0 && y == 0 && z == 0; }
};
struct Vec2 { float x = 0, y = 0; };

static Vec3 cross(const Vec3& a, const Vec3& b) {
    return { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x };
}
static bool sane(float f) { return f == f && fabsf(f) < 1e6f; }
static bool saneVec(const Vec3& v) { return sane(v.x) && sane(v.y) && sane(v.z); }
static float clampf(float v, float lo, float hi) { return v < lo ? lo : v > hi ? hi : v; }
static bool validPtr(uint64_t p) { return p > 0x10000 && p < 0x7FFFFFFFFFFFULL; }

struct Basis {
    Vec3 right, up, back;
    bool ok = false;
    Vec3 look() const { return back * -1.f; }
};

struct Quat { float w = 1, x = 0, y = 0, z = 0; };

static Quat quatFromBasis(const Basis& b) {
    float m00 = b.right.x, m01 = b.up.x, m02 = b.back.x;
    float m10 = b.right.y, m11 = b.up.y, m12 = b.back.y;
    float m20 = b.right.z, m21 = b.up.z, m22 = b.back.z;
    Quat q;
    float tr = m00 + m11 + m22;
    if (tr > 0.f) {
        float s = sqrtf(tr + 1.f) * 2.f;
        q.w = 0.25f * s; q.x = (m21 - m12) / s; q.y = (m02 - m20) / s; q.z = (m10 - m01) / s;
    } else if (m00 > m11 && m00 > m22) {
        float s = sqrtf(1.f + m00 - m11 - m22) * 2.f;
        q.w = (m21 - m12) / s; q.x = 0.25f * s; q.y = (m01 + m10) / s; q.z = (m02 + m20) / s;
    } else if (m11 > m22) {
        float s = sqrtf(1.f + m11 - m00 - m22) * 2.f;
        q.w = (m02 - m20) / s; q.x = (m01 + m10) / s; q.y = 0.25f * s; q.z = (m12 + m21) / s;
    } else {
        float s = sqrtf(1.f + m22 - m00 - m11) * 2.f;
        q.w = (m10 - m01) / s; q.x = (m02 + m20) / s; q.y = (m12 + m21) / s; q.z = 0.25f * s;
    }
    float n = sqrtf(q.w * q.w + q.x * q.x + q.y * q.y + q.z * q.z);
    if (n > 1e-6f) { q.w /= n; q.x /= n; q.y /= n; q.z /= n; }
    return q;
}

static Quat slerp(Quat a, Quat b, float t) {
    float d = a.w * b.w + a.x * b.x + a.y * b.y + a.z * b.z;
    if (d < 0.f) { b.w = -b.w; b.x = -b.x; b.y = -b.y; b.z = -b.z; d = -d; }
    d = clampf(d, -1.f, 1.f);
    if (d > 0.9995f) {
        Quat r{ a.w + (b.w - a.w) * t, a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t };
        float n = sqrtf(r.w * r.w + r.x * r.x + r.y * r.y + r.z * r.z);
        if (n > 1e-6f) { r.w /= n; r.x /= n; r.y /= n; r.z /= n; }
        return r;
    }
    float th = acosf(d), s = sinf(th), s0 = sinf((1.f - t) * th) / s, s1 = sinf(t * th) / s;
    return { a.w * s0 + b.w * s1, a.x * s0 + b.x * s1, a.y * s0 + b.y * s1, a.z * s0 + b.z * s1 };
}

static Basis basisFromQuat(const Quat& q) {
    Basis b;
    float xx = q.x * q.x, yy = q.y * q.y, zz = q.z * q.z;
    float xy = q.x * q.y, xz = q.x * q.z, yz = q.y * q.z;
    float wx = q.w * q.x, wy = q.w * q.y, wz = q.w * q.z;
    b.right = { 1.f - 2.f * (yy + zz), 2.f * (xy + wz), 2.f * (xz - wy) };
    b.up    = { 2.f * (xy - wz), 1.f - 2.f * (xx + zz), 2.f * (yz + wx) };
    b.back  = { 2.f * (xz + wy), 2.f * (yz - wx), 1.f - 2.f * (xx + yy) };
    b.ok = true;
    return b;
}

static Basis basisForLook(const Vec3& look) {
    Vec3 back = look * -1.f;
    Vec3 worldUp{ 0, 1, 0 };
    Vec3 right = cross(worldUp, back);
    if (right.len() < 0.01f) right = cross(Vec3{ 0, 0, 1 }, back);
    Basis b;
    b.right = right.norm();
    b.back = back.norm();
    b.up = cross(b.back, b.right).norm();
    b.ok = true;
    return b;
}

static uint64_t nowMs() {
    static LARGE_INTEGER freq{};
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (uint64_t)(c.QuadPart * 1000 / freq.QuadPart);
}

static uint64_t nowUs() {
    static double inv = 0.0;
    if (inv == 0.0) {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        inv = 1000000.0 / (double)f.QuadPart;
    }
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (uint64_t)((double)c.QuadPart * inv);
}

static const char* fmtFloat(char* out, float v, int dec) {
    if (!(v == v)) { strcpy(out, "nan"); return out; }
    bool neg = v < 0.f;
    double d = neg ? -(double)v : (double)v;
    if (d > 1e9) d = 1e9;
    uint64_t scale = 1;
    for (int i = 0; i < dec; ++i) scale *= 10;
    uint64_t q = (uint64_t)(d * (double)scale + 0.5);
    uint64_t ip = q / scale, fp = q % scale;
    char tmp[24]{};
    int tn = 0;
    if (!ip) tmp[tn++] = '0';
    while (ip && tn < 20) { tmp[tn++] = (char)('0' + ip % 10); ip /= 10; }
    int n = 0;
    if (neg) out[n++] = '-';
    while (tn) out[n++] = tmp[--tn];
    if (dec > 0) {
        out[n++] = '.';
        for (int i = dec - 1; i >= 0; --i) {
            uint64_t p = 1;
            for (int k = 0; k < i; ++k) p *= 10;
            out[n++] = (char)('0' + (fp / p) % 10);
        }
    }
    out[n] = 0;
    return out;
}

static void copyStr(char* dst, size_t cap, const char* src) {
    if (!cap) return;
    size_t i = 0;
    if (src) for (; i + 1 < cap && src[i]; ++i) dst[i] = src[i];
    dst[i] = 0;
}

struct Config {

    char process[64] = "RobloxPlayerBeta.exe";

    mc::atomic<bool>  esp{ true };
    mc::atomic<bool>  aim{ true };
    mc::atomic<bool>  writer{ false };
    mc::atomic<bool>  drawSelf{ false };
    mc::atomic<bool>  tracers{ false };
    mc::atomic<bool>  headDot{ true };
    mc::atomic<bool>  skeleton{ true };
    mc::atomic<bool>  teamCheck{ true };
    mc::atomic<bool>  toolFlag{ true };
    mc::atomic<bool>  onlyFocused{ true };
    mc::atomic<bool>  fullbright{ false };
    mc::atomic<bool>  stealth{ true };

    mc::atomic<int>   aimKey{ 0x02 };
    mc::atomic<int>   aimPart{ 0 };
    mc::atomic<float> aimFov{ 120.f };
    mc::atomic<float> aimSmooth{ 1.f };
    mc::atomic<float> aimOffsetY{ 0.f };
    mc::atomic<float> aimPredMs{ 0.f };
    mc::atomic<float> aimMaxDist{ 0.f };
    mc::atomic<float> walkspeed{ 60.f };
    mc::atomic<float> walkCheck{ 0.f };
    mc::atomic<bool>  walkCheckSpoof{ true };
    int tickMs = 6;
    int refreshMs = 400;
    int uiFps = 0;
} cfg;

struct Off {
    uintptr_t vePointer   = Offsets::VisualEngine::Pointer;
    uintptr_t veViewMatrix = Offsets::VisualEngine::ViewMatrix;
    uintptr_t veFakeDm    = Offsets::VisualEngine::FakeDataModel;
    uintptr_t fakeDmReal  = Offsets::FakeDataModel::RealDataModel;
    uintptr_t dmWorkspace = Offsets::DataModel::Workspace;
    uintptr_t wsCamera    = Offsets::Workspace::CurrentCamera;
    uintptr_t wsWorld     = Offsets::Workspace::World;
    uintptr_t worldPrims  = Offsets::World::Primitives;
    uintptr_t camPos      = Offsets::Camera::Position;
    uintptr_t camRot      = Offsets::Camera::Rotation;
    uintptr_t camFov      = Offsets::Camera::FieldOfView;
    uintptr_t instClass   = Offsets::Instance::ClassDescriptor;
    uintptr_t instParent  = Offsets::Instance::Parent;
    uintptr_t instName    = Offsets::Instance::NameContainer;
    uintptr_t instKids    = Offsets::Instance::ChildrenStart;
    uintptr_t className   = Offsets::Instance::ClassName;
    uintptr_t playerName  = Offsets::Player::DisplayName;
    uintptr_t playerChar  = Offsets::Player::ModelInstance;
    uintptr_t playersLocal= Offsets::Player::LocalPlayer;
    uintptr_t playerTeam  = Offsets::Player::Team;
    uintptr_t primOfPart  = Offsets::BasePart::Primitive;
    uintptr_t primOwner   = Offsets::Primitive::Owner;
    uintptr_t primPos     = Offsets::Primitive::Position;
    uintptr_t primSize    = Offsets::Primitive::Size;
    uintptr_t humHealth   = Offsets::Humanoid::Health;
    uintptr_t humMaxHealth= Offsets::Humanoid::MaxHealth;
    uintptr_t humWalk     = Offsets::Humanoid::Walkspeed;
    uintptr_t humWalkCheck = Offsets::Humanoid::WalkspeedCheck;
    uintptr_t lightAmbient= Offsets::Lighting::Ambient;
    uintptr_t lightOutdoor= Offsets::Lighting::OutdoorAmbient;
    uintptr_t lightBright = Offsets::Lighting::Brightness;
    uintptr_t lightFogEnd = Offsets::Lighting::FogEnd;
    uintptr_t lightFogStart = Offsets::Lighting::FogStart;
    uintptr_t lightShadows= Offsets::Lighting::GlobalShadows;
} o;

static bool parseB(const char* s) {
    return !strcmp(s, "1") || !strcmp(s, "true") || !strcmp(s, "yes") || !strcmp(s, "on");
}

static void parseU(const char* s, uintptr_t& out) {
    char* end = nullptr;
    unsigned long long v = strtoull(s, &end, 0);
    if (end != s) out = (uintptr_t)v;
}

static float parseF(const char* s) {
    while (*s == ' ' || *s == '\t') ++s;
    bool neg = false;
    if (*s == '-') { neg = true; ++s; } else if (*s == '+') ++s;
    double v = 0.0;
    while (*s >= '0' && *s <= '9') { v = v * 10.0 + (*s - '0'); ++s; }
    if (*s == '.') {
        ++s;
        double f = 0.1;
        while (*s >= '0' && *s <= '9') { v += (*s - '0') * f; f *= 0.1; ++s; }
    }
    return (float)(neg ? -v : v);
}

static bool readFileAll(const char* path, char* out, size_t cap) {
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || (size_t)sz.QuadPart >= cap) { CloseHandle(f); return false; }
    DWORD got = 0;
    bool ok = ReadFile(f, out, (DWORD)sz.QuadPart, &got, nullptr) && got == sz.QuadPart;
    CloseHandle(f);
    if (ok) out[got] = 0;
    return ok;
}

static uint16_t hashKey(const char* s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return (uint16_t)h;
}

static bool isSpace(char c) { return c == ' ' || c == '\t' || c == '\r'; }

static char* findCh(char* s, char c) {
    while (*s && *s != c) ++s;
    return *s ? s : nullptr;
}

/* key tables: hash -> slot. sl is a byte offset into cfg, or an index into &o.vePointer */
struct CfgKey { uint16_t h; uint8_t kind, sl; };
enum { K_BOOL, K_INT, K_FLOAT, K_PART, K_STR };
static const CfgKey kCfgKeys[] = {
    { 0x4D7A, K_STR, offsetof(Config, process) },
    { 0xBE5B, K_BOOL, offsetof(Config, esp) },
    { 0x51F6, K_BOOL, offsetof(Config, aim) },
    { 0x956A, K_BOOL, offsetof(Config, writer) },
    { 0xD236, K_BOOL, offsetof(Config, drawSelf) },
    { 0xE865, K_BOOL, offsetof(Config, tracers) },
    { 0xFC9B, K_BOOL, offsetof(Config, headDot) },
    { 0x976E, K_BOOL, offsetof(Config, skeleton) },
    { 0x8BBB, K_BOOL, offsetof(Config, teamCheck) },
    { 0xD88A, K_BOOL, offsetof(Config, toolFlag) },
    { 0xA171, K_BOOL, offsetof(Config, onlyFocused) },
    { 0xBC88, K_BOOL, offsetof(Config, fullbright) },
    { 0x237C, K_BOOL, offsetof(Config, stealth) },
    { 0x763A, K_BOOL, offsetof(Config, walkCheckSpoof) },
    { 0xAC12, K_INT, offsetof(Config, aimKey) },
    { 0xC166, K_PART, offsetof(Config, aimPart) },
    { 0x933A, K_FLOAT, offsetof(Config, aimFov) },
    { 0x6149, K_FLOAT, offsetof(Config, aimSmooth) },
    { 0x8784, K_FLOAT, offsetof(Config, aimOffsetY) },
    { 0xF569, K_FLOAT, offsetof(Config, aimPredMs) },
    { 0x2324, K_FLOAT, offsetof(Config, aimMaxDist) },
    { 0xA1BB, K_FLOAT, offsetof(Config, walkspeed) },
    { 0xD024, K_FLOAT, offsetof(Config, walkCheck) },
    { 0xBA75, K_INT, offsetof(Config, tickMs) },
    { 0xB025, K_INT, offsetof(Config, refreshMs) },
    { 0x53FB, K_INT, offsetof(Config, uiFps) },
};
/* same order as the Off fields, so the slot is just the field index */
static const CfgKey kOffKeys[] = {
    { 0x551A, 0, 0 },     { 0xDE0C, 0, 1 },     { 0x6C96, 0, 2 },     { 0xFB07, 0, 3 },
    { 0xAD04, 0, 4 },     { 0xBDFC, 0, 5 },     { 0x9501, 0, 6 },     { 0xF1CA, 0, 7 },
    { 0x3490, 0, 8 },     { 0x017D, 0, 9 },     { 0xBF72, 0, 10 },     { 0x3397, 0, 11 },
    { 0x7C17, 0, 12 },     { 0x2274, 0, 13 },     { 0x8CA7, 0, 14 },     { 0x4001, 0, 15 },
    { 0x7025, 0, 16 },     { 0x7678, 0, 17 },     { 0xF14B, 0, 18 },     { 0x49C4, 0, 19 },
    { 0x56EB, 0, 20 },     { 0xCC8E, 0, 21 },     { 0x9228, 0, 22 },     { 0x446A, 0, 23 },
    { 0x77D1, 0, 24 },     { 0x37F6, 0, 25 },     { 0x7B75, 0, 26 },     { 0xAFAE, 0, 27 },
    { 0x7CBE, 0, 28 },     { 0x9B69, 0, 29 },     { 0x2E09, 0, 30 },     { 0x5D8C, 0, 31 },
    { 0x5A55, 0, 32 },     { 0xB48F, 0, 33 }, 
};

static void setCfgKey(const CfgKey& k, char* v) {
    char* base = (char*)&cfg;
    switch (k.kind) {
    case K_BOOL:  *(bool*)(base + k.sl) = parseB(v); break;
    case K_INT:   *(int*)(base + k.sl) = (int)strtol(v, nullptr, 0); break;
    case K_FLOAT: *(float*)(base + k.sl) = parseF(v); break;
    case K_STR:   copyStr(base + k.sl, sizeof(cfg.process), v); break;
    default:
        if (!strcmp(v, "torso") || !strcmp(v, "body")) *(int*)(base + k.sl) = 1;
        else if (!strcmp(v, "nearest") || !strcmp(v, "any")) *(int*)(base + k.sl) = 2;
        else *(int*)(base + k.sl) = 0;
        break;
    }
}

static void loadConfig(const char* path, bool withOffsets) {
    static char file[8 << 10];
    if (!readFileAll(path, file, sizeof(file))) return;
    char* base = file;
    size_t total = strlen(base), pos = 0;
    char buf[256];
    while (pos < total) {
        size_t end = pos;
        while (end < total && base[end] != '\n') ++end;
        size_t len = end - pos;
        if (len > sizeof(buf) - 1) len = sizeof(buf) - 1;
        memcpy(buf, base + pos, len);
        buf[len] = 0;
        pos = end + 1;
        char* hash = findCh(buf, '#');
        if (hash) *hash = 0;
        char* k = buf;
        while (isSpace(*k)) ++k;
        char* eq = findCh(k, '=');
        if (!eq) continue;
        char* ke = eq;
        while (ke > k && isSpace(ke[-1])) --ke;
        *ke = 0;
        char* v = eq + 1;
        while (isSpace(*v)) ++v;
        size_t vl = strlen(v);
        while (vl && isSpace(v[vl - 1])) v[--vl] = 0;
        if (!*k || !*v) continue;

        uint32_t h = hashKey(k);
        bool done = false;
        for (const CfgKey& ck : kCfgKeys) {
            if (ck.h != h) continue;
            setCfgKey(ck, v);
            done = true;
            break;
        }
        if (done || !withOffsets) continue;
        for (const CfgKey& ok : kOffKeys) {
            if (ok.h != h) continue;
            parseU(v, (&o.vePointer)[ok.sl]);
            break;
        }
    }
}

class Mem {
public:
    HANDLE h = nullptr;
    DWORD pid = 0;
    uintptr_t moduleBase = 0;
    size_t moduleSize = 0;

    bool attach(const char* exe);
    void detach() {
        if (h) { CloseHandle(h); h = nullptr; }
        pid = 0;
        moduleBase = 0;
        moduleSize = 0;
    }

    bool readBytes(uintptr_t addr, void* out, size_t size) const {
        if (!h || addr < 0x10000) return false;
        SIZE_T got = 0;
        NTSTATUS st = ntReadVirtualMemory(h, (PVOID)addr, out, size, &got);
        return NT_SUCCESS(st) && got == size;
    }
    template <class T> T read(uintptr_t addr) const {
        T v{};
        readBytes(addr, &v, sizeof(T));
        return v;
    }
    bool writeBytes(uintptr_t addr, const void* in, size_t size) const {
        if (!h || addr < 0x10000) return false;
        SIZE_T put = 0;
        NTSTATUS st = ntWriteVirtualMemory(h, (PVOID)addr, (PVOID)in, size, &put);
        return NT_SUCCESS(st) && put == size;
    }
    template <class T> bool write(uintptr_t addr, T v) const { return writeBytes(addr, &v, sizeof(T)); }
} mem;

bool Mem::attach(const char* exe) {
    if (!initSyscalls()) { pr("[!] ntdll exports unavailable\n"); return false; }
    detach();

    pid = findPid(exe);
    if (!pid) { pr("[!] %s is not running - waiting\n", exe); return false; }

    MC_CLIENT_ID cid{ (HANDLE)(uintptr_t)pid, nullptr };
    MC_OBJECT_ATTRIBUTES oa{};
    oa.Length = sizeof(oa);

    const ACCESS_MASK tries[] = {
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_ALL_ACCESS,
    };
    NTSTATUS last = 0;
    for (ACCESS_MASK access : tries) {
        HANDLE nh = nullptr;
        last = ntOpenProcess(&nh, access, &oa, &cid);
        if (NT_SUCCESS(last) && nh) { h = nh; break; }
    }
    if (!h) {
        pr("[!] NtOpenProcess failed 0x%08lX - run as administrator\n", (unsigned long)last);
        pid = 0;
        return false;
    }

    if (!moduleFromPeb(h, moduleBase, moduleSize)) {
        if (!moduleFromToolhelp(pid, exe, moduleBase, moduleSize)) {
            pr("[!] module base unresolved\n");
            detach();
            return false;
        }
    }
    return true;
}

/* reads a Roblox string object into out (NUL terminated), returns its length */
static int readStrObj(uintptr_t obj, char* out, int cap) {
    if (!validPtr(obj)) return 0;
    uint64_t buf  = mem.read<uint64_t>(obj);
    uint64_t size = mem.read<uint64_t>(obj + 0x10);
    uint64_t capp = mem.read<uint64_t>(obj + 0x18);
    if (!size || size > 512 || capp < size) return 0;
    char tmp[128];
    char* dst = (out && cap > 0) ? out : tmp;
    int dcap = (out && cap > 0) ? cap : (int)sizeof(tmp);
    if ((int)size > dcap - 1) return 0;
    if (capp > 15) {
        if (!validPtr(buf)) return 0;
        if (!mem.readBytes((uintptr_t)buf, dst, (size_t)size)) return 0;
    } else if (!mem.readBytes(obj, dst, (size_t)size)) return 0;
    for (uint64_t i = 0; i < size; ++i) {
        unsigned char c = (unsigned char)dst[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    dst[size] = 0;
    return (int)size;
}

/* name of an instance (out may be null when only the length is needed) */
static int nameOf(uintptr_t inst, char* out, int cap) {
    if (!validPtr(inst)) return 0;
    uintptr_t holder = mem.read<uintptr_t>(inst + o.instName);
    int n = readStrObj(holder, out, cap);
    if (n) return n;
    return readStrObj(inst + o.instName, out, cap);
}

static int classOf(uintptr_t inst, char* out, int cap) {
    if (!validPtr(inst)) return 0;
    uintptr_t cd = mem.read<uintptr_t>(inst + o.instClass);
    if (!validPtr(cd)) return 0;
    uintptr_t nameStr = mem.read<uintptr_t>(cd + o.className);
    if (!validPtr(nameStr)) return 0;
    char buf[32]{};
    if (!mem.readBytes(nameStr, buf, 31)) return 0;
    int n = 0;
    for (; n < 31 && buf[n]; ++n) {
        char c = buf[n];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    if (!n) return 0;
    if (out && cap > 0) {
        int c2 = n < cap - 1 ? n : cap - 1;
        memcpy(out, buf, (size_t)c2);
        out[c2] = 0;
    }
    return n;
}

static bool classIs(uintptr_t inst, const char* lit) {
    char buf[32];
    if (!classOf(inst, buf, sizeof(buf))) return false;
    return !strcmp(buf, lit);
}

static bool nameIs(uintptr_t inst, const char* lit) {
    char buf[24];
    if (!nameOf(inst, buf, sizeof(buf))) return false;
    return !strcmp(buf, lit);
}

static size_t g_kidStride = 0;
enum { MAX_KIDS = 128 };

/* fills out[] with the valid child pointers, returns the count */
static int children(uintptr_t inst, uintptr_t* out, int cap) {
    if (!validPtr(inst) || cap <= 0) return 0;
    uintptr_t b = 0, e = 0;
    uintptr_t ctr = mem.read<uintptr_t>(inst + o.instKids);
    if (validPtr(ctr)) {
        b = mem.read<uintptr_t>(ctr);
        e = mem.read<uintptr_t>(ctr + 8);
    }
    if (!validPtr(b) || !validPtr(e) || e <= b) return 0;
    uint64_t span = e - b;
    /* the service list of a DataModel is a several-KB vector (294 slots in
       0.748), so the old MAX_KIDS*8 cap rejected it and killed the chain */
    if (span % 8 || span > (1u << 20)) return 0;
    size_t slots = (size_t)(span / 8);
    if (slots > 8192) slots = 8192;
    size_t stride = g_kidStride;
    if (!stride) {
        size_t probe = slots < 64 ? slots : 64;
        int g8 = 0, g16 = 0, t8 = 0, t16 = 0;
        for (size_t i = 0; i < probe; ++i) {
            uintptr_t c = mem.read<uintptr_t>(b + i * 8);
            bool good = validPtr(c) && (nameOf(c, nullptr, 0) || classOf(c, nullptr, 0));
            ++t8; if (good) ++g8;
            if (!(i & 1)) { ++t16; if (good) ++g16; }
        }
        stride = 8;
        {
            float s8 = t8 ? (float)g8 / (float)t8 : 0.f;
            float s16 = t16 ? (float)g16 / (float)t16 : 0.f;
            if (s16 > s8 + 0.2f) stride = 16;
        }
        if (slots >= 16) g_kidStride = stride;
    }
    int n = 0;
    for (size_t i = 0; i < slots && n < cap; i += stride / 8) {
        uintptr_t c = mem.read<uintptr_t>(b + i * 8);
        if (validPtr(c)) out[n++] = c;
    }
    return n;
}

struct Game {
    uintptr_t ve = 0, fakeDm = 0, dm = 0, ws = 0, cam = 0, players = 0, local = 0, localTeam = 0, lighting = 0;
    uintptr_t plist[MAX_KIDS]{};
    int nPlayers = 0;
    Vec3 camPos;
    Basis camBasis;
    float camFov = 1.2217f;
    bool ok = false;
} g_game;

struct AABB {
    Vec3 lo, hi;
    bool ok = false;
    void add(const Vec3& p, const Vec3& s) {
        Vec3 a{ p.x - s.x * 0.5f, p.y - s.y * 0.5f, p.z - s.z * 0.5f };
        Vec3 b{ p.x + s.x * 0.5f, p.y + s.y * 0.5f, p.z + s.z * 0.5f };
        if (!ok) { lo = a; hi = b; ok = true; return; }
        lo.x = mc::min(lo.x, a.x); lo.y = mc::min(lo.y, a.y); lo.z = mc::min(lo.z, a.z);
        hi.x = mc::max(hi.x, b.x); hi.y = mc::max(hi.y, b.y); hi.z = mc::max(hi.z, b.z);
    }
    Vec3 center() const { return { (lo.x + hi.x) * 0.5f, (lo.y + hi.y) * 0.5f, (lo.z + hi.z) * 0.5f }; }
    float height() const { return hi.y - lo.y; }
    void corner(int i, Vec3& out) const {
        out = { (i & 1) ? hi.x : lo.x, (i & 2) ? hi.y : lo.y, (i & 4) ? hi.z : lo.z };
    }
};

enum Joint : uint8_t {
    J_HEAD = 0, J_ROOT, J_UPPER, J_LOWER, J_TORSO,
    J_LSHOULDER, J_LELBOW, J_LHAND, J_RSHOULDER, J_RELBOW, J_RHAND,
    J_LTHIGH, J_LKNEE, J_LFOOT, J_RTHIGH, J_RKNEE, J_RFOOT, J_COUNT
};
static const char* kJointNames[J_COUNT] = {
    "Head", "HumanoidRootPart", "UpperTorso", "LowerTorso", "Torso",
    "LeftUpperArm", "LeftLowerArm", "LeftHand", "RightUpperArm", "RightLowerArm", "RightHand",
    "LeftUpperLeg", "LeftLowerLeg", "LeftFoot", "RightUpperLeg", "RightLowerLeg", "RightFoot",
};

static int jointOf(const char* n) {
    if (!strcmp(n, "Left Arm")) return J_LSHOULDER;
    if (!strcmp(n, "Right Arm")) return J_RSHOULDER;
    if (!strcmp(n, "Left Leg")) return J_LTHIGH;
    if (!strcmp(n, "Right Leg")) return J_RTHIGH;
    for (int i = 0; i < J_COUNT; ++i)
        if (!strcmp(n, kJointNames[i])) return i;
    return -1;
}

struct PartRef { uintptr_t prim; uint8_t joint; };

enum { MAX_CHARS = 40, MAX_PARTS = 24, NAME_LEN = 20, TOOL_LEN = 16 };

struct CharInfo {
    uintptr_t player = 0, model = 0, humanoid = 0, team = 0, headPrim = 0;
    uint8_t nPart = 0;
    bool isLocal = false, mate = false;
    PartRef parts[MAX_PARTS]{};
    wchar_t name[NAME_LEN]{}, tool[TOOL_LEN]{};
};

static CharInfo g_chars[MAX_CHARS];
static int g_nChars = 0;

/* UTF-8 with ACP fallback, always NUL terminated and truncated to cap */
static void widen(const char* s, wchar_t* out, int cap) {
    if (!out || cap < 2) return;
    out[0] = 0;
    if (!s || !*s) return;
    int need = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (need <= 1) {
        need = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
        if (need <= 1) return;
        MultiByteToWideChar(CP_ACP, 0, s, -1, out, need < cap ? need : cap);
    } else {
        MultiByteToWideChar(CP_UTF8, 0, s, -1, out, need < cap ? need : cap);
        for (int i = 0; i < cap - 1 && out[i]; ++i) {
            if (out[i] == 0xFFFD) {
                need = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
                if (need > 1) MultiByteToWideChar(CP_ACP, 0, s, -1, out, need < cap ? need : cap);
                break;
            }
        }
    }
    out[cap - 1] = 0;
}

static bool readPart(uintptr_t prim, Vec3& pos, Vec3& size) {
    if (!validPtr(prim)) return false;
    if (!mem.readBytes(prim + o.primPos, &pos, sizeof(Vec3))) return false;
    if (!mem.readBytes(prim + o.primSize, &size, sizeof(Vec3))) return false;
    if (!saneVec(pos) || fabsf(pos.x) > 1e5f || fabsf(pos.y) > 1e5f || fabsf(pos.z) > 1e5f) return false;
    if (!saneVec(size)) return false;
    size.x = fabsf(size.x); size.y = fabsf(size.y); size.z = fabsf(size.z);
    if (size.x > 300 || size.y > 300 || size.z > 300) return false;
    return true;
}

static uintptr_t primitiveOf(uintptr_t part) {
    uintptr_t prim = mem.read<uintptr_t>(part + o.primOfPart);
    if (!validPtr(prim)) return 0;
    if (mem.read<uintptr_t>(prim + o.primOwner) != part) return 0;
    return prim;
}

static void scanParts(uintptr_t cur, CharInfo& ch, int& budget, int depth) {
    if (depth > 2 || budget <= 0) return;
    uintptr_t kids[MAX_KIDS];
    int nk = children(cur, kids, MAX_KIDS);
    for (int i = 0; i < nk; ++i) {
        if (--budget <= 0) return;
        uintptr_t prim = primitiveOf(kids[i]);
        if (!prim) { scanParts(kids[i], ch, budget, depth + 1); continue; }
        char nm[24];
        int j = nameOf(kids[i], nm, sizeof(nm)) ? jointOf(nm) : -1;
        if (ch.nPart < MAX_PARTS)
            ch.parts[ch.nPart++] = PartRef{ prim, (uint8_t)(j < 0 ? 0xFF : (uint8_t)j) };
        if (!ch.headPrim && j == J_HEAD) ch.headPrim = prim;
    }
}

static void collectCharParts(uintptr_t model, CharInfo& ch) {
    ch.nPart = 0;
    ch.headPrim = 0;
    int budget = 200;
    scanParts(model, ch, budget, 0);
    int body = 0;
    for (int i = 0; i < ch.nPart; ++i) if (ch.parts[i].joint != 0xFF) ++body;
    if (body >= 3) {
        int n = 0;
        for (int i = 0; i < ch.nPart; ++i)
            if (ch.parts[i].joint != 0xFF) ch.parts[n++] = ch.parts[i];
        ch.nPart = (uint8_t)n;
    }
}

/* fallback when the player list is unavailable: group world primitives by model */
struct Group { uintptr_t model = 0; AABB box; uint8_t nPart = 0; PartRef parts[MAX_PARTS]{}; };

static int charsFromPrimitives() {
    uintptr_t world = mem.read<uintptr_t>(g_game.ws + o.wsWorld);
    if (!validPtr(world)) return 0;
    uintptr_t b = mem.read<uintptr_t>(world + o.worldPrims);
    uintptr_t e = mem.read<uintptr_t>(world + o.worldPrims + 8);
    if (!validPtr(b) || !validPtr(e) || e <= b) return 0;
    uint64_t span = e - b;
    if (span % 8 || span > (16ull << 20)) return 0;
    size_t n = (size_t)(span / 8);

    static Group groups[MAX_CHARS];
    int ng = 0;
    uint64_t chunk[256];
    for (size_t off = 0; off < n && ng < MAX_CHARS; ) {
        size_t take = (n - off) < 256 ? (n - off) : 256;
        if (!mem.readBytes(b + off * 8, chunk, (size_t)take * 8)) break;
        for (size_t i = 0; i < take; ++i) {
            uintptr_t p = (uintptr_t)chunk[i];
            if (!validPtr(p)) continue;
            uintptr_t owner = mem.read<uintptr_t>(p + o.primOwner);
            if (!validPtr(owner)) continue;
            uintptr_t model = mem.read<uintptr_t>(owner + o.instParent);
            if (!validPtr(model)) continue;
            Vec3 pos, sz;
            if (!readPart(p, pos, sz)) continue;
            Group* gr = nullptr;
            for (int g = 0; g < ng; ++g) if (groups[g].model == model) { gr = &groups[g]; break; }
            if (!gr) {
                if (ng >= MAX_CHARS) break;
                gr = &groups[ng++];
                gr->model = model;
            }
            gr->box.add(pos, sz);
            if (gr->nPart < MAX_PARTS) gr->parts[gr->nPart++] = PartRef{ p, 0xFF };
        }
        off += take;
    }
    int made = 0;
    for (int g = 0; g < ng && made < MAX_CHARS; ++g) {
        float h = groups[g].box.height();
        if (h < 2.5f || h > 12.f) continue;
        CharInfo& ch = g_chars[made];
        ch = CharInfo{};
        ch.model = groups[g].model;
        ch.nPart = groups[g].nPart;
        for (int i = 0; i < ch.nPart; ++i) ch.parts[i] = groups[g].parts[i];
        char nm[24];
        if (!nameOf(ch.model, nm, sizeof(nm))) strcpy(nm, "model");
        widen(nm, ch.name, NAME_LEN);
        ++made;
    }
    return made;
}

/* every character Model lives under Workspace. Player::ModelInstance is only
   populated for a couple of players at a time in 0.748, so the workspace
   list is the dependable source (matched to players by name). */
struct WsModel { uintptr_t model, hum; char name[24]; };
static WsModel g_wsModels[MAX_CHARS];
static int g_wsN = 0;

static void scanWorkspaceModels() {
    g_wsN = 0;
    if (!validPtr(g_game.ws)) return;
    uintptr_t kids[MAX_KIDS];
    int nk = children(g_game.ws, kids, MAX_KIDS);
    for (int i = 0; i < nk && g_wsN < MAX_CHARS; ++i) {
        uintptr_t mk[MAX_KIDS];
        int nm = children(kids[i], mk, MAX_KIDS);
        uintptr_t hum = 0;
        for (int k = 0; k < nm && !hum; ++k) {
            char cn[24]{};
            if (classOf(mk[k], cn, sizeof(cn)) && !strcmp(cn, "Humanoid")) hum = mk[k];
        }
        if (!hum) continue;
        WsModel& w = g_wsModels[g_wsN++];
        w.model = kids[i];
        w.hum = hum;
        if (!nameOf(kids[i], w.name, sizeof(w.name))) w.name[0] = 0;
    }
}

/* the local character: CameraSubject is its Humanoid, whose parent is the Model */
static uintptr_t localCharacterModel() {
    if (!validPtr(g_game.cam)) return 0;
    uintptr_t p = mem.read<uintptr_t>(g_game.cam + Offsets::Camera::CameraSubject);
    for (int i = 0; i < 2 && validPtr(p); ++i) {
        char cn[24]{};
        if (classOf(p, cn, sizeof(cn)) && !strcmp(cn, "Model")) return p;
        p = mem.read<uintptr_t>(p + o.instParent);
    }
    return 0;
}

static void refreshCharacters() {
    uintptr_t kids[MAX_KIDS];
    scanWorkspaceModels();
    uintptr_t localModel = localCharacterModel();
    int made = 0;
    for (int pi = 0; pi < g_game.nPlayers && made < MAX_CHARS; ++pi) {
        uintptr_t p = g_game.plist[pi];
        char nm[64]{};
        if (!readStrObj(mem.read<uintptr_t>(p + o.playerName), nm, sizeof(nm)) &&
            !nameOf(p, nm, sizeof(nm)))
            nm[0] = 0;
        /* the Workspace Model carries the account name (instance name), which
           is not the display name used for the label */
        char key[64]{};
        if (!nameOf(p, key, sizeof(key))) memcpy(key, nm, sizeof(key));

        uintptr_t model = 0, hum = 0;
        if (p == g_game.local) model = localModel;
        if (!validPtr(model)) model = mem.read<uintptr_t>(p + o.playerChar);
        bool isLocal = (p == g_game.local) || (validPtr(model) && model == localModel);

        int nk = 0;
        if (validPtr(model)) {
            nk = children(model, kids, MAX_KIDS);
            for (int i = 0; i < nk && !hum; ++i) {
                char cn[24]{};
                if (classOf(kids[i], cn, sizeof(cn)) && !strcmp(cn, "Humanoid")) hum = kids[i];
            }
        }
        if (!hum && key[0]) {   /* fall back to the workspace Model carrying this name */
            for (int i = 0; i < g_wsN; ++i) {
                if (strcmp(g_wsModels[i].name, key)) continue;
                model = g_wsModels[i].model;
                hum = g_wsModels[i].hum;
                nk = children(model, kids, MAX_KIDS);
                if (model == localModel) isLocal = true;
                break;
            }
        }
        if (!hum) continue;

        CharInfo& ch = g_chars[made];
        ch = CharInfo{};
        ch.player = p;
        ch.model = model;
        ch.humanoid = hum;
        ch.isLocal = isLocal;
        ch.team = mem.read<uintptr_t>(p + o.playerTeam);
        ch.mate = ch.team && g_game.localTeam && ch.team == g_game.localTeam && !ch.isLocal;
        if (!nm[0]) nameOf(model, nm, sizeof(nm));
        if (!nm[0]) strcpy(nm, "player");
        widen(nm, ch.name, NAME_LEN);
        if (cfg.toolFlag.load()) {
            for (int i = 0; i < nk; ++i) {
                char cn[24]{}, tn[48];
                if (classOf(kids[i], cn, sizeof(cn)) && !strcmp(cn, "Tool") &&
                    nameOf(kids[i], tn, sizeof(tn))) {
                    widen(tn, ch.tool, TOOL_LEN);
                    break;
                }
            }
        }
        collectCharParts(model, ch);
        ++made;
    }
    if (!made) made = charsFromPrimitives();
    g_nChars = made;
}

static uintptr_t fakeDmViaSignature() {
    /* mov rax,[rip+disp32] ; mov rax,[rax] : 48 8B 05 ?? ?? ?? ?? 48 8B 00 */
    if (!mem.moduleSize) return 0;
    enum { CHUNK = 1u << 15 };
    static unsigned char buf[CHUNK + 16];
    for (uintptr_t off = 0; off + 10 < mem.moduleSize; off += CHUNK) {
        size_t want = (size_t)(mem.moduleSize - off);
        if (want > CHUNK + 9) want = CHUNK + 9;
        if (!mem.readBytes(mem.moduleBase + off, buf, want)) continue;
        for (size_t i = 0; i + 10 <= want; ++i) {
            if (buf[i] != 0x48 || buf[i + 1] != 0x8B || buf[i + 2] != 0x05) continue;
            if (buf[i + 7] != 0x48 || buf[i + 8] != 0x8B || buf[i + 9] != 0x00) continue;
            uintptr_t at = mem.moduleBase + off + i;
            int32_t disp = mem.read<int32_t>(at + 3);
            uintptr_t slot = at + 7 + (intptr_t)disp;
            uintptr_t fake = mem.read<uintptr_t>(slot);
            if (!validPtr(fake)) continue;
            uintptr_t dm = mem.read<uintptr_t>(fake + o.fakeDmReal);
            if (validPtr(dm) && classIs(dm, "DataModel")) return fake;
        }
    }
    return 0;
}

static mc::atomic<int> g_state{ 0 };
static mc::atomic<bool> g_focused{ false };
/* last resolve reached Players but the local player was not replicated yet
   (menu / loading screen), as opposed to a genuinely broken offset chain */
static bool g_chainPartial = false;

static bool resolveGame(bool verbose) {
    uintptr_t ve = 0, fake = 0, dm = 0, ws = 0, cam = 0;
    g_chainPartial = false;

    ve = mem.read<uintptr_t>(mem.moduleBase + o.vePointer);
    if (!validPtr(ve)) {
        fake = fakeDmViaSignature();
        if (verbose) pr("[!] VisualEngine stale, signature fallback %s\n", fake ? "hit" : "missed");
        if (!fake) return false;
    }
    if (!fake) {
        fake = mem.read<uintptr_t>(ve + o.veFakeDm);
        if (!validPtr(fake)) return false;
    }
    dm = mem.read<uintptr_t>(fake + o.fakeDmReal);
    if (!validPtr(dm) || !classIs(dm, "DataModel")) return false;

    ws = mem.read<uintptr_t>(dm + o.dmWorkspace);
    char nm[24];
    if (!validPtr(ws) || !nameOf(ws, nm, sizeof(nm)) || strcmp(nm, "Workspace")) return false;
    cam = mem.read<uintptr_t>(ws + o.wsCamera);
    if (!validPtr(cam) || !classIs(cam, "Camera")) return false;

    uintptr_t players = 0, lighting = 0;
    uintptr_t kids[MAX_KIDS];
    int nk = children(dm, kids, MAX_KIDS);
    for (int i = 0; i < nk; ++i) {
        char cn[24];
        bool haveClass = classOf(kids[i], cn, sizeof(cn)) != 0;
        if (!players && (nameIs(kids[i], "Players") || (haveClass && !strcmp(cn, "Players"))))
            players = kids[i];
        if (!lighting && haveClass && !strcmp(cn, "Lighting")) lighting = kids[i];
        if (players && lighting) break;
    }
    if (!validPtr(players)) return false;

    g_game.ve = ve;
    g_game.fakeDm = fake;
    g_game.dm = dm;
    g_game.ws = ws;
    g_game.cam = cam;
    g_game.players = players;
    g_game.local = mem.read<uintptr_t>(players + o.playersLocal);
    if (!validPtr(g_game.local)) g_chainPartial = true;   /* still loading, not a bad offset */
    g_game.localTeam = validPtr(g_game.local) ? mem.read<uintptr_t>(g_game.local + o.playerTeam) : 0;
    g_game.lighting = lighting;
    g_game.nPlayers = children(players, g_game.plist, MAX_KIDS);
    g_game.camPos = mem.read<Vec3>(cam + o.camPos);
    float fov = mem.read<float>(cam + o.camFov);
    g_game.camFov = (fov > 0.2f && fov < 2.5f) ? fov : 1.2217f;

    float rot[9]{};
    g_game.camBasis.ok = false;
    if (mem.readBytes(cam + o.camRot, rot, sizeof(rot))) {
        g_game.camBasis.right = { rot[0], rot[3], rot[6] };
        g_game.camBasis.up    = { rot[1], rot[4], rot[7] };
        g_game.camBasis.back  = { rot[2], rot[5], rot[8] };
        g_game.camBasis.ok = saneVec(g_game.camBasis.right) && saneVec(g_game.camBasis.up) &&
                             saneVec(g_game.camBasis.back) &&
                             g_game.camBasis.right.len() > 0.9f && g_game.camBasis.right.len() < 1.1f;
    }

    bool ok = validPtr(g_game.local) && g_game.nPlayers > 0 && saneVec(g_game.camPos);
    g_game.ok = ok;
    g_state = ok ? 1 : 3;
    if (verbose) {
        pr("[+] chain ve=0x%llX dm=0x%llX ws=0x%llX cam=0x%llX players=0x%llX local=0x%llX\n",
               (unsigned long long)ve, (unsigned long long)dm, (unsigned long long)ws,
               (unsigned long long)cam, (unsigned long long)players, (unsigned long long)g_game.local);
        char cx[32], cy[32], cz[32], cf[32];
        pr("[+] camera %s,%s,%s  fov %s  players %d\n",
               fmtFloat(cx, g_game.camPos.x, 1), fmtFloat(cy, g_game.camPos.y, 1),
               fmtFloat(cz, g_game.camPos.z, 1), fmtFloat(cf, g_game.camFov, 3), g_game.nPlayers);
    }
    return ok;
}

struct Screen {
    int x = 0, y = 0, w = 0, h = 0;
    bool ok = false;
};

struct View {
    bool matrix = false;
    bool ok = false;
    float m[16]{};
    Vec3 pos, right, up, fwd;
    float focal = 1.f;
};

struct Entity {
    wchar_t name[NAME_LEN]{};
    wchar_t tool[TOOL_LEN]{};
    bool local = false;
    bool mate = false;
    bool onScreen = false;
    bool targeted = false;
    float l = 0, t = 0, r = 0, b = 0;
    float hp = 100, maxHp = 100;
    float dist = 0;
    Vec2 headScreen;
    Vec3 headWorld, torsoWorld, vel;
    Vec2 joints[J_COUNT];
    uint32_t jointMask = 0;
};

__attribute__((noinline)) static bool project(const View& v, const Screen& s, const Vec3& p, Vec2& out) {
    if (!v.ok || !s.ok) return false;
    if (v.matrix) {
        float x = v.m[0] * p.x + v.m[1] * p.y + v.m[2] * p.z + v.m[3];
        float y = v.m[4] * p.x + v.m[5] * p.y + v.m[6] * p.z + v.m[7];
        float w = v.m[12] * p.x + v.m[13] * p.y + v.m[14] * p.z + v.m[15];
        if (w < 0.05f || !sane(x) || !sane(y) || !sane(w)) return false;
        float nx = x / w, ny = y / w;
        if (fabsf(nx) > 50.f || fabsf(ny) > 50.f) return false;
        out.x = s.x + (nx * 0.5f + 0.5f) * s.w;
        out.y = s.y + (0.5f - ny * 0.5f) * s.h;
        return true;
    }
    Vec3 rel = p - v.pos;
    float depth = rel.dot(v.fwd);
    if (depth < 0.15f) return false;
    float sx = rel.dot(v.right);
    float sy = rel.dot(v.up);
    out.x = s.x + s.w * 0.5f + sx * v.focal / depth;
    out.y = s.y + s.h * 0.5f - sy * v.focal / depth;
    if (!sane(out.x) || !sane(out.y) || fabsf(out.x - s.x) > s.w * 30.f || fabsf(out.y - s.y) > s.h * 30.f) return false;
    return true;
}

__attribute__((noinline)) static int buildViews(View* out, int cap, const Screen& s) {
    int n = 0;
    if (!mem.moduleBase || cap <= 0) return 0;

    float m[16]{};
    if (mem.readBytes(g_game.ve + o.veViewMatrix, m, sizeof(m))) {
        bool ok = sane(m[0]) && sane(m[5]) && sane(m[12]) && sane(m[13]) && sane(m[14]);
        float l0 = sqrtf(m[0] * m[0] + m[1] * m[1] + m[2] * m[2]);
        float l3 = sqrtf(m[12] * m[12] + m[13] * m[13] + m[14] * m[14]);
        ok = ok && l0 > 0.05f && l3 > 0.3f;
        if (ok) {
            View v;
            v.matrix = true;
            v.ok = true;
            memcpy(v.m, m, sizeof(m));
            out[n++] = v;
        }
    }
    if (n < cap && g_game.camBasis.ok && saneVec(g_game.camPos)) {
        View v;
        v.matrix = false;
        v.ok = true;
        v.pos = g_game.camPos;
        v.right = g_game.camBasis.right;
        v.up = g_game.camBasis.up;
        v.fwd = g_game.camBasis.look();
        v.focal = (s.h * 0.5f) / tanf(g_game.camFov * 0.5f);
        out[n++] = v;
    }
    return n;
}

static HWND g_hwnd = nullptr;

struct WinPick { DWORD pid; HWND hwnd; long area; };
static BOOL CALLBACK pickWindow(HWND h, LPARAM lp) {
    WinPick* c = (WinPick*)lp;
    DWORD p = 0;
    GetWindowThreadProcessId(h, &p);
    if (p != c->pid || !IsWindowVisible(h)) return TRUE;
    RECT rc{};
    if (!GetClientRect(h, &rc)) return TRUE;
    long w = rc.right - rc.left, hh = rc.bottom - rc.top;
    if (w < 320 || hh < 200) return TRUE;
    if (w * hh > c->area) { c->area = w * hh; c->hwnd = h; }
    return TRUE;
}

static uintptr_t findGameWindow() {
    WinPick ctx{ mem.pid, nullptr, 0 };
    EnumWindows(pickWindow, (LPARAM)&ctx);
    return (uintptr_t)ctx.hwnd;
}

static Screen screenFrom(HWND hwnd) {
    Screen s;
    if (!hwnd) return s;
    RECT rc{};
    if (!GetClientRect(hwnd, &rc)) return s;
    POINT tl{ rc.left, rc.top };
    ClientToScreen(hwnd, &tl);
    s.x = tl.x; s.y = tl.y;
    s.w = rc.right - rc.left;
    s.h = rc.bottom - rc.top;
    s.ok = s.w > 200 && s.h > 200;
    return s;
}

static bool gameFocused() {
    if (!cfg.onlyFocused.load()) return true;
    if (!g_hwnd || !IsWindow(g_hwnd)) g_hwnd = (HWND)findGameWindow();
    if (!g_hwnd) return false;
    HWND fg = GetForegroundWindow();
    return fg && (fg == g_hwnd || GetAncestor(fg, GA_ROOT) == g_hwnd);
}

struct VelSample { uintptr_t key = 0; Vec3 pos, vel; uint64_t t = 0; };
static VelSample g_vel[64];
static int g_velN = 0, g_velNext = 0;

static Vec3 velocityFor(uintptr_t key, const Vec3& pos) {
    uint64_t now = nowMs();
    VelSample* slot = nullptr;
    for (int i = 0; i < g_velN; ++i) if (g_vel[i].key == key) { slot = &g_vel[i]; break; }
    if (!slot) {
        if (g_velN < 64) slot = &g_vel[g_velN++];
        else { slot = &g_vel[g_velNext]; g_velNext = (g_velNext + 1) & 63; }
        slot->key = key;
        slot->pos = pos;
        slot->vel = Vec3{};
        slot->t = now;
        return Vec3{};
    }
    float dt = (float)(now - slot->t) / 1000.f;
    if (dt > 0.002f && dt < 0.5f) {
        Vec3 nv = (pos - slot->pos) * (1.f / dt);
        if (saneVec(nv) && nv.len() < 400.f) slot->vel = slot->vel * 0.5f + nv * 0.5f;
    }
    slot->pos = pos;
    slot->t = now;
    return slot->vel;
}

struct Local {
    const CharInfo* ch = nullptr;
    AABB box;
    Vec3 head, torso;
    Vec3 jointWorld[J_COUNT];
    uint32_t jointMask = 0;
    Vec3 vel;
    float hp = 100, maxHp = 100, dist = 0;
};

__attribute__((noinline)) static int computeLocals(Local* out, int cap) {
    int n = 0;
    for (int ci = 0; ci < g_nChars && n < cap; ++ci) {
        const CharInfo& ch = g_chars[ci];
        Local& l = out[n];
        l = Local{};
        l.ch = &ch;
        for (int i = 0; i < ch.nPart; ++i) {
            const PartRef& pr = ch.parts[i];
            Vec3 p, sz;
            if (!readPart(pr.prim, p, sz)) continue;
            l.box.add(p, sz);
            if (pr.joint < J_COUNT) {
                l.jointWorld[pr.joint] = p;
                l.jointMask |= 1u << pr.joint;
            }
        }
        if (!l.box.ok) continue;
        l.hp = mem.read<float>(ch.humanoid + o.humHealth);
        l.maxHp = mem.read<float>(ch.humanoid + o.humMaxHealth);
        if (!sane(l.hp) || !sane(l.maxHp) || l.maxHp <= 0 || l.maxHp > 1e5f) { l.hp = 100; l.maxHp = 100; }
        if (l.hp <= 0.f) continue;

        if (l.jointMask & (1u << J_HEAD)) l.head = l.jointWorld[J_HEAD];
        else l.head = Vec3{ (l.box.lo.x + l.box.hi.x) * 0.5f, l.box.hi.y - l.box.height() * 0.1f, (l.box.lo.z + l.box.hi.z) * 0.5f };

        if (l.jointMask & (1u << J_UPPER)) l.torso = l.jointWorld[J_UPPER];
        else if (l.jointMask & (1u << J_TORSO)) l.torso = l.jointWorld[J_TORSO];
        else if (l.jointMask & (1u << J_ROOT)) l.torso = l.jointWorld[J_ROOT];
        else l.torso = l.box.center();

        l.vel = velocityFor(ch.player ? ch.player : ch.model, l.head);
        Vec3 c = l.box.center();
        l.dist = (c - g_game.camPos).len();
        ++n;
    }
    return n;
}

/* projects the 8 box corners, returns how many landed on screen */
static int bboxProject(const View& view, const Screen& s, const AABB& box,
                       float& lx, float& ly, float& rx, float& by) {
    lx = 1e9f; ly = 1e9f; rx = -1e9f; by = -1e9f;
    int got = 0;
    for (int k = 0; k < 8; ++k) {
        Vec3 c; box.corner(k, c);
        Vec2 p;
        if (!project(view, s, c, p)) continue;
        if (p.x < lx) lx = p.x;
        if (p.x > rx) rx = p.x;
        if (p.y < ly) ly = p.y;
        if (p.y > by) by = p.y;
        ++got;
    }
    return got;
}

__attribute__((noinline)) static int scoreView(const View& view, const Screen& s, const Local* locals, int n) {
    int on = 0;
    for (int i = 0; i < n; ++i) {
        float lx, ly, rx, by;
        int got = bboxProject(view, s, locals[i].box, lx, ly, rx, by);
        if (got >= 6 && rx > s.x && lx < s.x + s.w && by > s.y && ly < s.y + s.h) ++on;
    }
    return on;
}

__attribute__((noinline)) static int entitiesFrom(const View& view, const Screen& s, const Local* locals, int nLocals,
                        Entity* out, int cap) {
    const bool teamCheck = cfg.teamCheck.load();
    const bool drawSelf = cfg.drawSelf.load();
    int n = 0;
    for (int i = 0; i < nLocals && n < cap; ++i) {
        const Local& l = locals[i];
        if (l.ch->isLocal && !drawSelf) continue;
        if (teamCheck && l.ch->mate) continue;
        float lx, ly, rx, by;
        int got = bboxProject(view, s, l.box, lx, ly, rx, by);
        if (got < 6) continue;
        if (rx < s.x - 40 || lx > s.x + s.w + 40 || by < s.y - 40 || ly > s.y + s.h + 40) continue;

        float bw = rx - lx, bh = by - ly;
        if (bh > 1.f && bw > bh * 1.05f) {
            float c = (lx + rx) * 0.5f, half = bh * 0.525f;
            lx = c - half; rx = c + half;
        }

        Entity& e = out[n++];
        e = Entity{};
        memcpy(e.name, l.ch->name, sizeof(e.name));
        memcpy(e.tool, l.ch->tool, sizeof(e.tool));
        e.local = l.ch->isLocal;
        e.mate = l.ch->mate;
        e.l = lx; e.t = ly; e.r = rx; e.b = by;
        e.hp = l.hp; e.maxHp = l.maxHp; e.dist = l.dist;
        e.headWorld = l.head;
        e.torsoWorld = l.torso;
        e.vel = l.vel;
        e.jointMask = l.jointMask;
        for (int j = 0; j < J_COUNT; ++j) {
            if (!(l.jointMask & (1u << j))) continue;
            Vec2 p;
            if (project(view, s, l.jointWorld[j], p)) e.joints[j] = p;
            else e.jointMask &= ~(1u << j);
        }
        Vec2 hp;
        if (project(view, s, l.head, hp)) e.headScreen = hp;
        else e.headScreen = { (lx + rx) * 0.5f, ly + (by - ly) * 0.12f };
        e.onScreen = true;
    }
    return n;
}

__attribute__((noinline)) static void refreshCamera() {
    if (!validPtr(g_game.cam)) return;
    Vec3 p = mem.read<Vec3>(g_game.cam + o.camPos);
    if (saneVec(p) && !p.zero()) g_game.camPos = p;
    float rot[9]{};
    if (mem.readBytes(g_game.cam + o.camRot, rot, sizeof(rot))) {
        Vec3 r{ rot[0], rot[3], rot[6] }, u{ rot[1], rot[4], rot[7] }, b{ rot[2], rot[5], rot[8] };
        bool unit = r.len() > 0.9f && r.len() < 1.1f && u.len() > 0.9f && u.len() < 1.1f &&
                    b.len() > 0.9f && b.len() < 1.1f;
        bool ortho = fabsf(r.dot(u)) < 0.03f && fabsf(r.dot(b)) < 0.03f && fabsf(u.dot(b)) < 0.03f;
        if (saneVec(r) && saneVec(u) && saneVec(b) && unit && ortho) {
            g_game.camBasis = { r, u, b, true };
        }
    }
    float fov = mem.read<float>(g_game.cam + o.camFov);
    if (fov > 0.2f && fov < 2.5f) g_game.camFov = fov;
}

static Vec3 predicted(const Entity& e, Vec3 p) {
    float ms = cfg.aimPredMs.load();
    if (ms <= 0.f || e.vel.zero()) return p;
    return p + e.vel * (ms * 0.001f);
}

static bool aimUpdate(Entity* ents, int n, const View& view, const Screen& s) {
    if (!cfg.aim.load() || !g_focused.load() || !g_game.camBasis.ok || !s.ok) return false;
    if (!validPtr(g_game.cam)) return false;
    if (!(GetAsyncKeyState(cfg.aimKey.load()) & 0x8000)) return false;

    const float cx = s.x + s.w * 0.5f, cy = s.y + s.h * 0.5f;
    const float maxd = cfg.aimFov.load();
    const int part = cfg.aimPart.load();
    const float maxDist = cfg.aimMaxDist.load();
    const bool teamCheck = cfg.teamCheck.load();

    float bestDist = maxd;
    Entity* best = nullptr;
    Vec3 bestWorld;
    for (int i = 0; i < n; ++i) {
        Entity& e = ents[i];
        if (e.local || e.hp <= 0.f) continue;
        if (teamCheck && e.mate) continue;
        if (maxDist > 0.f && e.dist > maxDist) continue;

        Vec3 w = predicted(e, (part == 1) ? e.torsoWorld : e.headWorld);
        Vec2 sp;
        if (!project(view, s, w, sp)) continue;
        float dx = sp.x - cx, dy = sp.y - cy;
        float d = sqrtf(dx * dx + dy * dy);

        if (part == 2) {
            Vec3 tw = predicted(e, e.torsoWorld);
            Vec2 tp;
            if (project(view, s, tw, tp)) {
                float tdx = tp.x - cx, tdy = tp.y - cy;
                float td = sqrtf(tdx * tdx + tdy * tdy);
                if (td < d) { d = td; w = tw; }
            }
        }
        if (d < bestDist) { bestDist = d; best = &e; bestWorld = w; }
    }
    if (!best) return false;

    Vec3 target = bestWorld + Vec3{ 0, cfg.aimOffsetY.load(), 0 };
    Vec3 look = target - g_game.camPos;
    if (look.len() < 0.5f) return false;

    Basis want = basisForLook(look.norm());
    const float t = clampf(1.f / (clampf(cfg.aimSmooth.load(), 1.f, 30.f) * 1.5f), 0.12f, 0.95f);
    const float k = 1.f - t;
    const Basis& cur = g_game.camBasis;
    Basis nb;
    nb.right = cur.right * k + want.right * t;
    nb.up = cur.up * k + want.up * t;
    nb.back = cur.back * k + want.back * t;
    if (!saneVec(nb.right) || !saneVec(nb.back)) return false;
    nb.right = nb.right.norm();
    nb.back = nb.back.norm();
    nb.up = cross(nb.back, nb.right).norm();
    nb.right = cross(nb.up, nb.back).norm();
    if (!saneVec(nb.up) || nb.right.len() < 0.5f) return false;
    nb.ok = true;

    float rot[9] = {
        nb.right.x, nb.up.x, nb.back.x,
        nb.right.y, nb.up.y, nb.back.y,
        nb.right.z, nb.up.z, nb.back.z,
    };
    if (mem.writeBytes(g_game.cam + o.camRot, rot, sizeof(rot))) {
        g_game.camBasis = nb;
        best->targeted = true;
        return true;
    }
    return false;
}

struct WriterSaved {
    uintptr_t hum = 0;
    unsigned short woff = 0, coff = 0;
    float walk = 16.f;
    float check = 16.f;
    bool ok = false;
    bool warned = false;
};
static WriterSaved g_writer;

static uintptr_t localHumanoid() {
    for (const auto& ch : g_chars)
        if (ch.isLocal && validPtr(ch.humanoid)) return ch.humanoid;
    return 0;
}

static bool saneSpeed(float f) { return f >= 1.f && f <= 1000.f; }

static bool findSpeedPair(uintptr_t hum, unsigned short& wo, unsigned short& co) {
    float a = 0.f, b = 0.f;
    if (mem.readBytes(hum + o.humWalk, &a, 4) && saneSpeed(a) &&
        mem.readBytes(hum + o.humWalkCheck, &b, 4) && saneSpeed(b) && fabsf(a - b) < 0.05f) {
        wo = (unsigned short)o.humWalk;
        co = (unsigned short)o.humWalkCheck;
        return true;
    }
    for (unsigned off = 0x100; off < 0x400; off += 4) {
        if (!mem.readBytes(hum + off, &a, 4)) return false;
        if (!saneSpeed(a)) continue;
        for (unsigned o2 = off + 0x100; o2 < off + 0x400; o2 += 4) {
            if (!mem.readBytes(hum + o2, &b, 4)) break;
            if (saneSpeed(b) && fabsf(a - b) < 0.05f) {
                wo = (unsigned short)off;
                co = (unsigned short)o2;
                return true;
            }
        }
    }
    return false;
}

static void writerRestore() {
    if (!g_writer.ok) return;
    if (g_writer.hum && g_writer.hum == localHumanoid()) {
        mem.write<float>(g_writer.hum + g_writer.woff, g_writer.walk);
        mem.write<float>(g_writer.hum + g_writer.coff, g_writer.check);
    }
    g_writer.ok = false;
    g_writer.hum = 0;
}

static void writerUpdate() {
    if (!cfg.writer.load()) { writerRestore(); return; }
    for (const auto& ch : g_chars) {
        if (!ch.isLocal || !validPtr(ch.humanoid)) continue;
        if (mem.read<uintptr_t>(ch.humanoid + o.instParent) != ch.model) break;
        if (g_writer.hum != ch.humanoid) {
            unsigned short wo = 0, co = 0;
            float w = 0.f, c = 0.f;
            if (!findSpeedPair(ch.humanoid, wo, co)) {
                if (!g_writer.warned) { g_writer.warned = true; pr("[!] walkspeed fields not found\n"); }
                break;
            }
            mem.readBytes(ch.humanoid + wo, &w, 4);
            mem.readBytes(ch.humanoid + co, &c, 4);
            g_writer.hum = ch.humanoid;
            g_writer.woff = wo;
            g_writer.coff = co;
            g_writer.walk = saneSpeed(w) ? w : cfg.walkspeed.load();
            g_writer.check = saneSpeed(c) ? c : g_writer.walk;
            g_writer.ok = true;
            g_writer.warned = false;
        }
        float want = cfg.walkspeed.load();
        float check = cfg.walkCheck.load();
        if (check <= 0.f) check = want;
        if (check < want) check = want;
        if (cfg.walkCheckSpoof.load()) mem.write<float>(ch.humanoid + g_writer.coff, check);
        mem.write<float>(ch.humanoid + g_writer.woff, want);
        float back = 0.f;
        if (mem.readBytes(ch.humanoid + g_writer.woff, &back, 4) && fabsf(back - want) > 0.5f && !g_writer.warned) {
            g_writer.warned = true;
            pr("[!] walkspeed reverted by the game (%.1f -> %.1f), stopping\n", want, back);
            g_writer.ok = false;
            g_writer.hum = 0;
        }
        break;
    }
}

struct LightSaved {
    uintptr_t inst = 0;
    float ambient[3]{ 0.5f, 0.5f, 0.5f };
    float outdoor[3]{ 0.5f, 0.5f, 0.5f };
    float brightness = 1.f;
    float fogStart = 0.f;
    float fogEnd = 2000.f;
    unsigned char shadows = 1;
};
static LightSaved g_light;
static bool g_lightApplied = false;
static uint64_t g_lightAt = 0;

static bool writeColor3(uintptr_t addr, float r, float g, float b) {
    float v[3] = { r, g, b };
    return mem.writeBytes(addr, v, sizeof(v));
}

static void lightingRestore() {
    if (!g_lightApplied) return;
    if (validPtr(g_light.inst) && g_light.inst == g_game.lighting) {
        writeColor3(g_light.inst + o.lightAmbient, g_light.ambient[0], g_light.ambient[1], g_light.ambient[2]);
        writeColor3(g_light.inst + o.lightOutdoor, g_light.outdoor[0], g_light.outdoor[1], g_light.outdoor[2]);
        mem.write<float>(g_light.inst + o.lightBright, g_light.brightness);
        mem.write<float>(g_light.inst + o.lightFogStart, g_light.fogStart);
        mem.write<float>(g_light.inst + o.lightFogEnd, g_light.fogEnd);
        mem.write<unsigned char>(g_light.inst + o.lightShadows, g_light.shadows);
    }
    g_lightApplied = false;
}

static void lightingUpdate(bool force) {
    if (!validPtr(g_game.lighting)) return;
    uint64_t now = nowMs();
    if (!force && now - g_lightAt < 400) return;
    if (!cfg.fullbright.load()) { lightingRestore(); g_lightAt = now; return; }

    if (!g_lightApplied || g_light.inst != g_game.lighting) {
        g_light.inst = g_game.lighting;
        mem.readBytes(g_light.inst + o.lightAmbient, g_light.ambient, sizeof(g_light.ambient));
        mem.readBytes(g_light.inst + o.lightOutdoor, g_light.outdoor, sizeof(g_light.outdoor));
        g_light.brightness = mem.read<float>(g_light.inst + o.lightBright);
        g_light.fogStart = mem.read<float>(g_light.inst + o.lightFogStart);
        g_light.fogEnd = mem.read<float>(g_light.inst + o.lightFogEnd);
        g_light.shadows = mem.read<unsigned char>(g_light.inst + o.lightShadows);
        g_lightApplied = true;
    }
    writeColor3(g_light.inst + o.lightAmbient, 1.f, 1.f, 1.f);
    writeColor3(g_light.inst + o.lightOutdoor, 1.f, 1.f, 1.f);
    mem.write<float>(g_light.inst + o.lightBright, 3.f);
    mem.write<float>(g_light.inst + o.lightFogStart, 0.f);
    mem.write<float>(g_light.inst + o.lightFogEnd, 1e6f);
    mem.write<unsigned char>(g_light.inst + o.lightShadows, 0);
    g_lightAt = now;
}

enum { MAX_ENTS = MAX_CHARS };
struct Frame {
    Entity ents[MAX_ENTS];
    int n = 0;
    Screen screen;
    wchar_t focus[NAME_LEN]{};
    bool active = false;
    uint64_t gen = 0;
};

static Frame      g_pub, g_work, g_snap;
static SRWLOCK    g_frameLock = SRWLOCK_INIT;
static uint64_t   g_gen = 0;
static View       g_view;
static mc::atomic<int> g_players{ 0 }, g_drawn{ 0 };
static mc::atomic<bool> g_running{ true };

static void grabFrame(Frame& out) {
    AcquireSRWLockShared(&g_frameLock);
    memcpy(&out, &g_pub, sizeof(Frame));
    ReleaseSRWLockShared(&g_frameLock);
}

static void publishFrame() {
    AcquireSRWLockExclusive(&g_frameLock);
    g_work.gen = ++g_gen;
    memcpy(&g_pub, &g_work, sizeof(Frame));
    ReleaseSRWLockExclusive(&g_frameLock);
}

static void publishIdle() {
    g_work.n = 0;
    g_work.active = false;
    g_work.focus[0] = 0;
    publishFrame();
}

static bool buildSnapshot() {
    g_focused = false;
    if (!g_game.ok) return false;
    if (!g_hwnd || !IsWindow(g_hwnd)) g_hwnd = (HWND)findGameWindow();
    if (!g_hwnd) return false;
    if (!gameFocused()) return false;
    g_focused = true;
    Screen screen = screenFrom(g_hwnd);
    if (!screen.ok) return false;

    refreshCamera();
    static Local locals[MAX_CHARS];
    int nl = computeLocals(locals, MAX_CHARS);

    View views[2];
    int nv = buildViews(views, 2, screen);
    if (!nv) return false;

    int best = 0, bestScore = -1;
    for (int i = 0; i < nv; ++i) {
        int sc = scoreView(views[i], screen, locals, nl) + (views[i].matrix ? 1 : 0);
        if (sc > bestScore) { bestScore = sc; best = i; }
    }
    g_view = views[best];
    g_work.n = entitiesFrom(views[best], screen, locals, nl, g_work.ents, MAX_ENTS);
    g_work.screen = screen;
    return true;
}

static DWORD WINAPI dataThread(LPVOID) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    uint64_t lastRefresh = 0, lastAttach = 0;
    int failBackoff = 120;

    while (g_running.load()) {
        uint64_t now = nowMs();
        if (!mem.h) {
            g_focused = false;
            g_state = 2;
            g_players = 0;
            g_drawn = 0;
            publishIdle();
            if (now - lastAttach >= 1500) {
                lastAttach = now;
                if (mem.attach(cfg.process)) { g_hwnd = nullptr; lastRefresh = 0; }
            }
            Sleep(250);
            continue;
        }

        int refreshMs = mc::max(120, cfg.refreshMs);
        if (!g_game.ok || now - lastRefresh >= (uint64_t)refreshMs) {
            lastRefresh = now;
            if (resolveGame(false)) {
                failBackoff = 120;
                refreshCharacters();
            } else {
                g_game.ok = false;
                g_focused = false;
                g_players = 0;
                g_drawn = 0;
                if (WaitForSingleObject(mem.h, 0) == WAIT_OBJECT_0) {
                    mem.detach();
                    g_hwnd = nullptr;
                    g_state = 2;
                } else {
                    g_state = g_chainPartial ? 5 : 3;
                }
                publishIdle();
                Sleep(failBackoff);
                if (failBackoff < 1000) failBackoff += 220;
                continue;
            }
        }

        if (cfg.onlyFocused.load() && !gameFocused()) {
            g_focused = false;
            publishIdle();
            Sleep(50);
            continue;
        }

        if (!buildSnapshot()) {
            g_focused = false;
            publishIdle();
            Sleep(80);
            continue;
        }

        aimUpdate(g_work.ents, g_work.n, g_view, g_work.screen);
        writerUpdate();
        lightingUpdate(false);

        int drawn = 0;
        g_work.focus[0] = 0;
        for (int i = 0; i < g_work.n; ++i) {
            const Entity& e = g_work.ents[i];
            if (e.targeted) memcpy(g_work.focus, e.name, sizeof(g_work.focus));
            if (!e.local) ++drawn;
        }
        g_work.active = cfg.esp.load() || cfg.aim.load();
        g_players = g_nChars;
        g_drawn = drawn;
        g_state = 1;
        publishFrame();

        Sleep((DWORD)mc::max(1, cfg.tickMs));
    }
    return 0;
}

static const char* vkName(int vk) {
    switch (vk) {
        case VK_LBUTTON: return "LMB";
        case VK_RBUTTON: return "RMB";
        case VK_MBUTTON: return "MMB";
        case VK_XBUTTON1: return "MB4";
        case VK_XBUTTON2: return "MB5";
        case VK_SHIFT: return "SHIFT";
        case VK_MENU: return "ALT";
        default: return "VK";
    }
}

struct R { float x, y, w, h; };
struct C { int r, g, b, a; };

static HDC        g_memDC = nullptr;
static HBITMAP    g_dib = nullptr;
static HBITMAP    g_oldBmp = nullptr;
static void*      g_bits = nullptr;
static HDC        g_txtDC = nullptr;
static HBITMAP    g_txtBmp = nullptr;
static unsigned*  g_txtBits = nullptr;
static int        g_bw = 0, g_bh = 0;
static int        g_vx = 0, g_vy = 0;
static HWND       g_overlay = nullptr;
static float      g_sc = 1.f, g_ox = 0.f, g_oy = 0.f;
static mc::atomic<uint64_t> g_cfgStamp{ 0 };

enum { TXT_W = 600, TXT_H = 80 };

static C col(int r, int g, int b, int a = 255) { return C{ r, g, b, a }; }

static inline void putPx(int x, int y, int r, int g, int b, int a) {
    if (a <= 0 || (unsigned)x >= (unsigned)g_bw || (unsigned)y >= (unsigned)g_bh) return;
    unsigned char* p = (unsigned char*)g_bits + ((size_t)y * (size_t)g_bw + (size_t)x) * 4;
    if (a >= 255) { p[0] = (unsigned char)b; p[1] = (unsigned char)g; p[2] = (unsigned char)r; p[3] = 255; return; }
    int ia = 255 - a;
    p[0] = (unsigned char)((b * a + p[0] * ia) / 255);
    p[1] = (unsigned char)((g * a + p[1] * ia) / 255);
    p[2] = (unsigned char)((r * a + p[2] * ia) / 255);
    p[3] = (unsigned char)(a + p[3] * ia / 255);
}

static void fill(float x, float y, float w, float h, const C& c) {
    x = (x - g_ox) * g_sc; y = (y - g_oy) * g_sc; w *= g_sc; h *= g_sc;
    int x0 = (int)x, y0 = (int)y, x1 = (int)(x + w + 0.5f), y1 = (int)(y + h + 0.5f);
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_bw) x1 = g_bw;
    if (y1 > g_bh) y1 = g_bh;
    if (x0 >= x1 || y0 >= y1) return;
    if (c.a >= 255) {
        unsigned v = (unsigned)c.b | ((unsigned)c.g << 8) | ((unsigned)c.r << 16) | 0xFF000000u;
        for (int yy = y0; yy < y1; ++yy) {
            unsigned* row = (unsigned*)((unsigned char*)g_bits + (size_t)yy * (size_t)g_bw * 4) + x0;
            for (int n = x1 - x0; n--; ) *row++ = v;
        }
        return;
    }
    for (int yy = y0; yy < y1; ++yy)
        for (int xx = x0; xx < x1; ++xx) putPx(xx, yy, c.r, c.g, c.b, c.a);
}

static void frame(const R& r, const C& c, float t = 1.f) {
    if (r.w <= 0 || r.h <= 0) return;
    fill(r.x, r.y, r.w, t, c);
    fill(r.x, r.y + r.h - t, r.w, t, c);
    fill(r.x, r.y + t, t, r.h - t * 2.f, c);
    fill(r.x + r.w - t, r.y + t, t, r.h - t * 2.f, c);
}

static void dot(float cx, float cy, float rad, const C& c) {
    cx = (cx - g_ox) * g_sc; cy = (cy - g_oy) * g_sc; rad *= g_sc;
    int x0 = (int)(cx - rad), x1 = (int)(cx + rad) + 1;
    int y0 = (int)(cy - rad), y1 = (int)(cy + rad) + 1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_bw) x1 = g_bw;
    if (y1 > g_bh) y1 = g_bh;
    float r2 = rad * rad;
    for (int yy = y0; yy < y1; ++yy) {
        float dy = (float)yy + 0.5f - cy;
        for (int xx = x0; xx < x1; ++xx) {
            float dx = (float)xx + 0.5f - cx;
            if (dx * dx + dy * dy <= r2) putPx(xx, yy, c.r, c.g, c.b, c.a);
        }
    }
}

static void line(float x1, float y1, float x2, float y2, float th, const C& c) {
    float dx = x2 - x1, dy = y2 - y1;
    float len = sqrtf(dx * dx + dy * dy);
    int n = (int)(len * g_sc * 1.3f) + 1;
    float rad = th * 0.5f;
    for (int i = 0; i <= n; ++i) {
        float t = (float)i / (float)n;
        dot(x1 + dx * t, y1 + dy * t, rad, c);
    }
}

static void arc(float cx, float cy, float rad, float th, const C& c, int a0, int a1, int step) {
    for (int a = a0; a < a1; a += step) {
        float t = (float)a * 0.0174533f;
        dot(cx + cosf(t) * rad, cy + sinf(t) * rad, th * 0.5f, c);
    }
}

static void circle(float cx, float cy, float rad, float th, const C& c) {
    arc(cx, cy, rad, th, c, 0, 360, 4);
}

enum { F_TITLE, F_NAME, F_SMALL, F_TINY, F_BADGE, F_COUNT };
static const int kFh[F_COUNT] = { 19, 14, 11, 10, 9 };
static const int kFw[F_COUNT] = { 700, 700, 400, 400, 700 };
static HFONT g_font[F_COUNT];
static int   g_fontPx[F_COUNT];

static HFONT fontFor(int id, int hpx) {
    if (g_font[id] && g_fontPx[id] == hpx) return g_font[id];
    if (g_font[id]) DeleteObject(g_font[id]);
    g_font[id] = CreateFontW(-hpx, 0, 0, 0, kFw[id], 0, 0, 0, DEFAULT_CHARSET, OUT_TT_PRECIS,
                             CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    g_fontPx[id] = hpx;
    return g_font[id];
}

static int textWidth(int id, const wchar_t* s, int n) {
    if (!g_txtDC || n <= 0) return 0;
    HGDIOBJ o = SelectObject(g_txtDC, fontFor(id, (int)(kFh[id] * g_sc + 0.5f)));
    SIZE sz{};
    GetTextExtentPoint32W(g_txtDC, s, n, &sz);
    SelectObject(g_txtDC, o);
    return sz.cx;
}

static void blitMask(int x, int y, int w, int h, int r, int g, int b, int alpha) {
    for (int yy = 0; yy < h; ++yy) {
        const unsigned* row = g_txtBits + (size_t)yy * TXT_W;
        for (int xx = 0; xx < w; ++xx) {
            int cov = (int)((row[xx] >> 8) & 0xFF);
            if (cov) putPx(x + xx - 2, y + yy - 2, r, g, b, cov * alpha / 255);
        }
    }
}

static void txt(const wchar_t* s, int id, const R& ri, const C& c, int align = 0, bool shadow = true) {
    int n = 0;
    if (!s) return;
    while (s[n]) ++n;
    if (!n || !g_txtDC) return;
    int hpx = (int)(kFh[id] * g_sc + 0.5f);
    int tw = textWidth(id, s, n);
    float dx = (ri.x - g_ox) * g_sc, dy = (ri.y - g_oy) * g_sc;
    float dw = ri.w * g_sc, dh = ri.h * g_sc;
    int x = (int)(dx + (align == 1 ? (dw - (float)tw) * 0.5f : align == 2 ? dw - (float)tw : 0.f) + 0.5f);
    int y = (int)(dy + (dh - (float)hpx) * 0.5f + 0.5f);
    int w = tw + 4, h = hpx + 4;
    if (w > TXT_W) w = TXT_W;
    if (h > TXT_H) h = TXT_H;
    memset(g_txtBits, 0, (size_t)TXT_W * (size_t)h * 4);
    HGDIOBJ o = SelectObject(g_txtDC, fontFor(id, hpx));
    SetBkMode(g_txtDC, TRANSPARENT);
    SetTextColor(g_txtDC, 0x00FFFFFFu);
    TextOutW(g_txtDC, 2, 2, s, n);
    SelectObject(g_txtDC, o);
    if (shadow) blitMask(x + 1, y + 1, w, h, 0, 0, 0, 190);
    blitMask(x, y, w, h, c.r, c.g, c.b, c.a);
}

static void panel(const R& r, const C& fillC, const C& border, float bw = 1.f) {
    if (r.w <= 0 || r.h <= 0) return;
    fill(r.x, r.y, r.w, r.h, fillC);
    if (bw > 0) frame(r, border, bw);
}

/* copies src into dst, truncating to n chars with an ellipsis */
static void clipInto(wchar_t* dst, int cap, const wchar_t* src, int n) {
    int len = 0;
    while (src[len] && len < cap - 1) ++len;
    if (len <= n) {
        memcpy(dst, src, (size_t)len * sizeof(wchar_t));
        dst[len] = 0;
        return;
    }
    int take = n - 1 < cap - 2 ? n - 1 : cap - 2;
    memcpy(dst, src, (size_t)take * sizeof(wchar_t));
    dst[take] = 0x2026;
    dst[take + 1] = 0;
}

static C healthColor(float f) {
    f = clampf(f, 0.f, 1.f);
    return col((int)(255.f * (1.f - f)), (int)(64.f + 165.f * f), (int)(80.f + 80.f * f));
}

static void drawSkeleton(const Entity& e, const C& accent) {
    if (!cfg.skeleton.load() || !e.jointMask) return;
    C bone = col(accent.r, accent.g, accent.b, 210);
    C shad = col(0, 0, 0, 170);
    unsigned char pairs[14][2];
    int np = 0;
    auto add = [&](int a, int b) { if (np < 14) { pairs[np][0] = (unsigned char)a; pairs[np][1] = (unsigned char)b; ++np; } };
    const bool r15 = (e.jointMask & (1u << J_UPPER)) && (e.jointMask & (1u << J_LOWER));
    if (r15) {
        add(J_HEAD, J_UPPER); add(J_UPPER, J_LOWER); add(J_UPPER, J_LSHOULDER); add(J_LSHOULDER, J_LELBOW);
        add(J_LELBOW, J_LHAND); add(J_UPPER, J_RSHOULDER); add(J_RSHOULDER, J_RELBOW); add(J_RELBOW, J_RHAND);
        add(J_LOWER, J_LTHIGH); add(J_LTHIGH, J_LKNEE); add(J_LKNEE, J_LFOOT);
        add(J_LOWER, J_RTHIGH); add(J_RTHIGH, J_RKNEE); add(J_RKNEE, J_RFOOT);
    } else if (e.jointMask & (1u << J_TORSO)) {
        add(J_HEAD, J_TORSO); add(J_TORSO, J_LSHOULDER); add(J_TORSO, J_RSHOULDER);
        add(J_TORSO, J_LTHIGH); add(J_TORSO, J_RTHIGH);
        if (e.jointMask & (1u << J_LFOOT)) { add(J_LTHIGH, J_LKNEE); add(J_LKNEE, J_LFOOT); }
        if (e.jointMask & (1u << J_RFOOT)) { add(J_RTHIGH, J_RKNEE); add(J_RKNEE, J_RFOOT); }
    } else {
        return;
    }
    for (int pass = 0; pass < 2; ++pass) {
        float th = pass ? 1.4f : 3.4f;
        float off = pass ? 0.f : 0.5f;
        const C& cc = pass ? bone : shad;
        for (int i = 0; i < np; ++i) {
            int a = pairs[i][0], b = pairs[i][1];
            if (!(e.jointMask & (1u << a)) || !(e.jointMask & (1u << b))) continue;
            float ax = e.joints[a].x + off, ay = e.joints[a].y + off;
            float bx = e.joints[b].x + off, by = e.joints[b].y + off;
            if ((ax - bx) * (ax - bx) + (ay - by) * (ay - by) < 4.f) continue;
            line(ax, ay, bx, by, th, cc);
        }
    }
}

static void drawEntity(const Entity& e) {
    float w = e.r - e.l, h = e.b - e.t;
    if (w < 2.f || h < 2.f) return;
    float l = e.l, t = e.t, r = e.r, b = e.b;
    w = mc::min(w, 900.f);
    h = mc::min(h, 1200.f);

    C accent = e.local ? col(90, 180, 255) : (e.mate ? col(130, 160, 255) : col(0, 229, 160));
    if (e.targeted) accent = col(255, 255, 255);

    drawSkeleton(e, accent);

    float k = mc::min(15.f, mc::min(w * 0.34f, h * 0.20f));
    float th = e.local ? 1.3f : 1.7f;
    float segs[8][4] = {
        { l, t, l + k, t }, { l, t, l, t + k }, { r, t, r - k, t }, { r, t, r, t + k },
        { l, b, l + k, b }, { l, b, l, b - k }, { r, b, r - k, b }, { r, b, r, b - k },
    };
    C shad = col(0, 0, 0, 200);
    for (auto& s : segs) line(s[0] + 0.6f, s[1] + 0.6f, s[2] + 0.6f, s[3] + 0.6f, th + 2.f, shad);
    for (auto& s : segs) line(s[0], s[1], s[2], s[3], th, accent);

    float frac = clampf(e.hp / mc::max(1.f, e.maxHp), 0.f, 1.f);
    float bx = l - 8.f, bwid = 3.f;
    if (bx > 1.f) {
        panel(R{ bx - 1.f, t - 1.f, bwid + 2.f, h + 2.f }, col(12, 14, 19, 210), col(48, 55, 69, 210), 0.f);
        float fh = h * frac;
        if (fh > 1.f) fill(bx, t + h - fh, bwid, fh, healthColor(frac));
    }

    if (cfg.headDot.load()) {
        dot(e.headScreen.x, e.headScreen.y, 3.4f, col(0, 0, 0, 220));
        dot(e.headScreen.x, e.headScreen.y, 2.2f, accent);
    }
    if (e.targeted) circle(e.headScreen.x, e.headScreen.y, 11.f, 1.4f, col(255, 255, 255, 220));
}

static wchar_t* wInt(wchar_t* o, int v) {
    wchar_t t[12];
    int n = 0;
    unsigned u = v < 0 ? (unsigned)(-v) : (unsigned)v;
    if (!u) t[n++] = L'0';
    while (u) { t[n++] = (wchar_t)(L'0' + u % 10); u /= 10; }
    if (v < 0) *o++ = L'-';
    while (n) *o++ = t[--n];
    return o;
}

static void labelSubText(wchar_t* out, int dist, int hp) {
    wchar_t* o = wInt(out, dist);
    *o++ = L'm'; *o++ = L' '; *o++ = L' '; *o++ = 0x00B7; *o++ = L' '; *o++ = L' ';
    o = wInt(o, hp);
    *o++ = L' '; *o++ = L'H'; *o++ = L'P';
    *o = 0;
}

static void fpsText(wchar_t* out, int fps) {
    wchar_t* o = wInt(out, fps);
    *o++ = L' '; *o++ = L'f'; *o++ = L'p'; *o++ = L's';
    *o = 0;
}

static void statsText(wchar_t* out, int players, int drawn) {
    wchar_t* o = out;
    *o++ = L' '; *o++ = L' '; *o++ = 0x00B7; *o++ = L' '; *o++ = L' ';
    o = wInt(o, players);
    const wchar_t* a = L" players  \u00B7  ";
    while (*a) *o++ = *a++;
    o = wInt(o, drawn);
    const wchar_t* b = L" drawn";
    while (*b) *o++ = *b++;
    *o = 0;
}

static float labelWidth(const Entity& e, int mode) {
    wchar_t nm[24];
    clipInto(nm, 24, e.name, mode == 2 ? 22 : 18);
    int n = 0; while (nm[n]) ++n;
    float nw = (float)textWidth(F_NAME, nm, n);
    if (mode != 2) return clampf(nw + 18.f, 58.f, 200.f);
    wchar_t sub[64]{};
    labelSubText(sub, (int)e.dist, (int)e.hp);
    int sn = 0; while (sub[sn]) ++sn;
    float w = mc::max(nw, (float)textWidth(F_TINY, sub, sn));
    if (cfg.toolFlag.load() && e.tool[0]) {
        wchar_t t[24];
        clipInto(t, 24, e.tool, 18);
        int tn = 0; while (t[tn]) ++tn;
        w = mc::max(w, (float)textWidth(F_TINY, t, tn));
    }
    return clampf(w + 22.f, 96.f, 280.f);
}

static float labelHeight(const Entity& e, int mode) {
    if (mode != 2) return 19.f;
    return (cfg.toolFlag.load() && e.tool[0]) ? 50.f : 36.f;
}

static R labelRect(const Entity& e, int mode, const Screen& s) {
    float pw = labelWidth(e, mode), ch = labelHeight(e, mode);
    float cx = clampf(e.headScreen.x, s.x + pw * 0.5f + 2.f, s.x + s.w - pw * 0.5f - 2.f);
    float py = mc::max(s.y + 2.f, e.t - (ch + 10.f));
    return R{ cx - pw * 0.5f, py, pw, ch };
}

static void drawLabel(const Entity& e, int mode, const R& r) {
    C border = e.targeted ? col(255, 255, 255, 220) : (e.local ? col(40, 90, 130) : col(0, 92, 70));
    panel(r, col(9, 11, 16, 232), border, 1.f);
    wchar_t nm[24];
    clipInto(nm, 24, e.name, mode == 2 ? 22 : 18);
    if (mode == 2) {
        txt(nm, F_NAME, R{ r.x, r.y + 1.f, r.w, 18.f }, col(240, 245, 250), 1);
        wchar_t sub[64]{};
        labelSubText(sub, (int)e.dist, (int)e.hp);
        txt(sub, F_TINY, R{ r.x, r.y + 18.f, r.w, 14.f }, col(150, 158, 172), 1);
        if (cfg.toolFlag.load() && e.tool[0]) {
            wchar_t t[24];
            clipInto(t, 24, e.tool, 18);
            txt(t, F_TINY, R{ r.x, r.y + 31.f, r.w, 14.f },
                e.targeted ? col(255, 255, 255) : col(0, 229, 160), 1);
        }
    } else {
        txt(nm, F_SMALL, R{ r.x, r.y - 1.f, r.w, 19.f }, col(235, 240, 246), 1);
    }
}

static void drawFov(const Screen& s) {
    if (!cfg.aim.load() || !s.ok) return;
    float cx = s.x + s.w * 0.5f, cy = s.y + s.h * 0.5f;
    float rad = cfg.aimFov.load();
    C dim = col(0, 229, 160, 105);
    for (int a = 0; a < 360; a += 30) arc(cx, cy, rad, 1.1f, dim, a, a + 17, 2);
    C hot = col(0, 229, 160, 230);
    line(cx - 5.f, cy, cx + 5.f, cy, 1.6f, hot);
    line(cx, cy - 5.f, cx, cy + 5.f, 1.6f, hot);
    dot(cx, cy, 1.2f, hot);
}

static float uiScale() {
    float s = (float)g_bh / 1080.f;
    return clampf(s, 0.9f, 1.5f);
}

static void drawHud() {
    g_sc = uiScale();
    g_ox = 0.f;
    g_oy = 0.f;
    const float x = 18.f, y = 18.f, cw = 336.f, chh = 140.f;
    panel(R{ x + 2.f, y + 3.f, cw, chh }, col(0, 0, 0, 80), col(0, 0, 0, 0), 0.f);
    panel(R{ x, y, cw, chh }, col(10, 12, 17, 240), col(46, 54, 70, 235), 1.f);

    fill(x + 14.f, y + 15.f, 3.f, 20.f, col(0, 229, 160));
    txt(L"minchi", F_TITLE, R{ x + 25.f, y + 12.f, 120.f, 24.f }, col(240, 245, 250));
    panel(R{ x + 92.f, y + 17.f, 27.f, 15.f }, col(0, 44, 34), col(0, 110, 80), 1.f);
    txt(L"v3", F_BADGE, R{ x + 92.f, y + 16.f, 27.f, 15.f }, col(0, 229, 160), 1);

    static int frames = 0;
    static uint64_t fpsAt = nowMs();
    static int fps = 0;
    ++frames;
    uint64_t now = nowMs();
    if (now - fpsAt >= 500) {
        fps = (int)((uint64_t)frames * 1000 / (now - fpsAt));
        frames = 0;
        fpsAt = now;
    }
    wchar_t fpsTxt[24]{};
    fpsText(fpsTxt, fps);
    txt(fpsTxt, F_TINY, R{ x + cw - 82.f, y + 14.f, 66.f, 16.f }, col(120, 130, 145), 2);

    int st = g_state.load();
    bool ready = (st == 1);
    dot(x + 18.f, y + 50.f, 3.f, ready ? col(0, 229, 160) : (st == 3 ? col(255, 92, 92) : col(255, 176, 64)));
    const wchar_t* status;
    if (st == 1) status = L"attached";
    else if (st == 2) status = L"waiting for game";
    else if (st == 3) status = L"chain error - update offsets";
    else if (st == 5) status = L"waiting for match";
    else if (st == 4) status = L"preview";
    else status = L"starting";
    wchar_t line[160]{};
    int ln = 0;
    while (status[ln] && ln < 60) { line[ln] = status[ln]; ++ln; }
    if (ready) statsText(line + ln, g_players.load(), g_drawn.load());
    txt(line, F_SMALL, R{ x + 25.f, y + 40.f, cw - 40.f, 18.f }, col(160, 170, 184));

    struct Pill { const wchar_t* label; bool on; };
    Pill pills[] = {
        { L"F1  ESP", cfg.esp.load() },
        { L"F2  AIM", cfg.aim.load() },
        { L"F3  SPD", cfg.writer.load() },
        { L"F4  SELF", cfg.drawSelf.load() },
        { L"F5  BONE", cfg.skeleton.load() },
        { L"F6  TEAM", cfg.teamCheck.load() },
        { L"F7  LIGHT", cfg.fullbright.load() },
        { L"INS CFG", false },
    };
    for (int i = 0; i < 8; ++i) {
        int row = i / 4, ci = i % 4;
        const Pill& p = pills[i];
        float px = x + 14.f + ci * 76.f;
        float py = y + 74.f + row * 26.f;
        bool on = p.on;
        panel(R{ px, py, 70.f, 20.f }, on ? col(0, 44, 34, 235) : col(20, 23, 30, 220),
              on ? col(0, 130, 95, 240) : col(40, 46, 58, 230), 1.f);
        txt(p.label, F_TINY, R{ px, py - 1.f, 70.f, 20.f },
            on ? col(0, 229, 160) : col(125, 135, 150), 1, false);
    }
}

static void drawScene(const Frame& f) {
    g_sc = 1.f;
    g_ox = (float)g_vx;
    g_oy = (float)g_vy;

    if (f.active && cfg.esp.load()) {
        int order[MAX_ENTS];
        for (int i = 0; i < f.n; ++i) {
            int k = i;
            while (k > 0 && f.ents[order[k - 1]].dist > f.ents[i].dist) { order[k] = order[k - 1]; --k; }
            order[k] = i;
        }

        R taken[14];
        int ntaken = 0, labels = 0;
        for (int oi = 0; oi < f.n; ++oi) {
            const Entity& e = f.ents[order[oi]];
            if (cfg.tracers.load() && !e.local && f.screen.ok) {
                line(f.screen.x + f.screen.w * 0.5f, f.screen.y + f.screen.h - 90.f,
                     (e.l + e.r) * 0.5f, e.b, 1.f, col(0, 229, 160, 120));
            }
            drawEntity(e);

            float h = e.b - e.t;
            int mode = h >= 46.f ? 2 : (h >= 16.f ? 1 : 0);
            if (mode == 0 || labels >= 14) continue;
            R r = labelRect(e, mode, f.screen);
            bool clash = false;
            for (int ti = 0; ti < ntaken; ++ti) {
                const R& t = taken[ti];
                if (r.x < t.x + t.w && t.x < r.x + r.w && r.y < t.y + t.h && t.y < r.y + r.h) { clash = true; break; }
            }
            if (clash) continue;
            taken[ntaken++] = r;
            ++labels;
            drawLabel(e, mode, r);
        }
    }
    if (f.screen.ok && f.active) {
        drawFov(f.screen);
        if (f.focus[0]) {
            float cx = f.screen.x + f.screen.w * 0.5f, cy = f.screen.y + f.screen.h * 0.5f;
            wchar_t lock[40] = L"locking  ";
            clipInto(lock + 9, 30, f.focus, 18);
            txt(lock, F_TINY,
                R{ cx - 100.f, cy + cfg.aimFov.load() - 26.f, 200.f, 14.f }, col(0, 229, 160), 1);
        }
    }
    drawHud();
}

static void virtualScreen(int& x, int& y, int& w, int& h) {
    x = 0; y = 0;
    w = GetSystemMetrics(SM_CXSCREEN);
    h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0 || h <= 0) { w = 1280; h = 720; }
}

static void releaseBuffers() {
    if (g_memDC && g_oldBmp) { SelectObject(g_memDC, g_oldBmp); g_oldBmp = nullptr; }
    if (g_dib) { DeleteObject(g_dib); g_dib = nullptr; }
    if (g_memDC) { DeleteDC(g_memDC); g_memDC = nullptr; }
    if (g_txtBmp) { DeleteObject(g_txtBmp); g_txtBmp = nullptr; }
    if (g_txtDC) { DeleteDC(g_txtDC); g_txtDC = nullptr; }
    g_bits = nullptr;
    g_txtBits = nullptr;
    g_bw = g_bh = 0;
}

static bool createBuffers(int w, int h) {
    HDC screen = GetDC(nullptr);
    g_memDC = CreateCompatibleDC(screen);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    g_dib = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &g_bits, nullptr, 0);

    bi.bmiHeader.biWidth = TXT_W;
    bi.bmiHeader.biHeight = -TXT_H;
    g_txtBmp = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, (void**)&g_txtBits, nullptr, 0);
    g_txtDC = CreateCompatibleDC(screen);
    ReleaseDC(nullptr, screen);
    if (!g_memDC || !g_dib || !g_bits || !g_txtDC || !g_txtBmp || !g_txtBits) return false;
    g_oldBmp = (HBITMAP)SelectObject(g_memDC, g_dib);
    SelectObject(g_txtDC, g_txtBmp);
    g_bw = w; g_bh = h;
    return true;
}

static void randomClassName(wchar_t* out, int n) {
    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    uint32_t s = (uint32_t)(c.LowPart ^ c.HighPart ^ GetCurrentProcessId() ^ (uint32_t)GetTickCount64());
    static const wchar_t pool[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
    int i = 0;
    out[i++] = L'w'; out[i++] = L'c'; out[i++] = L'_';
    for (; i < n - 1 && i < 14; ++i) {
        s = s * 1664525u + 1013904223u;
        out[i] = pool[(s >> 16) % 36];
    }
    out[i] = 0;
}

static LRESULT CALLBACK overlayProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_NCHITTEST) return HTTRANSPARENT;
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_DISPLAYCHANGE) return 0;
    return DefWindowProcW(h, m, w, l);
}

static bool createOverlay(bool excludeFromCapture) {
    wchar_t cls[16]{};
    randomClassName(cls, 16);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = overlayProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = nullptr;
    wc.lpszClassName = cls;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    virtualScreen(g_vx, g_vy, g_bw, g_bh);
    g_overlay = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        cls, L"", WS_POPUP, g_vx, g_vy, g_bw, g_bh, nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_overlay) return false;
    if (!createBuffers(g_bw, g_bh)) return false;
    ShowWindow(g_overlay, SW_SHOWNOACTIVATE);
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
    if (excludeFromCapture && cfg.stealth.load()) SetWindowDisplayAffinity(g_overlay, WDA_EXCLUDEFROMCAPTURE);
    return true;
}

static void present() {
    POINT src{ 0, 0 };
    POINT dst{ g_vx, g_vy };
    SIZE size{ g_bw, g_bh };
    BLENDFUNCTION bf{ AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    HDC screenDC = GetDC(nullptr);
    UpdateLayeredWindow(g_overlay, screenDC, &dst, &size, g_memDC, &src, 0, &bf, ULW_ALPHA);
    ReleaseDC(nullptr, screenDC);
}

static void renderFrame(const Frame& f) {
    if (!g_bits || !g_memDC) return;
    memset(g_bits, 0, (size_t)g_bw * g_bh * 4);
    drawScene(f);
    present();
}

static bool pressedEdge(int vk) {
    static unsigned char prev[256]{};
    bool down = (GetAsyncKeyState(vk) & 0x8000) != 0;
    bool was = prev[vk] != 0;
    prev[vk] = down ? 1 : 0;
    return down && !was;
}

static void pumpHotkeys() {
    struct K { int vk; mc::atomic<bool>* p; };
    static const K ks[] = {
        { VK_F1, &cfg.esp }, { VK_F2, &cfg.aim }, { VK_F3, &cfg.writer }, { VK_F4, &cfg.drawSelf },
        { VK_F5, &cfg.skeleton }, { VK_F6, &cfg.teamCheck }, { VK_F7, &cfg.fullbright },
    };
    for (const auto& k : ks) {
        if (!pressedEdge(k.vk)) continue;
        k.p->store(!k.p->load());
        g_cfgStamp.fetch_add(1);
    }
    if (pressedEdge(VK_INSERT)) {
        loadConfig("minchi.cfg", false);
        g_cfgStamp.fetch_add(1);
    }
    if (pressedEdge(VK_END)) g_running = false;
}

static int detectRefreshHz() {
    wchar_t dev[64]{};
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (g_overlay &&
        GetMonitorInfoW(MonitorFromWindow(g_overlay, MONITOR_DEFAULTTONEAREST), &mi) &&
        mi.szDevice[0]) {
        for (int i = 0; i < 63 && mi.szDevice[i]; ++i) dev[i] = mi.szDevice[i];
    }
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (!EnumDisplaySettingsW(dev[0] ? dev : nullptr, ENUM_CURRENT_SETTINGS, &dm) ||
        dm.dmDisplayFrequency <= 1)
        return 60;
    return (int)dm.dmDisplayFrequency;
}

static int runOverlay() {
    int vx, vy, vw, vh;
    virtualScreen(vx, vy, vw, vh);
    g_vx = vx; g_vy = vy;
    if (!createOverlay(true)) { pr("[!] overlay failed\n"); return 1; }
    g_bw = vw; g_bh = vh;

    int uiFps = cfg.uiFps;
    if (uiFps <= 0) uiFps = detectRefreshHz();
    if (uiFps < 30) uiFps = 30;
    if (uiFps > 1000) uiFps = 1000;
    pr("[+] overlay %d Hz (monitor %d Hz, ui_fps %d)\n", uiFps, detectRefreshHz(), cfg.uiFps);
    uint64_t frameUs = 1000000ull / (uint64_t)uiFps;
    int lastUiFpsCfg = cfg.uiFps;

    FreeConsole();
    g_logOff = true;

    HANDLE worker = CreateThread(nullptr, 0, dataThread, nullptr, 0, nullptr);

    uint64_t lastGen = 0, lastDrawUs = 0, lastCfg = 0;
    bool lastActive = false;
    while (g_running.load()) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) g_running = false;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        pumpHotkeys();
        if (cfg.uiFps != lastUiFpsCfg) {
            lastUiFpsCfg = cfg.uiFps;
            uiFps = cfg.uiFps <= 0 ? detectRefreshHz() : cfg.uiFps;
            if (uiFps < 30) uiFps = 30;
            if (uiFps > 1000) uiFps = 1000;
            frameUs = 1000000ull / (uint64_t)uiFps;
        }

        grabFrame(g_snap);
        const Frame& fr = g_snap;
        uint64_t nowu = nowUs();
        bool active = fr.active;
        bool changed = fr.gen != lastGen || active != lastActive || g_cfgStamp.load() != lastCfg;

        uint64_t elapsed = nowu - lastDrawUs;
        if (active && elapsed < frameUs) {
            uint64_t left = frameUs - elapsed;

            if (left > 1200) Sleep((DWORD)((left - 900) / 1000));
            else while (nowUs() - lastDrawUs < frameUs) { __builtin_ia32_pause(); }
            continue;
        }
        if (!active && !changed) { Sleep(20); continue; }

        lastDrawUs = nowUs();
        renderFrame(fr);
        lastGen = fr.gen;
        lastActive = active;
        lastCfg = g_cfgStamp.load();
    }

    g_running = false;
    if (worker) { WaitForSingleObject(worker, 3000); CloseHandle(worker); }
    if (g_lightApplied) lightingRestore();
    releaseBuffers();
    if (g_overlay) { DestroyWindow(g_overlay); g_overlay = nullptr; }
    for (int i = 0; i < F_COUNT; ++i) {
        if (g_font[i]) { DeleteObject(g_font[i]); g_font[i] = nullptr; }
        g_fontPx[i] = 0;
    }
    return 0;
}

static int runSelfTest() {
    int fails = 0;
    if (!initSyscalls()) { pr("FAIL: syscall init\n"); return 1; }
    pr("direct stubs: %d/5\n", g_directSyscalls);
    pr("ssn: open=0x%X read=0x%X write=0x%X qip=0x%X qsi=0x%X\n",
           g_ssnOpen, g_ssnRead, g_ssnWrite, g_ssnQip, g_ssnQsi);
    if (g_directSyscalls < 5) { pr("FAIL: not all syscalls resolved (hooked ntdll?)\n"); ++fails; }

    uint64_t marker = 0x1122334455667788ull, got = 0;
    SIZE_T nread = 0;
    NTSTATUS st = ntReadVirtualMemory(GetCurrentProcess(), &marker, &got, sizeof(got), &nread);
    bool ok = NT_SUCCESS(st) && got == marker && nread == sizeof(got);
    pr("read-self:  0x%08lX %s\n", (unsigned long)st, ok ? "ok" : "FAIL");
    fails += ok ? 0 : 1;

    MC_PBI pbi{};
    ULONG rl = 0;
    st = ntQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &rl);
    ok = NT_SUCCESS(st) && pbi.PebBaseAddress != nullptr;
    pr("peb-self:   0x%08lX peb=%p %s\n", (unsigned long)st, pbi.PebBaseAddress, ok ? "ok" : "FAIL");
    fails += ok ? 0 : 1;

    const char* self = selfExeName();
    DWORD found = findPidNt(self, GetCurrentProcessId());
    ok = found == GetCurrentProcessId();
    pr("enum-self:  %s pid=%lu self=%lu %s\n", self, found, GetCurrentProcessId(), ok ? "ok" : "FAIL");
    fails += ok ? 0 : 1;

    HANDLE h = nullptr;
    MC_CLIENT_ID cid{ (HANDLE)(uintptr_t)GetCurrentProcessId(), nullptr };
    MC_OBJECT_ATTRIBUTES oa{};
    oa.Length = sizeof(oa);
    st = ntOpenProcess(&h, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, &oa, &cid);
    ok = NT_SUCCESS(st) && h != nullptr;
    pr("open-self:  0x%08lX %s\n", (unsigned long)st, ok ? "ok" : "FAIL");
    fails += ok ? 0 : 1;

    uintptr_t base = 0;
    size_t size = 0;
    bool mok = h && moduleFromPeb(h, base, size);
    pr("peb-module: base=0x%llX size=0x%zX %s\n", (unsigned long long)base, size, mok ? "ok" : "FAIL");
    fails += mok ? 0 : 1;
    if (h) CloseHandle(h);

    pr("selftest: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}

int realMain(int argc, char** argv);

extern "C" void mainCRTStartup() {
    static char cmd[1024];
    static char* argv[16];
    int argc = 0;
    wchar_t* wcmd = GetCommandLineW();
    int n = wcmd ? WideCharToMultiByte(CP_UTF8, 0, wcmd, -1, cmd, (int)sizeof(cmd), nullptr, nullptr) : 0;
    if (n <= 0) cmd[0] = 0;
    char* p = cmd;
    while (*p && argc < 16) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        char* start = p;
        if (*p == '"') {
            start = ++p;
            while (*p && *p != '"') ++p;
        } else {
            while (*p && *p != ' ' && *p != '\t') ++p;
        }
        if (*p) *p++ = 0;
        argv[argc++] = start;
    }
    ExitProcess((UINT)realMain(argc, argv));
}

int realMain(int argc, char** argv) {
    SetProcessDPIAware();
    TimerRes timer;
    bool selftest = false, chaincheck = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--selftest")) selftest = true;
        if (!strcmp(argv[i], "--chaincheck")) chaincheck = true;
    }

    loadConfig("minchi.cfg", true);

    pr("minchi v3 - Roblox external\n");
    pr("  F1 ESP | F2 aim(%s) | F3 speed | F4 self | F5 bones | F6 team | F7 light\n",
           vkName(cfg.aimKey.load()));
    pr("  INS reload cfg | END quit\n");

    if (selftest) return runSelfTest();

    if (chaincheck) {
        if (!mem.attach(cfg.process)) { pr("[!] %s is not running\n", cfg.process); return 2; }
        bool ok = resolveGame(true);
        pr("chaincheck: %s\n", ok ? "OK" : (g_chainPartial ? "waiting for match (no local player)"
                                                           : "FAILED - not in a game, or offsets stale"));
        if (!ok && !g_chainPartial) pr("  expected client %s\n", Offsets::ClientVersion);
        mem.detach();
        return ok ? 0 : 3;
    }

    bool attached = mem.attach(cfg.process);
    if (attached) {
        pr("[+] pid %lu, module 0x%llX (%zu MB), syscalls %d/5 direct\n",
               mem.pid, (unsigned long long)mem.moduleBase, mem.moduleSize >> 20, g_directSyscalls);
    }

    if (!attached) pr("[!] overlay stays up and retries until the game starts\n");
    int rc = runOverlay();
    if (mem.h) mem.detach();
    return rc;
}
