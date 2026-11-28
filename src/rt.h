
#pragma once
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>

extern "C" {

struct mc_u64x2 { uint64_t a, b; };

void* memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n >= 16) {
        *(mc_u64x2*)d = *(const mc_u64x2*)s;
        d += 16; s += 16; n -= 16;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void* memmove(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d == s || !n) return dst;
    if (d < s || d >= s + n) return memcpy(dst, src, n);
    d += n; s += n;
    while (n--) *--d = *--s;
    return dst;
}

void* memset(void* dst, int c, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    unsigned char v = (unsigned char)c;
    if (!n) return dst;
    while (n && ((uintptr_t)d & 7)) { *d++ = v; --n; }
    uint64_t w = 0x0101010101010101ull * v;
    while (n >= 8) { *(uint64_t*)d = w; d += 8; n -= 8; }
    while (n--) *d++ = v;
    return dst;
}

int memcmp(const void* a, const void* b, size_t n) {
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i) {
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

size_t strlen(const char* s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

int strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
    return x == y ? 0 : (x < y ? -1 : 1);
}

int strncmp(const char* a, const char* b, size_t n) {
    if (!n) return 0;
    while (--n && *a && *a == *b) { ++a; ++b; }
    unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
    return x == y ? 0 : (x < y ? -1 : 1);
}

char* strcpy(char* d, const char* s) {
    char* o = d;
    while ((*d++ = *s++)) {}
    return o;
}

char* strcat(char* d, const char* s) {
    char* o = d;
    while (*d) ++d;
    while ((*d++ = *s++)) {}
    return o;
}

size_t wcslen(const wchar_t* s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

wchar_t* wcsrchr(const wchar_t* s, wchar_t c) {
    const wchar_t* last = nullptr;
    for (; *s; ++s) if (*s == c) last = s;
    if (c == 0) return (wchar_t*)s;
    return (wchar_t*)last;
}

int _stricmp(const char* a, const char* b) {
    for (;; ++a, ++b) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y || !x) return x == y ? 0 : (x < y ? -1 : 1);
    }
}
int stricmp(const char* a, const char* b) { return _stricmp(a, b); }

int _wcsicmp(const wchar_t* a, const wchar_t* b) {
    for (;; ++a, ++b) {
        wchar_t x = *a, y = *b;
        if (x >= L'A' && x <= L'Z') x += 32;
        if (y >= L'A' && y <= L'Z') y += 32;
        if (x != y || !x) return x == y ? 0 : (x < y ? -1 : 1);
    }
}
int wcsicmp(const wchar_t* a, const wchar_t* b) { return _wcsicmp(a, b); }

unsigned long long mc_strtoull(const char* s, char** end, int base) {
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
    bool neg = false;
    if (*s == '-' || *s == '+') neg = (*s++ == '-');
    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { s += 2; base = 16; }
    else if (base == 0 && *s == '0') { base = 8; }
    if (base == 0) base = 10;
    unsigned long long v = 0;
    const char* start = s;
    for (;; ++s) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * (unsigned)base + (unsigned)d;
    }
    if (end) *end = (char*)(start == s ? start : s);
    return neg ? (unsigned long long)-(long long)v : v;
}

long strtol(const char* s, char** end, int base) { return (long)mc_strtoull(s, end, base); }
unsigned long long strtoull(const char* s, char** end, int base) { return mc_strtoull(s, end, base); }
int atoi(const char* s) { return (int)mc_strtoull(s, nullptr, 10); }
int __cxa_atexit(void (*)(void*), void*, void*) { return 0; }
int atexit(void (*)(void)) { return 0; }

}

static inline float mc_sqrtf(float x) {
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x));
    return r;
}
static inline float mc_fabsf(float x) { return __builtin_fabsf(x); }
static inline float mc_floorf(float x) {
    int i = (int)x;
    float f = (float)i;
    return (x < f) ? f - 1.f : f;
}

static inline float mc_sin(float x) {
    const float pi = 3.14159265358979f, twoPi = 6.28318530717959f;
    x -= mc_floorf(x * (1.f / twoPi) + 0.5f) * twoPi;
    if (x > 1.57079632679f) x = pi - x;
    else if (x < -1.57079632679f) x = -pi - x;
    float x2 = x * x;
    return x + x * x2 * (-1.6666667e-1f + x2 * (8.3333338e-3f + x2 * (-1.9841270e-4f +
           x2 * (2.7557319e-6f + x2 * (-2.5052108e-8f + x2 * 1.5897681e-10f)))));
}
static inline float mc_cos(float x) { return mc_sin(x + 1.57079632679f); }

static inline float mc_tan(float x) {
    const float pi = 3.14159265358979f, twoPi = 6.28318530717959f;
    x -= mc_floorf(x * (1.f / twoPi) + 0.5f) * twoPi;
    if (x > 1.57079632679f) x = pi - x;
    else if (x < -1.57079632679f) x = -pi - x;
    float x2 = x * x;

    float s = x + x * x2 * (-1.6666667e-1f + x2 * (8.3333338e-3f + x2 * (-1.9841270e-4f +
              x2 * (2.7557319e-6f + x2 * (-2.5052108e-8f + x2 * 1.5897681e-10f)))));
    float c = 1.f + x2 * (-5e-1f + x2 * (4.1666668e-2f + x2 * (-1.3888889e-3f +
              x2 * (2.4801587e-5f + x2 * (-2.7557319e-7f + x2 * 2.0876757e-9f)))));
    return c != 0.f ? s / c : 0.f;
}

static inline float mc_atan(float x) {
    const float pi = 3.14159265358979f;
    int neg = x < 0.f;
    if (neg) x = -x;
    float off = 0.f;
    if (x > 1.f) { x = 1.f / x; off = pi * 0.5f; }
    if (x > 0.41421356237f) { x = (x - 1.f) / (x + 1.f); off += pi * 0.25f; }
    float x2 = x * x;
    float p = x * (1.f + x2 * (-0.33333332f + x2 * (0.19946536f + x2 * (-0.14208899f +
              x2 * (0.10656264f + x2 * (-0.07528964f + x2 * (0.04290961f + x2 * (-0.01686625f))))))));
    float r = off + p;
    return neg ? -r : r;
}

static inline float mc_asin(float x) {
    if (x >= 1.f) return 1.57079632679f;
    if (x <= -1.f) return -1.57079632679f;
    return mc_atan(x / mc_sqrtf(1.f - x * x));
}
static inline float mc_acos(float x) { return 1.57079632679f - mc_asin(x); }

#define sqrtf mc_sqrtf
#define fabsf mc_fabsf
#define floorf mc_floorf
#define sinf mc_sin
#define cosf mc_cos
#define tanf mc_tan
#define acosf mc_acos

static inline void* mc_alloc(size_t n) {
    void* p = HeapAlloc(GetProcessHeap(), 0, n ? n : 1);
    if (!p) ExitProcess(2);
    return p;
}
static inline void mc_free(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

void* operator new(size_t n) { return mc_alloc(n); }
void* operator new[](size_t n) { return mc_alloc(n); }
void operator delete(void* p) { mc_free(p); }
void operator delete[](void* p) { mc_free(p); }
void operator delete(void* p, size_t) { mc_free(p); }
void operator delete[](void* p, size_t) { mc_free(p); }

static bool g_logOff = false;

static void pr(const char* fmt, ...)
{
    if (g_logOff) return;
    char buf[1024];
    size_t o = 0;
    va_list ap;
    va_start(ap, fmt);
    for (const char* p = fmt; *p && o < sizeof(buf) - 32; ++p) {
        if (*p != '%') { buf[o++] = *p; continue; }
        ++p;
        int width = 0, zero = 0;
        if (*p == '0') { zero = 1; ++p; }
        while (*p >= '0' && *p <= '9') width = width * 10 + (*p++ - '0');
        int wide = 0;
        while (*p == 'l') { ++p; ++wide; }
        if (*p == 'z') { ++p; wide = 2; }
        else if (*p == 'h') { ++p; }
        char spec = *p;
        if (!spec) break;
        if (spec == '%') { buf[o++] = '%'; continue; }
        if (spec == 's') {
            const char* s = va_arg(ap, const char*);
            if (!s) s = "(null)";
            while (*s && o < sizeof(buf) - 1) buf[o++] = *s++;
            continue;
        }
        if (spec != 'd' && spec != 'i' && spec != 'u' && spec != 'x' && spec != 'X' && spec != 'p') {
            buf[o++] = '%';
            buf[o++] = spec;
            continue;
        }
        uint64_t u;
        if (spec == 'p') u = (uint64_t)(uintptr_t)va_arg(ap, void*);
        else if (wide) u = va_arg(ap, uint64_t);
        else u = (uint64_t)va_arg(ap, unsigned int);
        int64_t sv = (int64_t)u;
        if (!wide) sv = (int64_t)(int32_t)u;
        const bool neg = (spec == 'd' || spec == 'i') && sv < 0;
        if (neg) u = (uint64_t)(-sv);
        else if (spec == 'd' || spec == 'i') u = (uint64_t)sv;
        const bool dec = (spec != 'x' && spec != 'X' && spec != 'p');
        const unsigned base = dec ? 10u : 16u;
        const char* hex = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
        char digits[24];
        int dn = 0;
        if (!u) digits[dn++] = '0';
        while (u) { digits[dn++] = hex[u % base]; u /= base; }
        int pad = width - dn - (neg ? 1 : 0) - (spec == 'p' ? 2 : 0);
        if (spec == 'p') { buf[o++] = '0'; buf[o++] = 'x'; }
        if (neg) buf[o++] = '-';
        while (pad-- > 0 && o < sizeof(buf) - 1) buf[o++] = zero ? '0' : ' ';
        while (dn) buf[o++] = digits[--dn];
    }
    va_end(ap);
    if (!o) return;
    static HANDLE hOut = INVALID_HANDLE_VALUE;
    if (hOut == INVALID_HANDLE_VALUE) hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut && hOut != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(hOut, buf, (DWORD)o, &wrote, nullptr);
    }
}
namespace mc {

constexpr size_t npos = (size_t)-1;

template <class T> T&& move(T& v) { return (T&&)v; }
template <class T> T&& move(T&& v) { return (T&&)v; }
template <class T> void swap(T& a, T& b) { T t = a; a = b; b = t; }
template <class T> const T& min(const T& a, const T& b) { return b < a ? b : a; }
template <class T> const T& max(const T& a, const T& b) { return a < b ? b : a; }

class string {
    char b[256];
    size_t n = 0;
public:
    static constexpr size_t npos = (size_t)-1;
    string() { b[0] = 0; }
    string(const char* s) { assign(s, s ? strlen(s) : 0); }
    string(const char* s, size_t len) { assign(s, len); }
    string(const string& o) { assign(o.b, o.n); }
    string& operator=(const string& o) { if (this != &o) assign(o.b, o.n); return *this; }
    string& operator=(const char* s) { assign(s, s ? strlen(s) : 0); return *this; }

    const char* c_str() const { return b; }
    const char* data() const { return b; }
    char* data() { return b; }
    size_t size() const { return n; }
    size_t length() const { return n; }
    bool empty() const { return n == 0; }
    void clear() { n = 0; b[0] = 0; }
    void reserve(size_t) {}
    char& operator[](size_t i) { return b[i]; }
    char operator[](size_t i) const { return b[i]; }
    char& back() { return b[n ? n - 1 : 0]; }

    void assign(const char* s, size_t len) {
        if (!s) len = 0;
        if (len > sizeof(b) - 1) len = sizeof(b) - 1;
        if (len) memcpy(b, s, len);
        b[len] = 0;
        n = len;
    }
    void resize(size_t len, char fill = 0) {
        if (len > sizeof(b) - 1) len = sizeof(b) - 1;
        if (len > n) { for (size_t i = n; i < len; ++i) b[i] = fill; }
        b[len] = 0;
        n = len;
    }
    void push_back(char c) {
        if (n + 1 >= sizeof(b)) return;
        b[n++] = c;
        b[n] = 0;
    }
    void pop_back() { if (n) b[--n] = 0; }
    void append(const char* s) { push_backs(s, s ? strlen(s) : 0); }
    void push_backs(const char* s, size_t len) {
        if (n + len > sizeof(b) - 1) len = sizeof(b) - 1 - n;
        if (len) memcpy(b + n, s, len);
        n += len;
        b[n] = 0;
    }
    string& operator+=(char c) { push_back(c); return *this; }
    string& operator+=(const char* s) { append(s); return *this; }
    string& operator+=(const string& s) { push_backs(s.b, s.n); return *this; }

    size_t find(char c, size_t from = 0) const {
        for (size_t i = from; i < n; ++i) if (b[i] == c) return i;
        return npos;
    }
    size_t find_first_not_of(const char* set) const {
        for (size_t i = 0; i < n; ++i) { bool hit = false; for (const char* q = set; *q; ++q) if (b[i] == *q) { hit = true; break; } if (!hit) return i; }
        return npos;
    }
    size_t find_last_not_of(const char* set) const {
        for (size_t i = n; i > 0; --i) { bool hit = false; for (const char* q = set; *q; ++q) if (b[i - 1] == *q) { hit = true; break; } if (!hit) return i - 1; }
        return npos;
    }
    size_t find(const char* s, size_t from = 0) const {
        size_t m = strlen(s);
        if (!m) return from <= n ? from : npos;
        for (size_t i = from; i + m <= n; ++i) if (!memcmp(b + i, s, m)) return i;
        return npos;
    }
    string substr(size_t pos, size_t len = npos) const {
        if (pos > n) return string();
        if (len > n - pos) len = n - pos;
        return string(b + pos, len);
    }
    bool operator==(const char* s) const { return !strcmp(b, s); }
    bool operator==(const string& s) const { return !strcmp(b, s.b); }
    bool operator!=(const char* s) const { return strcmp(b, s) != 0; }
};

class wstring {
    wchar_t b[128];
    size_t n = 0;
public:
    static constexpr size_t npos = (size_t)-1;
    wstring() { b[0] = 0; }
    wstring(const wchar_t* s) { assign(s, s ? wcslen(s) : 0); }
    wstring(size_t count, wchar_t fill) {
        if (count > sizeof(b) - 1) count = sizeof(b) - 1;
        for (size_t i = 0; i < count; ++i) b[i] = fill;
        b[count] = 0;
        n = count;
    }
    wstring(const wstring& o) { assign(o.b, o.n); }
    wstring& operator=(const wstring& o) { if (this != &o) assign(o.b, o.n); return *this; }
    wstring& operator=(const wchar_t* s) { assign(s, s ? wcslen(s) : 0); return *this; }

    const wchar_t* c_str() const { return b; }
    size_t size() const { return n; }
    size_t length() const { return n; }
    bool empty() const { return n == 0; }
    void clear() { n = 0; b[0] = 0; }
    void reserve(size_t) {}
    wchar_t& operator[](size_t i) { return b[i]; }
    wchar_t operator[](size_t i) const { return b[i]; }
    wchar_t& back() { return b[n ? n - 1 : 0]; }

    void assign(const wchar_t* s, size_t len) {
        if (!s) len = 0;
        if (len > sizeof(b) / sizeof(b[0]) - 1) len = sizeof(b) / sizeof(b[0]) - 1;
        if (len) memcpy(b, s, len * sizeof(wchar_t));
        b[len] = 0;
        n = len;
    }
    void assign(size_t count, wchar_t fill) {
        if (count > sizeof(b) / sizeof(b[0]) - 1) count = sizeof(b) / sizeof(b[0]) - 1;
        for (size_t i = 0; i < count; ++i) b[i] = fill;
        b[count] = 0;
        n = count;
    }
    void append(const wchar_t* s) {
        size_t len = s ? wcslen(s) : 0;
        if (n + len > sizeof(b) / sizeof(b[0]) - 1) len = sizeof(b) / sizeof(b[0]) - 1 - n;
        if (len) memcpy(b + n, s, len * sizeof(wchar_t));
        n += len;
        b[n] = 0;
    }
    void push_back(wchar_t c) {
        if (n + 1 >= sizeof(b) / sizeof(b[0])) return;
        b[n++] = c;
        b[n] = 0;
    }
    wstring& operator+=(const wchar_t* s) { append(s); return *this; }
    wstring& operator+=(wchar_t c) { push_back(c); return *this; }

    size_t find(wchar_t c, size_t from = 0) const {
        for (size_t i = from; i < n; ++i) if (b[i] == c) return i;
        return npos;
    }
    wstring substr(size_t pos, size_t len = npos) const {
        if (pos > n) return wstring();
        if (len > n - pos) len = n - pos;
        wstring r;
        r.assign(b + pos, len);
        return r;
    }
    bool operator==(const wchar_t* s) const { return !wcscmp(b, s); }
    bool operator==(const wstring& s) const { return !wcscmp(b, s.b); }
private:
    static int wcscmp(const wchar_t* a, const wchar_t* b) {
        while (*a && *a == *b) { ++a; ++b; }
        return (int)*a - (int)*b;
    }
};

inline wstring operator+(const wstring& a, const wchar_t* b) {
    wstring r = a;
    r.append(b);
    return r;
}
inline wstring operator+(const wchar_t* a, const wstring& b) {
    wstring r(a);
    r.append(b.c_str());
    return r;
}

template <class A, class B> struct pair {
    A first{};
    B second{};
    pair() {}
    pair(const A& a, const B& b) : first(a), second(b) {}
};

template <class T> class vector {
    T* p = nullptr;
    size_t n = 0, cap = 0;

    void grow(size_t want) {
        size_t nc = cap ? cap * 2 : 8;
        if (nc < want) nc = want;
        T* np = (T*)::operator new(nc * sizeof(T));
        for (size_t i = 0; i < n; ++i) new (np + i) T(p[i]);
        destroy(p, n);
        ::operator delete(p);
        p = np;
        cap = nc;
    }
    static void destroy(T* q, size_t cnt) { for (size_t i = 0; i < cnt; ++i) q[i].~T(); }

public:
    vector() {}
    explicit vector(size_t count) { resize(count); }
    vector(const vector& o) {
        reserve(o.n);
        for (size_t i = 0; i < o.n; ++i) new (p + i) T(o.p[i]);
        n = o.n;
    }
    vector(vector&& o) : p(o.p), n(o.n), cap(o.cap) { o.p = nullptr; o.n = o.cap = 0; }
    vector& operator=(const vector& o) {
        if (this == &o) return *this;
        clear();
        reserve(o.n);
        for (size_t i = 0; i < o.n; ++i) new (p + i) T(o.p[i]);
        n = o.n;
        return *this;
    }
    vector& operator=(vector&& o) {
        if (this == &o) return *this;
        clear();
        ::operator delete(p);
        p = o.p; n = o.n; cap = o.cap;
        o.p = nullptr; o.n = o.cap = 0;
        return *this;
    }
    ~vector() { clear(); ::operator delete(p); }

    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T* data() { return p; }
    const T* data() const { return p; }
    T* begin() { return p; }
    T* end() { return p + n; }
    const T* begin() const { return p; }
    const T* end() const { return p + n; }
    T& operator[](size_t i) { return p[i]; }
    const T& operator[](size_t i) const { return p[i]; }
    T& back() { return p[n - 1]; }
    const T& back() const { return p[n - 1]; }

    void clear() { destroy(p, n); n = 0; }
    void reserve(size_t want) { if (want > cap) grow(want); }
    void resize(size_t want) {
        if (want > n) {
            if (want > cap) grow(want);
            for (size_t i = n; i < want; ++i) new (p + i) T();
        } else if (want < n) {
            destroy(p + want, n - want);
        }
        n = want;
    }
    void push_back(const T& v) {
        if (n == cap) grow(n + 1);
        new (p + n) T(v);
        ++n;
    }
    void pop_back() { if (n) { p[n - 1].~T(); --n; } }
};

template <class T, class Cmp> void sort(T* first, T* last, Cmp less) {
    for (T* i = first + 1; i < last; ++i) {
        T key = *i;
        T* j = i;
        while (j > first && less(key, *(j - 1))) { *j = *(j - 1); --j; }
        *j = key;
    }
}

template <class T> struct atomic {
    T v{};
    T load() const { __asm__ volatile("" ::: "memory"); return v; }
    void store(T x) { __asm__ volatile("" ::: "memory"); v = x; __asm__ volatile("" ::: "memory"); }
    operator T() const { return load(); }
    atomic& operator=(T x) { store(x); return *this; }
    T operator++() { T t = load() + 1; store(t); return t; }
    T operator++(int) { T t = load(); store(t + 1); return t; }
    T fetch_add(T d) { T t = load(); store(t + d); return t; }
    T operator--() { T t = load() - 1; store(t); return t; }
    T operator--(int) { T t = load(); store(t - 1); return t; }
};

struct ctl_block {
    volatile long n;
    void (*kill)(void*);
};

template <class T> struct shared_ptr {
    T* p = nullptr;
    ctl_block* c = nullptr;

    shared_ptr() {}
    shared_ptr(const shared_ptr& o) : p(o.p), c(o.c) { if (c) __atomic_add_fetch(&c->n, 1, __ATOMIC_RELAXED); }
    shared_ptr(shared_ptr&& o) : p(o.p), c(o.c) { o.p = nullptr; o.c = nullptr; }
    template <class U> shared_ptr(const shared_ptr<U>& o) : p(o.p), c(o.c) {
        if (c) __atomic_add_fetch(&c->n, 1, __ATOMIC_RELAXED);
    }
    template <class U> shared_ptr(shared_ptr<U>&& o) : p(o.p), c(o.c) { o.p = nullptr; o.c = nullptr; }
    ~shared_ptr() { release(); }

    shared_ptr& operator=(const shared_ptr& o) {
        if (this == &o) return *this;
        release();
        p = o.p; c = o.c;
        if (c) __atomic_add_fetch(&c->n, 1, __ATOMIC_RELAXED);
        return *this;
    }
    shared_ptr& operator=(shared_ptr&& o) {
        if (this == &o) return *this;
        release();
        p = o.p; c = o.c;
        o.p = nullptr; o.c = nullptr;
        return *this;
    }
    template <class U> shared_ptr& operator=(const shared_ptr<U>& o) {
        release();
        p = o.p; c = o.c;
        if (c) __atomic_add_fetch(&c->n, 1, __ATOMIC_RELAXED);
        return *this;
    }
    template <class U> shared_ptr& operator=(shared_ptr<U>&& o) {
        release();
        p = o.p; c = o.c;
        o.p = nullptr; o.c = nullptr;
        return *this;
    }

    T* get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    T& operator*() const { return *p; }
    T* operator->() const { return p; }

    void release() {
        if (!c) return;
        if (__atomic_sub_fetch(&c->n, 1, __ATOMIC_ACQ_REL) == 0) {
            c->kill((void*)p);
            mc_free(c);
        }
        p = nullptr;
        c = nullptr;
    }
};

template <class T> void kill_shared(void* raw) {
    T* p = (T*)raw;
    p->~T();
}

template <class T, class... A> shared_ptr<T> make_shared(A... a) {
    ctl_block* c = (ctl_block*)mc_alloc(sizeof(ctl_block) + sizeof(T));
    c->n = 1;
    c->kill = &kill_shared<T>;
    T* obj = new ((char*)c + sizeof(ctl_block)) T(a...);
    shared_ptr<T> s;
    s.p = obj;
    s.c = c;
    return s;
}

}
