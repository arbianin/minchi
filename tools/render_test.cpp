
/* Offscreen render harness: includes the real client TU and dumps drawScene() into a BMP. */
#define mainCRTStartup mc_ignored_entry
#include "../src/main.cpp"
#undef mainCRTStartup

static void saveBmp(const char* path) {
    int w = g_bw, h = g_bh;
    BITMAPFILEHEADER fh{};
    BITMAPINFOHEADER ih{};
    ih.biSize = sizeof(ih);
    ih.biWidth = w;
    ih.biHeight = -h;
    ih.biPlanes = 1;
    ih.biBitCount = 32;
    ih.biCompression = BI_RGB;
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(fh) + sizeof(ih);
    fh.bfSize = fh.bfOffBits + (DWORD)w * h * 4;
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD n = 0;
    WriteFile(f, &fh, sizeof(fh), &n, nullptr);
    WriteFile(f, &ih, sizeof(ih), &n, nullptr);
    /* composite premultiplied BGRA over dark gray so the PNG preview is readable */
    unsigned* buf = (unsigned*)mc_alloc((size_t)w * h * 4);
    unsigned* src = (unsigned*)g_bits;
    for (int i = 0; i < w * h; ++i) {
        unsigned p = src[i];
        int a = (int)(p >> 24);
        int r = (int)((p >> 16) & 0xFF), g = (int)((p >> 8) & 0xFF), b = (int)(p & 0xFF);
        int ia = 255 - a;
        r += 24 * ia / 255; g += 28 * ia / 255; b += 34 * ia / 255;
        buf[i] = (unsigned)b | ((unsigned)g << 8) | ((unsigned)r << 16) | 0xFF000000u;
    }
    WriteFile(f, buf, (DWORD)w * h * 4, &n, nullptr);
    CloseHandle(f);
    mc_free(buf);
}

static void wset(wchar_t* dst, int cap, const wchar_t* src) {
    int i = 0;
    while (src[i] && i < cap - 1) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

static void fakeEntity(Frame& f, const wchar_t* name, const wchar_t* tool, float cx, float top,
                       float hgt, float dist, float hp, bool local, bool mate, bool targeted, int skel) {
    Entity e;
    wset(e.name, NAME_LEN, name);
    wset(e.tool, TOOL_LEN, tool);
    e.local = local;
    e.mate = mate;
    e.targeted = targeted;
    e.dist = dist;
    e.hp = hp;
    e.maxHp = 100.f;
    float w = hgt * 0.42f;
    e.l = cx - w * 0.5f;
    e.r = cx + w * 0.5f;
    e.t = top;
    e.b = top + hgt;
    e.headScreen = Vec2{ cx, top + 8.f };
    float mid = top + hgt * 0.30f, hip = top + hgt * 0.55f, foot = top + hgt * 0.98f;
    float sh = w * 0.5f, hw = w * 0.22f;
    Vec2 p[J_COUNT]{};
    p[J_HEAD] = Vec2{ cx, top + 12.f };
    p[J_TORSO] = Vec2{ cx, mid };
    p[J_UPPER] = Vec2{ cx, mid };
    p[J_LOWER] = Vec2{ cx, hip };
    p[J_LSHOULDER] = Vec2{ cx - sh, mid + 4.f };
    p[J_RSHOULDER] = Vec2{ cx + sh, mid + 4.f };
    p[J_LELBOW] = Vec2{ cx - sh - 10.f, mid + hgt * 0.16f };
    p[J_RELBOW] = Vec2{ cx + sh + 10.f, mid + hgt * 0.16f };
    p[J_LHAND] = Vec2{ cx - sh - 14.f, mid + hgt * 0.30f };
    p[J_RHAND] = Vec2{ cx + sh + 14.f, mid + hgt * 0.30f };
    p[J_LTHIGH] = Vec2{ cx - hw, hip };
    p[J_RTHIGH] = Vec2{ cx + hw, hip };
    p[J_LKNEE] = Vec2{ cx - hw - 3.f, hip + (foot - hip) * 0.5f };
    p[J_RKNEE] = Vec2{ cx + hw + 3.f, hip + (foot - hip) * 0.5f };
    p[J_LFOOT] = Vec2{ cx - hw - 6.f, foot };
    p[J_RFOOT] = Vec2{ cx + hw + 6.f, foot };
    for (int i = 0; i < J_COUNT; ++i) e.joints[i] = p[i];
    e.jointMask = skel == 15 ? ((1u << J_HEAD) | (1u << J_UPPER) | (1u << J_LOWER) | (1u << J_LSHOULDER) |
                               (1u << J_LELBOW) | (1u << J_LHAND) | (1u << J_RSHOULDER) | (1u << J_RELBOW) |
                               (1u << J_RHAND) | (1u << J_LTHIGH) | (1u << J_LKNEE) | (1u << J_LFOOT) |
                               (1u << J_RTHIGH) | (1u << J_RKNEE) | (1u << J_RFOOT))
                             : ((1u << J_HEAD) | (1u << J_TORSO) | (1u << J_LSHOULDER) | (1u << J_RSHOULDER) |
                                (1u << J_LTHIGH) | (1u << J_RTHIGH) | (1u << J_LKNEE) | (1u << J_LFOOT) |
                                (1u << J_RKNEE) | (1u << J_RFOOT));
    f.ents[f.n++] = e;
}

static int renderTest() {
    g_logOff = true;
    cfg.esp = true; cfg.aim = true; cfg.skeleton = true; cfg.headDot = true; cfg.tracers = true;
    cfg.teamCheck = true; cfg.writer = true; cfg.fullbright = false; cfg.drawSelf = true;
    cfg.aimFov = 130.f; cfg.toolFlag = true; cfg.aimKey = 2;
    if (!createBuffers(1280, 720)) return 1;
    static Frame f;
    f.active = true;
    f.screen = Screen{ 0, 0, 1280, 720, true };
    wset(f.focus, NAME_LEN, L"builderman");
    fakeEntity(f, L"builderman", L"Linked Sword", 420.f, 180.f, 300.f, 42.f, 78.f, false, false, true, 15);
    fakeEntity(f, L"noob1234", L"", 700.f, 300.f, 210.f, 88.f, 34.f, false, true, false, 6);
    fakeEntity(f, L"yourself", L"", 980.f, 120.f, 420.f, 8.f, 100.f, true, false, false, 15);
    g_state = 1;
    g_players = 12;
    g_drawn = 3;
    memset(g_bits, 0, (size_t)g_bw * g_bh * 4);
    drawScene(f);
    saveBmp("build\\render.bmp");
    releaseBuffers();
    return 0;
}

extern "C" void mainCRTStartup() { ExitProcess((UINT)renderTest()); }
