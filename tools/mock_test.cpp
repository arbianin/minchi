
/* Fake-memory harness: builds a Roblox-like instance tree at the real offsets and runs the
   real resolve/refresh/local/entity/writer pipeline against it. */
#define mainCRTStartup mc_ignored_entry
#include "../src/main.cpp"
#undef mainCRTStartup

static uintptr_t mk(size_t n) {
    return (uintptr_t)VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
template <class T> static void at(uintptr_t base, size_t off, T v) { *(T*)(base + off) = v; }

static uintptr_t cstr(const char* s) {
    size_t n = strlen(s) + 1;
    uintptr_t p = mk(0x20);
    memcpy((void*)p, s, n);
    return p;
}
/* inline small-string object: bytes at 0, size at 0x10, capacity 15 at 0x18 */
static uintptr_t sobj(const char* s) {
    size_t n = strlen(s);
    uintptr_t p = mk(0x20);
    memcpy((void*)p, s, n);
    at<uint64_t>(p, 0x10, n);
    at<uint64_t>(p, 0x18, 15);
    return p;
}
static uintptr_t inst(const char* cls, const char* nm) {
    uintptr_t i = mk(0x800), cd = mk(0x40);
    at<uint64_t>(cd, o.className, cstr(cls));
    at<uint64_t>(i, o.instClass, cd);
    at<uint64_t>(i, o.instName, sobj(nm));
    return i;
}
static void kids(uintptr_t parent, uintptr_t* ch, int n) {
    uintptr_t arr = mk(0x1000), ctr = mk(0x10);
    for (int i = 0; i < n; ++i) at<uint64_t>(arr, (size_t)i * 8, ch[i]);
    at<uint64_t>(ctr, 0, arr);
    at<uint64_t>(ctr, 8, arr + (uintptr_t)n * 8);
    at<uint64_t>(parent, o.instKids, ctr);
}
static uintptr_t part(uintptr_t modelKids[], int& n, const char* nm,
                      float x, float y, float z, float sx, float sy, float sz) {
    uintptr_t p = inst("Part", nm), pr = mk(0x800);
    at<uint64_t>(p, o.primOfPart, pr);
    at<uint64_t>(pr, o.primOwner, p);
    at<float>(pr, o.primPos + 0, x);
    at<float>(pr, o.primPos + 4, y);
    at<float>(pr, o.primPos + 8, z);
    at<float>(pr, o.primSize + 0, sx);
    at<float>(pr, o.primSize + 4, sy);
    at<float>(pr, o.primSize + 8, sz);
    modelKids[n++] = p;
    return p;
}

struct Fix {
    uintptr_t module = 0, ve = 0, fake = 0, dm = 0, ws = 0, cam = 0, players = 0, lighting = 0;
    uintptr_t p1 = 0, p2 = 0, teamA = 0, teamB = 0;
    uintptr_t model1 = 0, model2 = 0, hum1 = 0, hum2 = 0;
};

static void wide2ascii(const wchar_t* w, char* out, int cap) {
    int n = 0;
    while (w[n] && n < cap - 1) { out[n] = w[n] < 128 ? (char)w[n] : '?'; ++n; }
    out[n] = 0;
}

static Fix build() {
    Fix f;
    f.module = mk(0x2000);
    f.ve = mk(0x800);      at<uint64_t>(f.module, 0x100, f.ve);           /* o.vePointer */
    f.fake = mk(0x800);    at<uint64_t>(f.ve, o.veFakeDm, f.fake);
    f.dm = inst("DataModel", "Game");
    at<uint64_t>(f.fake, o.fakeDmReal, f.dm);

    f.ws = inst("Workspace", "Workspace");
    at<uint64_t>(f.dm, o.dmWorkspace, f.ws);

    f.cam = inst("Camera", "Camera");
    at<uint64_t>(f.ws, o.wsCamera, f.cam);
    at<float>(f.cam, o.camPos + 0, 0.f);
    at<float>(f.cam, o.camPos + 4, 5.f);
    at<float>(f.cam, o.camPos + 8, 0.f);
    const float ident[9] = { 1, 0, 0, 0, 1, 0, 0, 0, 1 };
    for (int i = 0; i < 9; ++i) at<float>(f.cam, o.camRot + (size_t)i * 4, ident[i]);
    at<float>(f.cam, o.camFov, 1.2217f);

    /* world primitives: not used when the player list resolves, left empty */
    at<uint64_t>(f.ws, o.wsWorld, 0);

    f.lighting = inst("Lighting", "Lighting");
    at<float>(f.lighting, o.lightAmbient + 0, 0.5f);
    at<float>(f.lighting, o.lightBright, 1.f);
    at<float>(f.lighting, o.lightFogEnd, 2000.f);

    f.players = inst("Players", "Players");

    uintptr_t dmKids[2] = { f.players, f.lighting };
    kids(f.dm, dmKids, 2);

    /* ---- player 1 (local, R15) ---- */
    uintptr_t model1 = inst("Model", "me");
    uintptr_t k1[24]; int n1 = 0;
    uintptr_t hum1 = inst("Humanoid", "Humanoid");
    at<uint64_t>(hum1, o.instParent, model1);
    at<float>(hum1, o.humHealth, 100.f);
    at<float>(hum1, o.humMaxHealth, 100.f);
    at<float>(hum1, o.humWalk, 16.f);
    at<float>(hum1, o.humWalkCheck, 16.f);
    k1[n1++] = hum1;
    part(k1, n1, "Head", 0.f, 6.5f, -20.f, 1.f, 1.f, 1.f);
    part(k1, n1, "HumanoidRootPart", 0.f, 4.5f, -20.f, 2.f, 2.f, 1.f);
    part(k1, n1, "UpperTorso", 0.f, 5.f, -20.f, 2.f, 1.2f, 1.f);
    part(k1, n1, "LowerTorso", 0.f, 4.1f, -20.f, 1.8f, 0.8f, 1.f);
    part(k1, n1, "LeftUpperArm", -1.4f, 5.2f, -20.f, 0.7f, 1.2f, 0.7f);
    part(k1, n1, "LeftLowerArm", -1.4f, 4.2f, -20.f, 0.6f, 1.f, 0.6f);
    part(k1, n1, "LeftHand", -1.4f, 3.6f, -20.f, 0.4f, 0.4f, 0.4f);
    part(k1, n1, "RightUpperArm", 1.4f, 5.2f, -20.f, 0.7f, 1.2f, 0.7f);
    part(k1, n1, "RightLowerArm", 1.4f, 4.2f, -20.f, 0.6f, 1.f, 0.6f);
    part(k1, n1, "RightHand", 1.4f, 3.6f, -20.f, 0.4f, 0.4f, 0.4f);
    part(k1, n1, "LeftUpperLeg", -0.5f, 3.4f, -20.f, 0.9f, 1.6f, 0.9f);
    part(k1, n1, "LeftLowerLeg", -0.5f, 2.f, -20.f, 0.8f, 1.4f, 0.8f);
    part(k1, n1, "LeftFoot", -0.5f, 1.1f, -20.f, 0.9f, 0.4f, 1.2f);
    part(k1, n1, "RightUpperLeg", 0.5f, 3.4f, -20.f, 0.9f, 1.6f, 0.9f);
    part(k1, n1, "RightLowerLeg", 0.5f, 2.f, -20.f, 0.8f, 1.4f, 0.8f);
    part(k1, n1, "RightFoot", 0.5f, 1.1f, -20.f, 0.9f, 0.4f, 1.2f);
    uintptr_t tool1 = inst("Tool", "Linked Sword");
    k1[n1++] = tool1;
    kids(model1, k1, n1);

    uintptr_t p1 = inst("Player", "me");
    at<uint64_t>(p1, o.playerName, sobj("me"));
    at<uint64_t>(p1, o.playerChar, model1);
    uintptr_t teamA = inst("Team", "Red Team");
    at<uint64_t>(p1, o.playerTeam, teamA);

    /* ---- player 2 (R6, other team) ---- */
    uintptr_t model2 = inst("Model", "noob1234");
    uintptr_t k2[8]; int n2 = 0;
    uintptr_t hum2 = inst("Humanoid", "Humanoid");
    at<uint64_t>(hum2, o.instParent, model2);
    at<float>(hum2, o.humHealth, 35.f);
    at<float>(hum2, o.humMaxHealth, 100.f);
    at<float>(hum2, o.humWalk, 16.f);
    at<float>(hum2, o.humWalkCheck, 16.f);
    k2[n2++] = hum2;
    part(k2, n2, "Head", 12.f, 5.8f, -32.f, 2.f, 1.f, 1.f);
    part(k2, n2, "Torso", 12.f, 4.f, -32.f, 2.f, 2.f, 1.f);
    part(k2, n2, "Left Arm", 10.4f, 4.f, -32.f, 1.f, 2.f, 1.f);
    part(k2, n2, "Right Arm", 13.6f, 4.f, -32.f, 1.f, 2.f, 1.f);
    part(k2, n2, "Left Leg", 11.5f, 2.f, -32.f, 1.f, 2.f, 1.f);
    part(k2, n2, "Right Leg", 12.5f, 2.f, -32.f, 1.f, 2.f, 1.f);
    kids(model2, k2, n2);

    uintptr_t p2 = inst("Player", "noob1234");
    at<uint64_t>(p2, o.playerName, sobj("noob1234"));
    at<uint64_t>(p2, o.playerChar, model2);
    uintptr_t teamB = inst("Team", "Blue Team");
    at<uint64_t>(p2, o.playerTeam, teamB);

    uintptr_t plist[2] = { p1, p2 };
    kids(f.players, plist, 2);
    at<uint64_t>(f.players, o.playersLocal, p1);
    f.p1 = p1; f.p2 = p2; f.teamA = teamA; f.teamB = teamB;
    f.model1 = model1; f.model2 = model2; f.hum1 = hum1; f.hum2 = hum2;

    return f;
}

static int failures = 0;
static void check(bool ok, const char* what) {
    pr("%s %s\n", ok ? "  ok  " : "  FAIL", what);
    if (!ok) ++failures;
}
static void showF(const char* label, float v) {
    char buf[32];
    pr("%s%s\n", label, fmtFloat(buf, v, 2));
}

static int mockTest() {
    pr("== mock pipeline ==\n");
    Fix f = build();
    pr("fixture built: module=0x%llX dm=0x%llX\n", (unsigned long long)f.module, (unsigned long long)f.dm);

    /* attach to ourselves, then pretend our module lives in the fake buffer */
    if (!mem.attach(selfExeName())) { pr("FAIL: attach to self\n"); return 1; }
    pr("attached pid=%lu base=0x%llX\n", mem.pid, (unsigned long long)mem.moduleBase);
    mem.moduleBase = f.module;
    mem.moduleSize = 0x2000;
    o.vePointer = 0x100;

    cfg.writer = true;
    cfg.walkspeed = 60.f;
    cfg.walkCheck = 0.f;
    cfg.walkCheckSpoof = true;
    cfg.teamCheck = true;
    cfg.drawSelf = true;

    check(resolveGame(true), "resolveGame");
    check(g_game.ok, "g_game.ok");
    check(g_game.local != 0, "local player");
    check(g_game.nPlayers == 2, "player list = 2");

    refreshCharacters();
    pr("chars=%d\n", g_nChars);
    for (int i = 0; i < g_nChars; ++i) {
        char nm[40]; wide2ascii(g_chars[i].name, nm, 40);
        char tl[40]; wide2ascii(g_chars[i].tool, tl, 40);
        pr("  [%d] name=%s tool=%s parts=%d local=%d mate=%d hum=0x%llX\n", i, nm, tl,
           (int)g_chars[i].nPart, (int)g_chars[i].isLocal, (int)g_chars[i].mate,
           (unsigned long long)g_chars[i].humanoid);
    }
    check(g_nChars == 2, "two characters");
    check(g_nChars == 2 && !g_chars[1].mate, "different team is not a mate");
    at<uint64_t>(f.p2, o.playerTeam, f.teamA);
    refreshCharacters();
    pr("same-team refresh: n=%d mate=%d\n", g_nChars, g_nChars > 1 ? (int)g_chars[1].mate : -1);
    check(g_nChars == 2 && g_chars[1].mate, "same team is a mate");
    at<uint64_t>(f.p2, o.playerTeam, f.teamB);
    refreshCharacters();

    static Local locals[MAX_CHARS];
    int nl = computeLocals(locals, MAX_CHARS);
    pr("locals=%d\n", nl);
    for (int i = 0; i < nl; ++i) {
        const Local& l = locals[i];
        char nm[40]; wide2ascii(l.ch->name, nm, 40);
        char hh[24], dd[24], hp[24], mx[24];
        char b0[20], b1[20], b2[20], b3[20], b4[20], b5[20];
        pr("  %s box=%s/%s/%s-%s/%s/%s h=%s hp=%s/%s d=%s mask=0x%X\n", nm,
           fmtFloat(b0, l.box.lo.x, 0), fmtFloat(b1, l.box.lo.y, 0), fmtFloat(b2, l.box.lo.z, 0),
           fmtFloat(b3, l.box.hi.x, 0), fmtFloat(b4, l.box.hi.y, 0), fmtFloat(b5, l.box.hi.z, 0),
           fmtFloat(hh, l.box.height(), 2), fmtFloat(hp, l.hp, 0), fmtFloat(mx, l.maxHp, 0),
           fmtFloat(dd, l.dist, 2), l.jointMask);
    }

    Screen s{ 0, 0, 1280, 720, true };
    View views[2];
    int nv = buildViews(views, 2, s);
    pr("views=%d\n", nv);
    check(nv == 1, "camera-basis view only");
    check(nv >= 1 && !views[0].matrix, "view is basis");

    static Entity ents[MAX_ENTS];
    int ne = 0;
    if (nv) {
        ne = entitiesFrom(views[0], s, locals, nl, ents, MAX_ENTS);
        pr("score=%d ents=%d\n", scoreView(views[0], s, locals, nl), ne);
        for (int i = 0; i < ne; ++i) {
            const Entity& e = ents[i];
            char nm[40]; wide2ascii(e.name, nm, 40);
            char bx[24], by[24], bw[24], bh[24], bp[24], bd[24];
            pr("  %s l=%s t=%s w=%s h=%s dist=%s hp=%s mask=0x%X\n", nm,
               fmtFloat(bx, e.l, 1), fmtFloat(by, e.t, 1),
               fmtFloat(bw, e.r - e.l, 1), fmtFloat(bh, e.b - e.t, 1),
               fmtFloat(bd, e.dist, 1), fmtFloat(bp, e.hp, 0), e.jointMask);
            pr("     px: %d..%d x %d..%d\n", (int)e.l, (int)e.r, (int)e.t, (int)e.b);
        }
        check(ne == 2, "both entities visible");
        check(ne >= 1 && ents[0].l < ents[0].r && ents[0].t < ents[0].b, "box has area");
        check(ne >= 1 && (ents[0].jointMask & (1u << J_HEAD)) != 0, "head joint projected");
    }

    /* --- character resolution without Player::ModelInstance: in 0.748 that
       field is 0 for most players and for the local player. The fallback is
       the Workspace Model matched by account name, and for the local player
       Camera::CameraSubject -> Humanoid -> parent Model. --- */
    {
        uintptr_t wsKids[MAX_KIDS];
        int nk = children(f.ws, wsKids, MAX_KIDS);
        wsKids[nk++] = f.model2;
        kids(f.ws, wsKids, nk);
        at<uint64_t>(f.p1, o.playerChar, 0);
        at<uint64_t>(f.p2, o.playerChar, 0);
        at<uint64_t>(f.cam, Offsets::Camera::CameraSubject, f.hum1);
        g_kidStride = 0;
        refreshCharacters();
        pr("without ModelInstance: chars=%d wsModels=%d\n", g_nChars, g_wsN);
        bool gotLocal = false, gotOther = false;
        for (int i = 0; i < g_nChars; ++i) {
            if (g_chars[i].isLocal && g_chars[i].model == f.model1) gotLocal = true;
            if (!g_chars[i].isLocal && g_chars[i].model == f.model2) gotOther = true;
        }
        check(g_nChars == 2 && gotLocal, "local character found via CameraSubject");
        check(g_nChars == 2 && gotOther, "other character found via Workspace name");
        at<uint64_t>(f.p1, o.playerChar, f.model1);
        at<uint64_t>(f.p2, o.playerChar, f.model2);
        at<uint64_t>(f.cam, Offsets::Camera::CameraSubject, 0);
        refreshCharacters();
        check(g_nChars == 2, "characters restored on the normal path");
        g_kidStride = 0;
    }
    check(!aimUpdate(ents, ne, nv ? views[0] : View{}, s), "aim idle without key");

    /* writer */
    float w0 = 0, c0 = 0;
    uintptr_t hum = localHumanoid();
    check(hum != 0, "local humanoid found");
    char n1[24], n2[24], n3[24], n4[24];
    if (hum) {
        mem.readBytes(hum + 0x1c8, &w0, 4);
        mem.readBytes(hum + 0x39c, &c0, 4);
        pr("writer before: w=%s c=%s\n", fmtFloat(n1, w0, 1), fmtFloat(n2, c0, 1));
    }
    writerUpdate();
    if (hum) {
        mem.readBytes(hum + g_writer.woff, &w0, 4);
        mem.readBytes(hum + g_writer.coff, &c0, 4);
        pr("writer after:  w=%s c=%s off=0x%X/0x%X\n", fmtFloat(n1, w0, 1), fmtFloat(n2, c0, 1),
           g_writer.woff, g_writer.coff);
        check(fabsf(w0 - 60.f) < 0.01f, "walkspeed written 60");
        check(fabsf(c0 - 60.f) < 0.01f, "speed check mirrored 60 (not below speed)");
    }
    cfg.walkCheck = 100.f;
    writerUpdate();
    if (hum) {
        mem.readBytes(hum + g_writer.coff, &c0, 4);
        pr("writer floor 100: c=%s\n", fmtFloat(n3, c0, 1));
        check(fabsf(c0 - 100.f) < 0.01f, "configured check floor honoured");
    }
    cfg.writer = false;
    writerUpdate();
    if (hum) {
        mem.readBytes(hum + 0x1c8, &w0, 4);
        mem.readBytes(hum + 0x39c, &c0, 4);
        pr("writer restored: w=%s c=%s\n", fmtFloat(n4, w0, 1), fmtFloat(n1, c0, 1));
        check(fabsf(w0 - 16.f) < 0.01f && fabsf(c0 - 16.f) < 0.01f, "original speeds restored");
    }

    /* --- children(): the DataModel-sized vector seen in client 0.748
       (294 slots, 16-byte stride, 2352-byte span) must not be rejected --- */
    {
        uintptr_t parent = inst("DataModel", "big");
        uintptr_t arr = mk(0x1000), ctr = mk(0x10);
        uintptr_t ids[12];
        for (int i = 0; i < 12; ++i) {
            char nm[8] = { 'p', (char)('0' + i), 0 };
            ids[i] = inst("Part", nm);
            at<uint64_t>(arr, (size_t)i * 16, ids[i]);
        }
        at<uint64_t>(ctr, 0, arr);
        at<uint64_t>(ctr, 8, arr + 294 * 8);
        at<uint64_t>(parent, o.instKids, ctr);
        g_kidStride = 0;
        uintptr_t out[16]{};
        int n = children(parent, out, 16);
        check(n == 12, "16-byte-stride 2352-byte children vector is accepted");
        check(n == 12 && out[0] == ids[0] && out[11] == ids[11], "stride-16 children keep their order");
        g_kidStride = 0;
    }

    /* --- config parser: real minchi.cfg through the hash tables --- */
    {
        const uintptr_t want[34] = {
            0x8896b98, 0x1b0, 0xaf0, 0x1f8, 0x168, 0x4a0, 0x3f8, 0x2a0, 0xe4, 0xc0, 0x128, 0x18,
            0x60, 0x68, 0x70, 0x8, 0x120, 0x2a0, 0x118, 0x2e0, 0x178, 0x220, 0xd4, 0x1c4, 0x184,
            0x1a0, 0x1c8, 0x39c, 0xb8, 0xe8, 0x100, 0x114, 0x118, 0x132,
        };
        Off saved = o;
        cfg.esp = false; cfg.aim = true; cfg.walkspeed = 0.f; cfg.tickMs = 0; cfg.aimFov = 0.f;
        loadConfig("minchi.cfg", true);
        int bad = 0;
        for (int i = 0; i < 34; ++i)
            if ((&o.vePointer)[i] != want[i]) {
                pr("  BAD offset[%d] = 0x%llX (want 0x%llX)\n", i,
                   (unsigned long long)(&o.vePointer)[i], (unsigned long long)want[i]);
                ++bad;
            }
        check(bad == 0, "all 34 offset keys map to the right slots");
        check(cfg.esp.load() == true, "cfg esp=1");
        check(cfg.aim.load() == false, "cfg aim=0");
        check(cfg.walkspeed.load() == 60.f, "cfg walkspeed=60");
        check(cfg.walkCheck.load() == 0.f, "cfg walkspeed_check=0");
        check(cfg.walkCheckSpoof.load() == true, "cfg walkspeed_check_spoof=1");
        check(cfg.tickMs == 6 && cfg.refreshMs == 400 && cfg.uiFps == 0, "cfg timing keys");
        check(cfg.aimFov.load() == 120.f && cfg.aimSmooth.load() == 1.f, "cfg aim floats");
        check(strcmp(cfg.process, "RobloxPlayerBeta.exe") == 0, "cfg process name");
        o = saved;
    }

    pr("mock: %s (%d failures)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}

extern "C" void mainCRTStartup() { ExitProcess((UINT)mockTest()); }
