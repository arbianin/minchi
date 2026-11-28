
/* minilzma.c - compact LZMA1 decoder for the minchi loader.
   Fixed properties: lc=3, lp=0, pb=0, no end marker, output size known.
   The dictionary is the whole output buffer, so no window management is needed. */

#define NUMPROBS 7164

enum {
    P_ISMATCH = 0,
    P_ISREP = 12,
    P_ISREPG0 = 24,
    P_ISREPG1 = 36,
    P_ISREPG2 = 48,
    P_ISREP0LONG = 60,
    P_LEN = 72,
    P_REPLEN = 346,
    P_POSSLOT = 620,
    P_SPECPOS = 876,
    P_ALIGN = 1004,
    P_LIT = 1020
};

static const unsigned char* g_in;
static unsigned g_range, g_code;

static unsigned bit(unsigned short* p) {
    if (g_range < (1u << 24)) {
        g_range <<= 8;
        g_code = (g_code << 8) | *g_in++;
    }
    unsigned bound = (g_range >> 11) * *p;
    unsigned b = g_code < bound ? 0u : 1u;
    if (!b) {
        g_range = bound;
        *p += (2048 - *p) >> 5;
    } else {
        g_range -= bound;
        g_code -= bound;
        *p -= *p >> 5;
    }
    return b;
}

static unsigned tree(unsigned short* p, unsigned nb) {
    unsigned m = 1, n = nb;
    while (nb--) m = (m << 1) | bit(p + m);
    return m - (1u << n);
}

int mc_lzma(const unsigned char* in, unsigned inLen, unsigned char* out, unsigned outLen, unsigned short* probs)
{
    unsigned i, pos = 0, state = 0, rep0 = 1, rep1 = 1, rep2 = 1, rep3 = 1;

    (void)inLen;
    if (!probs) return 1;
    for (i = 0; i < NUMPROBS; ++i) probs[i] = 1024;

    g_in = in;
    g_range = 0xFFFFFFFFu;
    g_code = 0;
    for (i = 0; i < 5; ++i) g_code = (g_code << 8) | *g_in++;

    while (pos < outLen) {
        unsigned len;
        if (!bit(probs + P_ISMATCH + state)) {
            unsigned prev = pos ? out[pos - 1] : 0;
            unsigned short* lp = probs + P_LIT + 0x300 * (prev >> 5);
            unsigned sym = 1;
            if (state < 7) {
                do { sym = (sym << 1) | bit(lp + sym); } while (sym < 0x100);
                state = state < 4 ? 0 : state - 3;
            } else {
                unsigned matchByte = out[pos - rep0];
                unsigned offs = 0x100;
                do {
                    unsigned b0 = offs;
                    matchByte += matchByte;
                    offs &= matchByte;
                    unsigned b = bit(lp + offs + b0 + sym);
                    sym = (sym << 1) | b;
                    if (!b) offs ^= b0;
                } while (sym < 0x100);
                state = state < 10 ? state - 3 : state - 6;
            }
            out[pos++] = (unsigned char)sym;
            continue;
        }

        if (!bit(probs + P_ISREP + state)) {
            state = state < 7 ? 7 : 10;
            {
                unsigned short* p = probs + P_LEN;
                if (!bit(p)) len = tree(p + 2, 3);
                else if (!bit(p + 1)) len = 8 + tree(p + 10, 3);
                else len = 16 + tree(p + 18, 8);
                len += 2;
            }
            {
                unsigned short* ps = probs + P_POSSLOT + (len - 2 < 4 ? len - 2 : 3) * 64;
                unsigned slot = tree(ps, 6);
                unsigned dist;
                if (slot < 4) dist = slot;
                else {
                    unsigned nd = (slot >> 1) - 1;
                    if (slot < 14) {
                        unsigned k, m = 1;
                        dist = (2 | (slot & 1)) << nd;
                        i = dist + 1;
                        for (k = 0; k < nd; ++k) {
                            unsigned b = bit(probs + P_SPECPOS + i);
                            if (b) { m += m; i += m; }
                            else { i += m; m += m; }
                        }
                        dist = i - m;
                    } else {
                        unsigned k = nd - 4;
                        dist = 2 | (slot & 1);
                        while (k--) {
                            if (g_range < (1u << 24)) { g_range <<= 8; g_code = (g_code << 8) | *g_in++; }
                            g_range >>= 1;
                            g_code -= g_range;
                            unsigned t = 0u - (g_code >> 31);
                            dist = (dist << 1) + (t + 1);
                            g_code += g_range & t;
                        }
                        dist <<= 4;
                        {
                            unsigned a = 1, j;
                            for (j = 0; j < 4; ++j) {
                                unsigned b = bit(probs + P_ALIGN + a);
                                if (j == 3) { if (!b) a -= 8; }
                                else if (b) a += 2u << j;
                                else a += 1u << j;
                            }
                            dist += a;
                        }
                    }
                }
                rep3 = rep2; rep2 = rep1; rep1 = rep0;
                rep0 = dist + 1;
            }
        } else {
            if (!bit(probs + P_ISREPG0 + state)) {
                if (!bit(probs + P_ISREP0LONG + state)) {
                    state = state < 7 ? 9 : 11;
                    if (rep0 > pos) return 2;
                    out[pos] = out[pos - rep0];
                    ++pos;
                    continue;
                }
            } else {
                unsigned d;
                if (!bit(probs + P_ISREPG1 + state)) d = rep1;
                else {
                    if (!bit(probs + P_ISREPG2 + state)) d = rep2;
                    else { d = rep3; rep3 = rep2; }
                    rep2 = rep1;
                }
                rep1 = rep0;
                rep0 = d;
            }
            state = state < 7 ? 8 : 11;
            {
                unsigned short* p = probs + P_REPLEN;
                if (!bit(p)) len = tree(p + 2, 3);
                else if (!bit(p + 1)) len = 8 + tree(p + 10, 3);
                else len = 16 + tree(p + 18, 8);
                len += 2;
            }
        }

        if (len > outLen - pos) len = outLen - pos;
        if (rep0 > pos) return 2;
        while (len--) { out[pos] = out[pos - rep0]; ++pos; }
    }
    return 0;
}
