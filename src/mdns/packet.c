// SPDX-License-Identifier: AGPL-3.0-or-later
/* mDNS packets (RFC 6762) for one name with one IPv4 address, and its DNS-SD entry (RFC 6763: one instance of one
 * service type, named like the host). Queries come from anyone on the network: every read is bounds checked.
 * Known-answer suppression is not done: a reply a peer already knows is only redundant. */
#include <stdint.h>
#include <string.h>

#include "mdns.h"
#include "tg_network_contract.h"

enum { T_A = 1, T_PTR = 12, T_TXT = 16, T_AAAA = 28, T_SRV = 33, T_NSEC = 47, T_ANY = 255, C_IN = 1, C_FLUSH = 0x8000 };
#define SERVICE_NAME TG_MDNS_SERVICE "." TG_MDNS_DOMAIN
#define ENUM_NAME "_services._dns-sd._udp." TG_MDNS_DOMAIN
#define QUESTIONS_MAX 32

int mdns_hostname_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > TG_MDNS_HOSTNAME_MAX || s[0] == '-' || s[n - 1] == '-') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return 0;
    }
    return 1;
}

static unsigned rd16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }

static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

/* The name at off, lowercase and dot separated, following compression pointers (only backwards, so they end);
 * *next is the offset after the name where it started. -1 when it is malformed or too long. */
static int read_name(const uint8_t *p, size_t len, size_t off, char *out, size_t cap, size_t *next) {
    size_t o = 0, pos = off;
    int jumped = 0;
    for (;;) {
        if (pos >= len) return -1;
        unsigned c = p[pos];
        if ((c & 0xc0) == 0xc0) {
            if (pos + 1 >= len) return -1;
            size_t ptr = (size_t)(c & 0x3f) << 8 | p[pos + 1];
            if (!jumped) *next = pos + 2;
            jumped = 1;
            if (ptr >= pos) return -1;
            pos = ptr;
            continue;
        }
        if (c & 0xc0) return -1;
        if (c == 0) {
            if (!jumped) *next = pos + 1;
            out[o] = 0;
            return 0;
        }
        if (pos + 1 + c > len || o + c + 2 > cap) return -1;
        if (o) out[o++] = '.';
        /* '.' and NUL inside a label must not flatten to a name that is ours */
        for (unsigned i = 0; i < c; i++) out[o++] = p[pos + 1 + i] == '.' || !p[pos + 1 + i] ? '?' : lower((char)p[pos + 1 + i]);
        pos += 1 + c;
    }
}

/* the name is a hash, not the serial number: the name goes out in clear to every network */
void mdns_short_id(const char *serial, char *out) {
    uint64_t h = 1469598103934665603ull;
    for (const char *c = "tinkerglass.mdns:"; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
    for (const char *c = serial; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
    h ^= h >> 32;
    for (int i = 0; i < TG_MDNS_ID_LEN; i++) out[i] = "0123456789abcdef"[(h >> (4 * (TG_MDNS_ID_LEN - 1 - i))) & 15];
    out[TG_MDNS_ID_LEN] = 0;
}

typedef struct { uint8_t *p; size_t cap, n; int bad; } wr_t;

static void put(wr_t *w, const void *d, size_t k) {
    if (w->bad || w->n + k > w->cap) { w->bad = 1; return; }
    memcpy(w->p + w->n, d, k);
    w->n += k;
}
static void put16(wr_t *w, unsigned v) { uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v }; put(w, b, 2); }
static void put32(wr_t *w, uint32_t v) { put16(w, v >> 16); put16(w, v & 0xffff); }

/* a dotted name, uncompressed: the NSEC's next name may not be compressed, and the names are short */
static void put_name(wr_t *w, const char *s) {
    while (*s) {
        const char *e = strchr(s, '.');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        uint8_t l = (uint8_t)n;
        put(w, &l, 1);
        put(w, s, n);
        s += n + (e ? 1 : 0);
    }
    uint8_t end = 0;
    put(w, &end, 1);
}

static size_t name_len(const char *s) { return strlen(s) + 2; }

static void put_head(wr_t *w, const char *name, unsigned type, unsigned cls, uint32_t ttl, size_t rdlen) {
    put_name(w, name);
    put16(w, type);
    put16(w, cls);
    put32(w, ttl);
    put16(w, (unsigned)rdlen);
}

static void put_a(wr_t *w, const char *self, uint32_t addr, unsigned cls, uint32_t ttl) {
    put_head(w, self, T_A, cls, ttl, 4);
    put(w, &addr, 4);
}

/* RFC 6762 6.1: the name has no other type than A (window 0, one bitmap byte, bit for type 1) */
static void put_nsec(wr_t *w, const char *self, unsigned cls, uint32_t ttl) {
    static const uint8_t bitmap[] = { 0, 1, 0x40 };
    put_head(w, self, T_NSEC, cls, ttl, name_len(self) + sizeof bitmap);
    put_name(w, self);
    put(w, bitmap, sizeof bitmap);
}

/* shared records are never flushed: another responder may list its own instance of the type */
static void put_ptr(wr_t *w, const char *owner, const char *target, uint32_t ttl) {
    put_head(w, owner, T_PTR, C_IN, ttl, name_len(target));
    put_name(w, target);
}

static void put_srv(wr_t *w, const char *inst, const char *self, unsigned cls, uint32_t ttl) {
    put_head(w, inst, T_SRV, cls, ttl, 6 + name_len(self));
    put16(w, 0);
    put16(w, 0);
    put16(w, TG_MDNS_SERVICE_PORT);
    put_name(w, self);
}

static void put_txt(wr_t *w, const char *inst, const char *id, unsigned cls, uint32_t ttl) {
    static const char version[] = "txtvers=1";
    size_t il = *id ? 3 + strlen(id) : 0;
    put_head(w, inst, T_TXT, cls, ttl, 1 + sizeof version - 1 + (il ? 1 + il : 0));
    uint8_t l = sizeof version - 1;
    put(w, &l, 1);
    put(w, version, l);
    if (il) {
        l = (uint8_t)il;
        put(w, &l, 1);
        put(w, "id=", 3);
        put(w, id, strlen(id));
    }
}

/* <host>.local and <host>.<service>.local; lowercase for matching questions, as given for the records */
static int names(const char *host, int fold, char *self, char *inst, size_t cap) {
    size_t hl = strlen(host);
    if (!hl || hl > TG_MDNS_HOSTNAME_MAX || cap < hl + sizeof SERVICE_NAME + 1 + sizeof TG_MDNS_DOMAIN) return -1;
    for (size_t i = 0; i < hl; i++) self[i] = inst[i] = fold ? lower(host[i]) : host[i];
    self[hl] = inst[hl] = '.';
    memcpy(self + hl + 1, TG_MDNS_DOMAIN, sizeof TG_MDNS_DOMAIN);
    memcpy(inst + hl + 1, SERVICE_NAME, sizeof SERVICE_NAME);
    return 0;
}

size_t mdns_answer(const uint8_t *q, size_t len, const char *host, const char *id, uint32_t addr, int legacy, uint8_t *out,
                   size_t cap, int *unicast) {
    *unicast = 0;
    char want[MDNS_NAME_MAX], want_inst[MDNS_NAME_MAX], self[MDNS_NAME_MAX], inst[MDNS_NAME_MAX];
    if (len < 12 || names(host, 1, want, want_inst, sizeof want) < 0) return 0;
    unsigned flags = rd16(q + 2), qd = rd16(q + 4);
    /* a response, another opcode, or no or too many questions: not ours to answer */
    if ((flags & 0x8000) || ((flags >> 11) & 15) || !qd || qd > QUESTIONS_MAX || (legacy && qd != 1)) return 0;

    size_t off = 12, qend = 12;
    int a = 0, nsec = 0, meta = 0, ptr = 0, srv = 0, txt = 0, qu = 0;
    for (unsigned i = 0; i < qd; i++) {
        char name[MDNS_NAME_MAX];
        size_t next = 0;
        if (read_name(q, len, off, name, sizeof name, &next) < 0 || next + 4 > len) return 0;
        unsigned type = rd16(q + next), cls = rd16(q + next + 2);
        off = next + 4;
        if (!i) qend = off;
        if ((cls & 0x7fff) != C_IN && (cls & 0x7fff) != T_ANY) continue;
        if (!strcmp(name, want)) {
            if (type == T_A || type == T_ANY) a = 1;
            else if (type == T_AAAA) nsec = 1;
            else continue;
        } else if (!strcmp(name, ENUM_NAME) && (type == T_PTR || type == T_ANY)) {
            meta = 1;
        } else if (!strcmp(name, SERVICE_NAME) && (type == T_PTR || type == T_ANY)) {
            ptr = 1;
        } else if (!strcmp(name, want_inst) && (type == T_SRV || type == T_TXT || type == T_ANY)) {
            srv |= type != T_TXT;
            txt |= type != T_SRV;
        } else {
            continue;
        }
        qu |= !!(cls & C_FLUSH);
    }
    if (!(a || nsec || meta || ptr || srv || txt)) return 0;
    names(host, 0, self, inst, sizeof self);

    unsigned cls = legacy ? C_IN : C_IN | C_FLUSH;
    uint32_t ttl = legacy && TG_MDNS_LEGACY_TTL < TG_MDNS_TTL ? TG_MDNS_LEGACY_TTL : TG_MDNS_TTL;
    /* RFC 6763 12: the instance's records and the address come along with a browse, and the address with a SRV;
     * with only an NSEC the address is a courtesy */
    int add_srv = ptr && !srv, add_txt = ptr && !txt, add_a = !a && (nsec || srv || ptr);
    wr_t w = { out, cap, 0, 0 };
    put16(&w, legacy ? rd16(q) : 0);
    put16(&w, 0x8400);
    put16(&w, legacy ? 1 : 0);
    put16(&w, (unsigned)(a + nsec + meta + ptr + srv + txt));
    put16(&w, 0);
    put16(&w, (unsigned)(add_srv + add_txt + add_a));
    if (legacy) put(&w, q + 12, qend - 12);
    if (a) put_a(&w, self, addr, cls, ttl);
    if (nsec) put_nsec(&w, self, cls, ttl);
    if (meta) put_ptr(&w, ENUM_NAME, SERVICE_NAME, ttl);
    if (ptr) put_ptr(&w, SERVICE_NAME, inst, ttl);
    if (srv) put_srv(&w, inst, self, cls, ttl);
    if (txt) put_txt(&w, inst, id, cls, ttl);
    if (add_srv) put_srv(&w, inst, self, cls, ttl);
    if (add_txt) put_txt(&w, inst, id, cls, ttl);
    if (add_a) put_a(&w, self, addr, cls, ttl);
    *unicast = legacy || qu;
    return w.bad ? 0 : w.n;
}

size_t mdns_announce(const char *host, const char *id, uint32_t addr, uint32_t ttl, uint8_t *out, size_t cap) {
    char self[MDNS_NAME_MAX], inst[MDNS_NAME_MAX];
    if (names(host, 0, self, inst, sizeof self) < 0) return 0;
    wr_t w = { out, cap, 0, 0 };
    put16(&w, 0);
    put16(&w, 0x8400);
    put16(&w, 0);
    put16(&w, 4);
    put16(&w, 0);
    put16(&w, 0);
    put_ptr(&w, SERVICE_NAME, inst, ttl);
    put_srv(&w, inst, self, C_IN | C_FLUSH, ttl);
    put_txt(&w, inst, id, C_IN | C_FLUSH, ttl);
    put_a(&w, self, addr, C_IN | C_FLUSH, ttl);
    return w.bad ? 0 : w.n;
}
