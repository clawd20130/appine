/* Persistent clean translation templates. Disk records can begin at any alignment. */
#define _GNU_SOURCE
#include <errno.h>
#include "dbt_internal.h"
#if defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

#if defined(__linux__)
static size_t disk_page_align(size_t len)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return 0;
    size_t p = (size_t)page;
    if (!len || len > SIZE_MAX - (p - 1))
        return 0;
    return (len + p - 1) & ~(p - 1);
}
#endif

void appine_dbt_buf_free(void *buf, size_t len)
{
#if defined(__linux__)
    if (!buf || !len)
        return;
    size_t aligned = disk_page_align(len);
    if (aligned)
        munmap(buf, aligned);
#else
    (void)len;
    free(buf);
#endif
}

int appine_dbt_mmap_ro(int fd, size_t len, uint8_t **out_buf, size_t *out_map_len)
{
    if (!out_buf || !out_map_len || !len)
        return EINVAL;
    *out_buf = NULL;
    *out_map_len = 0;
#if defined(__linux__)
    size_t map_len = disk_page_align(len);
    if (!map_len)
        return ENOMEM;
    void *ptr = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (ptr == MAP_FAILED)
        return errno ? errno : ENOMEM;
    *out_buf = (uint8_t *)ptr;
    *out_map_len = map_len;
    return 0;
#else
    (void)fd;
    return ENOSYS;
#endif
}

void appine_dbt_munmap_ro(void *buf, size_t map_len)
{
#if defined(__linux__)
    if (buf && map_len)
        munmap(buf, map_len);
#else
    (void)buf;
    (void)map_len;
#endif
}

#ifdef DBT_SUPPORTED

#if defined(__linux__)
static uint8_t *disk_buf_alloc(size_t len, size_t *out_cap)
{
    size_t aligned = disk_page_align(len);
    if (!aligned)
        return NULL;
    void *ptr = mmap(NULL, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED)
        return NULL;
    if (out_cap)
        *out_cap = aligned;
    return (uint8_t *)ptr;
}

static bool disk_buf_grow(uint8_t **buf, size_t *cap, size_t next_cap)
{
    size_t aligned = disk_page_align(next_cap);
    if (!aligned)
        return false;
    if (!*buf) {
        uint8_t *p = disk_buf_alloc(aligned, cap);
        if (!p)
            return false;
        *buf = p;
        return true;
    }
    if (aligned <= *cap)
        return true;
    void *grown = mremap(*buf, *cap, aligned, MREMAP_MAYMOVE);
    if (grown == MAP_FAILED)
        return false;
    *buf = (uint8_t *)grown;
    *cap = aligned;
    return true;
}

static void disk_buf_trim_tail(uint8_t *buf, size_t cap, size_t used_len)
{
    size_t aligned = disk_page_align(used_len);
    if (buf && aligned && aligned < cap)
        munmap(buf + aligned, cap - aligned);
}
#else
static uint8_t *disk_buf_alloc(size_t len, size_t *out_cap)
{
    uint8_t *p = malloc(len);
    if (p && out_cap)
        *out_cap = len;
    return p;
}

static bool disk_buf_grow(uint8_t **buf, size_t *cap, size_t next_cap)
{
    uint8_t *grown = realloc(*buf, next_cap);
    if (!grown)
        return false;
    *buf = grown;
    *cap = next_cap;
    return true;
}

static void disk_buf_trim_tail(uint8_t *buf, size_t cap, size_t used_len)
{
    (void)buf;
    (void)cap;
    (void)used_len;
}
#endif

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "Tier 1 requires little-endian AArch64");

#define DISK_VERSION 2u

struct disk_header {
    char magic[8];
    uint32_t version, header_size, regs, flags;
    uint64_t fp[4];
    struct appine_dbt_source source;
    struct relro_dep relro;
    uint64_t reserved;
    uint32_t entries, payload;
    uint64_t checksum;
};

#define record dbt_disk_record

_Static_assert(sizeof(struct disk_header) == 160 && offsetof(struct disk_header, checksum) == 152,
               "disk header layout");

static uint64_t read64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t read32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

#define PRIME1 UINT64_C(11400714785074694791)
#define PRIME2 UINT64_C(14029467366897019727)
#define PRIME3 UINT64_C(1609587929392839161)
#define PRIME4 UINT64_C(9650029242287828579)
#define PRIME5 UINT64_C(2870177450012600261)

static uint64_t round64(uint64_t acc, uint64_t x)
{
    return rotate(acc + x * PRIME2, 31) * PRIME1;
}

/* Streaming XXH64 with seed zero over header[0..152) followed by the payload buf[160..len).
 * Only the 5th 32-byte stripe straddles the 8-byte checksum field at offset 152; once past
 * header[0..160), the payload runs as a branchless linear 4-lane loop over 32-byte stripes so
 * callers can advance the hash in 64 KiB L1-resident chunks while walking records in one pass. */
struct xxh64_stream {
    uint64_t v1, v2, v3, v4;
    size_t hashed;
    bool four_lane;
};

static void xxh64_init(struct xxh64_stream *s, const uint8_t *buf, size_t len)
{
    s->v1 = PRIME1 + PRIME2;
    s->v2 = PRIME2;
    s->v3 = 0;
    s->v4 = 0 - PRIME1;
    for (size_t off = 0; off < 128; off += 32) {
        s->v1 = round64(s->v1, read64(buf + off));
        s->v2 = round64(s->v2, read64(buf + off + 8));
        s->v3 = round64(s->v3, read64(buf + off + 16));
        s->v4 = round64(s->v4, read64(buf + off + 24));
    }
    if (LIKELY(len >= sizeof(struct disk_header) + 8)) {
        s->v1 = round64(s->v1, read64(buf + 128));
        s->v2 = round64(s->v2, read64(buf + 136));
        s->v3 = round64(s->v3, read64(buf + 144));
        s->v4 = round64(s->v4, read64(buf + 160));
        s->hashed = sizeof(struct disk_header) + 8;
        s->four_lane = true;
    } else {
        s->hashed = sizeof(struct disk_header);
        s->four_lane = false;
    }
}

static void xxh64_advance(struct xxh64_stream *s, const uint8_t *buf, size_t upto)
{
    if (!s->four_lane || upto < s->hashed + 32)
        return;
    const uint8_t *p = buf + s->hashed;
    const uint8_t *const limit = buf + upto;
    uint64_t v1 = s->v1, v2 = s->v2, v3 = s->v3, v4 = s->v4;
    while (p + 32 <= limit) {
        v1 = round64(v1, read64(p));
        v2 = round64(v2, read64(p + 8));
        v3 = round64(v3, read64(p + 16));
        v4 = round64(v4, read64(p + 24));
        p += 32;
    }
    s->v1 = v1;
    s->v2 = v2;
    s->v3 = v3;
    s->v4 = v4;
    s->hashed = (size_t)(p - buf);
}

static uint64_t xxh64_finish(struct xxh64_stream *s, const uint8_t *buf, size_t len)
{
    xxh64_advance(s, buf, len);
    const size_t bytes = len - sizeof(uint64_t);
    const uint8_t *const end = buf + len;
    uint64_t h = rotate(s->v1, 1) + rotate(s->v2, 7) + rotate(s->v3, 12) + rotate(s->v4, 18);
    h = (h ^ round64(0, s->v1)) * PRIME1 + PRIME4;
    h = (h ^ round64(0, s->v2)) * PRIME1 + PRIME4;
    h = (h ^ round64(0, s->v3)) * PRIME1 + PRIME4;
    h = (h ^ round64(0, s->v4)) * PRIME1 + PRIME4;
    h += bytes;
    if (!s->four_lane) {
        h = rotate(h ^ round64(0, read64(buf + 128)), 27) * PRIME1 + PRIME4;
        h = rotate(h ^ round64(0, read64(buf + 136)), 27) * PRIME1 + PRIME4;
        h = rotate(h ^ round64(0, read64(buf + 144)), 27) * PRIME1 + PRIME4;
    }
    const uint8_t *p = buf + s->hashed;
    while (p + 8 <= end) {
        h = rotate(h ^ round64(0, read64(p)), 27) * PRIME1 + PRIME4;
        p += 8;
    }
    if (p + 4 <= end) {
        h = rotate(h ^ ((uint64_t)read32(p) * PRIME1), 23) * PRIME2 + PRIME3;
        p += 4;
    }
    while (p < end)
        h = rotate(h ^ (*p++ * PRIME5), 11) * PRIME1;
    h = (h ^ (h >> 33)) * PRIME2;
    h = (h ^ (h >> 29)) * PRIME3;
    return h ^ (h >> 32);
}

static uint64_t checksum(const uint8_t *buf, size_t len)
{
    struct xxh64_stream s;
    xxh64_init(&s, buf, len);
    return xxh64_finish(&s, buf, len);
}

/* Test hook for bit-for-bit XXH64 parity verification in engine unit tests. */
uint64_t appine_dbt_disk_checksum_for_test(const uint8_t *buf, size_t len)
{
    if (!buf || len < sizeof(struct disk_header))
        return 0;
    return checksum(buf, len);
}

static bool valid_regs(enum appine_dbt_regs regs)
{
    return regs == APPINE_DBT_REGS_DEFAULT || regs == APPINE_DBT_REGS_GO;
}

void appine_dbt_cache_fingerprint(enum appine_dbt_regs regs, uint64_t out[4])
{
    memset(out, 0, 4 * sizeof(*out));
    if (!valid_regs(regs))
        return;
    const struct regs *r = &dbt_reg_sets[regs];
#define OFF(field) offsetof(struct appine_cpu, field)
    const uint64_t abi[] = {
        sizeof(struct appine_cpu), OFF(x), OFF(sp), OFF(pc), OFF(nzcv), OFF(fpcr), OFF(fpsr),
        OFF(tpidr_el0), OFF(pending), OFF(excl_size), OFF(dbt_fp_loaded), OFF(nwatch),
        OFF(dbt_jump_cache), OFF(dbt_rs), OFF(ivau_page), OFF(dbt_groups), OFF(tlb), OFF(stlb), OFF(dit),
        JC_OFF, JC_BITS, RS_SHIFT, APPINE_TLB_ENTRIES, APPINE_STLB_ENTRIES, MAX_BLOCK_INSNS,
        MAX_BLOCK_WORDS, ENTRY_CHECK_WORDS, LINK_FP_LIVE, TO_COUNT, GROUP_SPAN, GROUP_SLOTS, appine_guest_hwcap(),
        appine_guest_hwcap2(), appine_guest_midr(), appine_fpcr_write_mask(), appine_native_available(),
        regs, r->ctx, r->t0, r->t1, r->t2, r->sp,
    };
#undef OFF
    out[0] = APPINE_DBT_BUILD_FP_LO;
    out[1] = APPINE_DBT_BUILD_FP_HI;
    out[2] = PRIME1;
    out[3] = PRIME2;
    for (size_t i = 0; i < sizeof(abi) / sizeof(*abi); i++) {
        out[2] = round64(out[2], abi[i]);
        out[3] = round64(out[3], abi[i] ^ out[2]);
    }
}

static enum appine_dbt_regs regs_of(const struct appine_dbt *d)
{
    return (enum appine_dbt_regs)(d->r - dbt_reg_sets);
}

static inline uint64_t flushed_pc(uint64_t meta)
{
    return meta & PC_MASK;
}

static inline uint32_t flushed_nguest(uint64_t meta)
{
    return (uint32_t)((meta >> FLUSHED_NGUEST_SHIFT) & FLUSHED_NGUEST_MASK);
}

static inline uint32_t *flushed_find_slot(const struct appine_dbt *d, uint64_t pc)
{
    size_t i = (size_t)(((pc >> 2) * GOLDEN) >> (64 - FLUSHED_SLOT_BITS));
    while (d->flushed_slots[i] && flushed_pc(d->flushed_items[d->flushed_slots[i] - 1].meta) != pc)
        i = (i + 1) & (FLUSHED_SLOTS - 1);
    return &d->flushed_slots[i];
}

static inline bool flushed_shadowed_by_live(const struct appine_dbt *d, uint64_t pc)
{
    unsigned found;
    return dbt_table_find_locked(d, pc, 0, &found) != NULL;
}

static inline bool flushed_was_startup_locked(const struct appine_dbt *d, uint64_t pc)
{
    if (!d->flushed_live || !d->flushed_slots)
        return false;
    uint32_t *slot = flushed_find_slot(d, pc);
    if (!*slot)
        return false;
    uint64_t meta = d->flushed_items[*slot - 1].meta;
    return !(meta & FLUSHED_FLAG_DEAD) && (meta & FLUSHED_FLAG_STARTUP) != 0;
}

static inline uint32_t flushed_record_flags(uint64_t meta)
{
    uint32_t f = (meta & FLUSHED_FLAG_STARTUP) ? RECORD_FLAG_STARTUP : 0;
    if (meta & FLUSHED_FLAG_TRACE_HEAD)
        return f | RECORD_FLAG_TRACE_HEAD;
    return f | ((meta & FLUSHED_FLAG_FAST_LOOP) ? RECORD_FLAG_FAST_LOOP : 0);
}

static inline void flushed_bloom_bits(uint64_t page, unsigned *b0, unsigned *b1)
{
    uint64_t h = page * GOLDEN;
    *b0 = (unsigned)(h >> (64 - FLUSHED_BLOOM_SHIFT));
    *b1 = (unsigned)((h >> (64 - 2 * FLUSHED_BLOOM_SHIFT)) & (FLUSHED_BLOOM_BITS - 1u));
}

static inline void flushed_bloom_add(struct appine_dbt *d, uint64_t page)
{
    unsigned b0, b1;
    flushed_bloom_bits(page, &b0, &b1);
    d->flushed_page_bloom[b0 >> 6] |= UINT64_C(1) << (b0 & 63);
    d->flushed_page_bloom[b1 >> 6] |= UINT64_C(1) << (b1 & 63);
}

static inline bool flushed_bloom_hit(const struct appine_dbt *d, uint64_t page)
{
    unsigned b0, b1;
    flushed_bloom_bits(page, &b0, &b1);
    return ((d->flushed_page_bloom[b0 >> 6] >> (b0 & 63)) & 1u) != 0 &&
           ((d->flushed_page_bloom[b1 >> 6] >> (b1 & 63)) & 1u) != 0;
}

static inline bool flushed_may_overlap_pages(const struct appine_dbt *d, uint64_t first_page,
                                             uint64_t last_page)
{
    return d->flushed_live && first_page <= last_page && last_page >= d->flushed_min_page &&
           first_page <= d->flushed_max_page &&
           (!d->flushed_shared ||
            shared_ranges_overlaps_pages(d->flushed_shared, first_page, last_page));
}

void dbt_flushed_free_locked(struct appine_dbt *d)
{
    if (!d->flushed_items && !d->flushed_slots && !d->flushed_page_head && !d->flushed_page_next &&
        !d->flushed_page_bloom)
        return;
    dbt_zfree(d->flushed_items, KEEP_MAX_BLOCKS * sizeof(*d->flushed_items));
    dbt_zfree(d->flushed_slots, FLUSHED_SLOTS * sizeof(*d->flushed_slots));
    dbt_zfree(d->flushed_page_head, sizeof(*d->flushed_page_head) << PAGE_BUCKET_BITS);
    dbt_zfree(d->flushed_page_next, KEEP_MAX_BLOCKS * sizeof(*d->flushed_page_next));
    dbt_zfree(d->flushed_page_bloom, FLUSHED_BLOOM_WORDS * sizeof(*d->flushed_page_bloom));
    d->flushed_items = NULL;
    d->flushed_slots = NULL;
    d->flushed_page_head = NULL;
    d->flushed_page_next = NULL;
    d->flushed_page_bloom = NULL;
    d->flushed_shared = NULL;
    d->flushed_min_page = UINT64_MAX;
    d->flushed_max_page = 0;
    d->flushed_count = 0;
    d->flushed_live = 0;
    d->flushed_has_cross_page = false;
}

static bool flushed_ensure_alloc_locked(struct appine_dbt *d)
{
    if (d->flushed_items) {
        if (d->flushed_shared != d->shared)
            d->flushed_shared = NULL;
        return true;
    }
    d->flushed_items = dbt_zalloc(KEEP_MAX_BLOCKS * sizeof(*d->flushed_items));
    d->flushed_slots = dbt_zalloc(FLUSHED_SLOTS * sizeof(*d->flushed_slots));
    d->flushed_page_head = dbt_zalloc(sizeof(*d->flushed_page_head) << PAGE_BUCKET_BITS);
    d->flushed_page_next = dbt_zalloc(KEEP_MAX_BLOCKS * sizeof(*d->flushed_page_next));
    d->flushed_page_bloom = dbt_zalloc(FLUSHED_BLOOM_WORDS * sizeof(*d->flushed_page_bloom));
    if (!d->flushed_items || !d->flushed_slots || !d->flushed_page_head || !d->flushed_page_next ||
        !d->flushed_page_bloom) {
        dbt_flushed_free_locked(d);
        return false;
    }
    d->flushed_min_page = UINT64_MAX;
    d->flushed_max_page = 0;
    d->flushed_has_cross_page = false;
    d->flushed_shared = d->shared;
    return true;
}

static uint32_t exportable_nguest(const struct appine_dbt *d, const struct block *b);

void dbt_flushed_save_locked(struct appine_dbt *d)
{
    if (!d->table_count || !flushed_ensure_alloc_locked(d))
        return;
    for (size_t i = 0; i < d->table_count; i++) {
        const struct block *b = &d->blocks[i];
        if (b->parked)
            continue;
        uint32_t ng = exportable_nguest(d, b);
        if (!ng)
            continue;
        uint64_t hash;
        uint64_t flags = (b->from_disk ? FLUSHED_FLAG_FROM_DISK : 0) |
                         (b->startup ? FLUSHED_FLAG_STARTUP : 0);
        if (b->trace) {
            hash = d->traces[b->first].plain_hash;
            flags |= FLUSHED_FLAG_TRACE_HEAD;
        } else {
            hash = dbt_words_hash(d->words + b->words, ng);
            if (b->fast_loop)
                flags |= FLUSHED_FLAG_FAST_LOOP;
        }
        uint64_t pc = b->pc;
        uint64_t meta = (pc & PC_MASK) | ((uint64_t)ng << FLUSHED_NGUEST_SHIFT) | flags;
        uint64_t bf = pc >> APPINE_PAGE_SHIFT;
        uint64_t bl = (pc + 4ull * ng - 1) >> APPINE_PAGE_SHIFT;
        uint32_t *slot = flushed_find_slot(d, pc);
        if (*slot) {
            struct flushed_block *fb = &d->flushed_items[*slot - 1];
            if (fb->meta & FLUSHED_FLAG_DEAD)
                d->flushed_live++;
            else if (fb->meta & FLUSHED_FLAG_STARTUP)
                meta |= FLUSHED_FLAG_STARTUP;
            fb->meta = meta;
            fb->words_hash = hash;
        } else if (d->flushed_count < KEEP_MAX_BLOCKS) {
            size_t idx = d->flushed_count++;
            d->flushed_items[idx] = (struct flushed_block){.meta = meta, .words_hash = hash};
            *slot = (uint32_t)(idx + 1);
            unsigned h = page_bucket(bf);
            d->flushed_page_next[idx] = d->flushed_page_head[h];
            d->flushed_page_head[h] = (uint32_t)(idx + 1);
            flushed_bloom_add(d, bf);
            d->flushed_live++;
        } else {
            continue;
        }
        if (bf < d->flushed_min_page)
            d->flushed_min_page = bf;
        if (bl > d->flushed_max_page)
            d->flushed_max_page = bl;
        if (bl > bf)
            d->flushed_has_cross_page = true;
        if (d->flushed_shared && !shared_ranges_contains(d->flushed_shared, pc, pc + 4ull * ng))
            d->flushed_shared = NULL;
    }
}

static void flushed_invalidate_page_locked(struct appine_dbt *d, uint64_t page,
                                           uint64_t min_end_page)
{
    if (!flushed_bloom_hit(d, page))
        return;
    for (uint32_t i = d->flushed_page_head[page_bucket(page)]; i;
         i = d->flushed_page_next[i - 1]) {
        uint64_t meta = d->flushed_items[i - 1].meta;
        if (meta & FLUSHED_FLAG_DEAD)
            continue;
        uint64_t pc = flushed_pc(meta);
        if ((pc >> APPINE_PAGE_SHIFT) != page)
            continue;
        if (min_end_page > page &&
            ((pc + 4ull * flushed_nguest(meta) - 1) >> APPINE_PAGE_SHIFT) < min_end_page)
            continue;
        d->flushed_items[i - 1].meta = meta | FLUSHED_FLAG_DEAD;
        d->flushed_live--;
    }
}

void dbt_flushed_invalidate_range_locked(struct appine_dbt *d, uint64_t first_page,
                                         uint64_t last_page)
{
    if (!flushed_may_overlap_pages(d, first_page, last_page))
        return;
    uint64_t span = last_page - first_page;
    if (span >= INVALIDATE_MAX_PAGES) {
        for (size_t i = 0; i < d->flushed_count; i++) {
            uint64_t meta = d->flushed_items[i].meta;
            if (meta & FLUSHED_FLAG_DEAD)
                continue;
            uint64_t pc = flushed_pc(meta);
            uint32_t ng = flushed_nguest(meta);
            uint64_t bf = pc >> APPINE_PAGE_SHIFT;
            uint64_t bl = (pc + 4ull * ng - 1) >> APPINE_PAGE_SHIFT;
            if (bl >= first_page && bf <= last_page) {
                d->flushed_items[i].meta = meta | FLUSHED_FLAG_DEAD;
                d->flushed_live--;
            }
        }
        return;
    }
    if (first_page > 0 && d->flushed_has_cross_page)
        flushed_invalidate_page_locked(d, first_page - 1, first_page);
    for (uint64_t off = 0; off <= span && d->flushed_live; off++)
        flushed_invalidate_page_locked(d, first_page + off, first_page + off);
}

void dbt_flushed_invalidate_pc_locked(struct appine_dbt *d, uint64_t pc)
{
    if (!d->flushed_live || !d->flushed_slots)
        return;
    uint32_t *slot = flushed_find_slot(d, pc);
    if (!*slot)
        return;
    struct flushed_block *fb = &d->flushed_items[*slot - 1];
    if (!(fb->meta & FLUSHED_FLAG_DEAD)) {
        fb->meta |= FLUSHED_FLAG_DEAD;
        d->flushed_live--;
    }
}

void dbt_flushed_retire_outside_locked(struct appine_dbt *d, const struct shared_ranges *ranges,
                                       const struct appine_dbt_source *s, size_t n)
{
    if (!d->flushed_live) {
        if (ranges && d->flushed_items)
            d->flushed_shared = ranges;
        return;
    }
    for (size_t i = 0; i < d->flushed_count; i++) {
        uint64_t meta = d->flushed_items[i].meta;
        if (meta & FLUSHED_FLAG_DEAD)
            continue;
        uint64_t pc = flushed_pc(meta);
        uint64_t end = pc + 4ull * flushed_nguest(meta);
        bool inside = false;
        if (ranges) {
            inside = shared_ranges_contains(ranges, pc, end);
        } else {
            for (size_t j = 0; j < n && !inside; j++)
                inside = pc >= s[j].start && end <= s[j].start + s[j].len;
        }
        if (!inside) {
            d->flushed_items[i].meta = meta | FLUSHED_FLAG_DEAD;
            d->flushed_live--;
        }
    }
    if (ranges)
        d->flushed_shared = ranges;
}

size_t appine_dbt_block_count(const struct appine_dbt *d)
{
    pthread_mutex_t *lock = (pthread_mutex_t *)&d->lock;
    pthread_mutex_lock(lock);
    size_t n = d->table_count - d->blocks_dead;
    if (UNLIKELY(d->flushed_live)) {
        for (size_t i = 0; i < d->flushed_count; i++) {
            uint64_t meta = d->flushed_items[i].meta;
            if (!(meta & FLUSHED_FLAG_DEAD) && !flushed_shadowed_by_live(d, flushed_pc(meta)))
                n++;
        }
    }
    pthread_mutex_unlock(lock);
    return n;
}

bool appine_dbt_has_blocks(const struct appine_dbt *d)
{
    pthread_mutex_t *lock = (pthread_mutex_t *)&d->lock;
    pthread_mutex_lock(lock);
    bool has = d->table_count > d->blocks_dead || d->flushed_live > 0;
    pthread_mutex_unlock(lock);
    return has;
}

static bool valid_source(const struct appine_dbt_source *s)
{
    return s && s->start && s->len && !((s->start | s->len) & PAGE_MASK) &&
           s->start < (UINT64_C(1) << 48) && s->len <= (UINT64_C(1) << 48) - s->start;
}

static bool contains(const struct appine_dbt_source *s, uint64_t pc, uint32_t n)
{
    return pc >= s->start && pc < s->start + s->len && 4ull * n <= s->start + s->len - pc;
}

static size_t words_bytes(const struct record *e)
{
    return 4u * (e->nguest + e->nhost + e->nrelocs + 4u * e->nlinks);
}

static const uint8_t *host_words(const struct record *e, const uint8_t *words)
{
    return words + 4 * e->nguest;
}

static const uint8_t *relocations(const struct record *e, const uint8_t *words)
{
    return host_words(e, words) + 4 * e->nhost;
}

static const uint8_t *record_links(const struct record *e, const uint8_t *words)
{
    return relocations(e, words) + 4 * e->nrelocs;
}

static bool valid_entry(const struct record *e, const uint8_t *words, size_t available,
                        const struct appine_dbt_source *s, const struct regs *r)
{
    if ((e->pc & 3) || !e->nguest || e->nguest > MAX_BLOCK_INSNS || !contains(s, e->pc, e->nguest) ||
        e->nhost < ENTRY_CHECK_WORDS + 1 || e->nhost > MAX_BLOCK_WORDS ||
        e->nrelocs > MAX_RELOCS || e->nlinks > MAX_LINKS || words_bytes(e) > available ||
        (e->flags & ~RECORD_FLAGS_MASK) ||
        (e->flags & (RECORD_FLAG_FAST_LOOP | RECORD_FLAG_TRACE_HEAD)) ==
            (RECORD_FLAG_FAST_LOOP | RECORD_FLAG_TRACE_HEAD) ||
        e->grouped > e->memory ||
        (uint64_t)e->copied + e->remapped + e->memory + e->fallback > e->nguest)
        return false;
    const uint8_t *host = host_words(e, words), *relocs = relocations(e, words);
    bool fp_entry =
        read32(host) == enc_ldr_w(r->t0, r->ctx, offsetof(struct appine_cpu, dbt_fp_loaded));
    unsigned body_off = fp_entry ? 2 * ENTRY_CHECK_WORDS : ENTRY_CHECK_WORDS;
    if (e->nhost < body_off + 1)
        return false;
    if (fp_entry) {
        uint32_t fp_br = read32(host + 4);
        int64_t fp_tgt = 1 + sext((fp_br >> 5) & 0x7ffff, 19);
        if (!dbt_insn_is_fp_entry_cbz(r, fp_br) || fp_tgt < body_off || fp_tgt >= e->nhost)
            return false;
    }
    unsigned kick_off = fp_entry ? ENTRY_CHECK_WORDS : 0;
    uint32_t kick = read32(host + 4 * (kick_off + 1));
    int64_t target = (int64_t)(kick_off + 1) + sext((kick >> 5) & 0x7ffff, 19);
    if (read32(host + 4 * kick_off) !=
            enc_ldr_x(r->t0, r->ctx, offsetof(struct appine_cpu, pending)) ||
        (kick & 0xff00001fu) != (0xb5000000u | r->t0) || target < body_off || target >= e->nhost)
        return false;
    if ((e->flags & RECORD_FLAG_ANY_RO) &&
        (e->nhost < body_off + 2 ||
         read32(host + 4 * body_off) !=
             enc_ldr_w(r->t0, r->ctx, offsetof(struct appine_cpu, nwatch))))
        return false;
    for (unsigned k = 0; k < e->nrelocs; k++) {
        uint32_t reloc = read32(relocs + 4 * k), to = reloc & 15, idx = reloc >> 4;
        if ((to > TO_EXIT_FULL && to != TO_LOAD_FP && to != TO_RET_MISS) ||
            idx < body_off || idx >= e->nhost || (read32(host + 4 * idx) >> 26) != 5)
            return false;
    }
    const uint8_t *link = record_links(e, words);
    for (unsigned k = 0; k < e->nlinks; k++, link += 16) {
        uint32_t stub = read32(link) & ~LINK_FLAGS, branch = read32(link + 4);
        uint64_t pc = read64(link + 8);
        if (stub < body_off || (uint64_t)stub + 1 > e->nhost ||
            read32(host + 4 * stub) != enc_b(0) || (pc & 3) || (pc >> 48))
            return false;
        if (branch != NO_BRANCH) {
            if (branch < body_off || branch >= stub || stub - branch >= LINK_NO_PROF_DELTA)
                return false;
            uint32_t insn = read32(host + 4 * branch);
            if ((insn & 0x7e000000) != 0x36000000 && (insn & 0x7e000000) != 0x34000000 &&
                (insn & 0xff000010) != 0x54000000)
                return false;
        }
    }
    return true;
}

static size_t template_size(const struct record *e)
{
    return (sizeof(struct template) + words_bytes(e) + 7) & ~(size_t)7;
}

static bool source_union(const struct appine_dbt_source *a, const struct appine_dbt_source *b,
                         struct appine_dbt_source *out)
{
    if (!valid_source(a) || !valid_source(b) || !dbt_source_same_file_base(a, b))
        return false;
    uint64_t a_end = a->start + a->len;
    uint64_t b_end = b->start + b->len;
    uint64_t start = a->start < b->start ? a->start : b->start;
    uint64_t end = a_end > b_end ? a_end : b_end;
    uint64_t offset = a->start <= b->start ? a->id[2] : b->id[2];
    *out = *a;
    out->start = start;
    out->len = end - start;
    out->id[2] = offset;
    return valid_source(out);
}

static bool validate_header(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                            enum appine_dbt_regs regs, struct disk_header *h)
{
    if (!buf || len < sizeof(*h) || len > APPINE_DBT_DISK_MAX_BYTES || !valid_regs(regs) ||
        !valid_source(s))
        return false;
    memcpy(h, buf, sizeof(*h));
    uint64_t fp[4];
    appine_dbt_cache_fingerprint(regs, fp);
    return !memcmp(h->magic, "APPDBTC1", 8) && h->version == DISK_VERSION &&
           h->header_size == sizeof(*h) && h->regs == (unsigned)regs && h->reserved == 0 &&
           valid_source(&h->source) && dbt_source_same_file_base(&h->source, s) &&
           dbt_ro_flags_valid(h->flags, &h->source) && dbt_relro_dep_valid(&h->relro) &&
           !memcmp(h->fp, fp, sizeof(fp)) && h->entries <= KEEP_MAX_BLOCKS &&
           h->payload == len - sizeof(*h);
}

static bool validate(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                     enum appine_dbt_regs regs, struct disk_header *h, size_t *template_bytes)
{
    if (template_bytes)
        *template_bytes = 0;
    if (!validate_header(buf, len, s, regs, h))
        return false;
    struct xxh64_stream xxh;
    xxh64_init(&xxh, buf, len);
    size_t pos = sizeof(*h);
    size_t tbytes = 0;
    const struct regs *r = &dbt_reg_sets[regs];
    bool any_ro_folded = false;
    bool any_relro_folded = false;
    for (unsigned i = 0; i < h->entries; i++) {
        struct record e;
        if (len - pos < sizeof(e))
            return false;
        memcpy(&e, buf + pos, sizeof(e));
        pos += sizeof(e);
        if (!valid_entry(&e, buf + pos, len - pos, &h->source, r))
            return false;
        if (e.flags & RECORD_FLAG_RO_FOLDED)
            any_ro_folded = true;
        if (e.flags & RECORD_FLAG_RELRO_FOLDED)
            any_relro_folded = true;
        pos += words_bytes(&e);
        if (template_bytes)
            tbytes += template_size(&e);
        if (pos >= xxh.hashed + (64u << 10))
            xxh64_advance(&xxh, buf, pos);
    }
    if (pos != len || any_ro_folded != (h->flags != 0) ||
        any_relro_folded != (h->relro.len != 0) || xxh64_finish(&xxh, buf, len) != h->checksum)
        return false;
    if (template_bytes)
        *template_bytes = tbytes;
    return true;
}

/* All consumers walk immutable, fully validated records. */
enum {
    ITEM_ORIGIN_NONE = 0,
    ITEM_ORIGIN_A = 1,    /* base / first image */
    ITEM_ORIGIN_B = 2,    /* new / second image */
    ITEM_ORIGIN_BOTH = 3, /* startup-tagged in both inputs */
};

struct item {
    struct record e;
    const uint8_t *words;
    uint32_t *code;
    uint32_t *tramp; /* prewarm-only deduplicated profiling trampoline for this target block */
    uint32_t ro_flags;
    struct relro_dep relro;
    uint8_t origin; /* ITEM_ORIGIN_* merge-priority classification */
    bool fp_entry;  /* cached dbt_code_has_fp_entry(d, code) recorded during stage() */
};

static const uint8_t *next_item(const uint8_t *p, struct item *item)
{
    memcpy(&item->e, p, sizeof(item->e));
    item->words = p + sizeof(item->e);
    return item->words + words_bytes(&item->e);
}

/* Plan arena reservation under dbt_template_lock_all(). Returns 0 when every entry is already
 * resident and marked from_disk; otherwise returns the bytes to reserve and sets *dedup_existing
 * when only missing entries need copying. */
static size_t import_plan_reserve(const uint8_t *records, unsigned entries, const struct regs *r,
                                  uint64_t ro_key, uint32_t img_ro_flags,
                                  const struct relro_dep *img_relro, size_t total,
                                  bool *dedup_existing)
{
    *dedup_existing = false;
    if (!dbt_templates_used())
        return total;
    /* Probe a small prefix before paying for a full dedup scan: fresh startups have unrelated
     * early-library templates in the arena but none from this image yet. */
    struct item item;
    unsigned probe = entries < 8 ? entries : 8;
    const uint8_t *p = records;
    bool hit = false;
    for (unsigned i = 0; i < probe; i++) {
        p = next_item(p, &item);
        bool fl = (item.e.flags & RECORD_FLAG_FAST_LOOP) != 0;
        uint32_t rflags = (item.e.flags & RECORD_FLAG_RO_FOLDED) ? img_ro_flags : 0;
        struct relro_dep relro =
            (item.e.flags & RECORD_FLAG_RELRO_FOLDED) ? *img_relro : (struct relro_dep){0};
        uint64_t rkey = (rflags || relro.len) ? ro_key : 0;
        if (dbt_template_has_exact(item.e.pc, item.words, item.e.nguest, r, fl, rkey, rflags,
                                   &relro)) {
            hit = true;
            break;
        }
    }
    if (!hit)
        return total;
    size_t missing = 0;
    p = records;
    for (unsigned i = 0; i < entries; i++) {
        p = next_item(p, &item);
        bool fl = (item.e.flags & RECORD_FLAG_FAST_LOOP) != 0;
        uint32_t rflags = (item.e.flags & RECORD_FLAG_RO_FOLDED) ? img_ro_flags : 0;
        struct relro_dep relro =
            (item.e.flags & RECORD_FLAG_RELRO_FOLDED) ? *img_relro : (struct relro_dep){0};
        uint64_t rkey = (rflags || relro.len) ? ro_key : 0;
        if (!dbt_template_mark_from_disk(item.e.pc, item.words, item.e.nguest, r, fl, rkey, rflags,
                                         &relro))
            missing += template_size(&item.e);
    }
    if (!missing)
        return 0;
    if (dbt_disk_templates_fit(missing)) {
        *dedup_existing = true;
        return missing;
    }
    return total;
}

int appine_dbt_import_templates(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                                enum appine_dbt_regs regs, size_t *out)
{
    struct disk_header h;
    size_t total = 0;
    if (!out)
        return APPINE_EINVAL;
    *out = 0;
    if (!validate(buf, len, s, regs, &h, &total))
        return APPINE_EINVAL;
    if (!h.entries)
        return APPINE_OK;
    const struct regs *r = &dbt_reg_sets[regs];
    const uint64_t ro_key = dbt_source_id_hash(s);
    const uint8_t *records = buf + sizeof(h);
    dbt_template_lock_all();
    bool dedup_existing = false;
    size_t reserve = import_plan_reserve(records, h.entries, r, ro_key, h.flags, &h.relro, total,
                                         &dedup_existing);
    if (!reserve) {
        dbt_template_unlock_all();
        *out = h.entries;
        return APPINE_OK;
    }
    uint8_t *arena = dbt_disk_reserve_templates(reserve);
    if (!arena) {
        dbt_template_unlock_all();
        return APPINE_ENOMEM;
    }
    struct item item;
    const uint8_t *p = records;
    for (unsigned i = 0; i < h.entries; i++) {
        p = next_item(p, &item);
        const struct record *e = &item.e;
        bool fl = (e->flags & RECORD_FLAG_FAST_LOOP) != 0;
        uint32_t rflags = (e->flags & RECORD_FLAG_RO_FOLDED) ? h.flags : 0;
        struct relro_dep relro =
            (e->flags & RECORD_FLAG_RELRO_FOLDED) ? h.relro : (struct relro_dep){0};
        uint64_t rkey = (rflags || relro.len) ? ro_key : 0;
        if (dedup_existing &&
            dbt_template_mark_from_disk(e->pc, item.words, e->nguest, r, fl, rkey, rflags, &relro))
            continue;
        struct template *t = (void *)arena;
        *t = (struct template){
            .pc = e->pc, .r = r, .ro_key = rkey, .ro_flags = rflags, .relro = relro,
            .shared = true, .from_disk = true,
            .nguest = (uint16_t)e->nguest, .nhost = (uint16_t)e->nhost,
            .nrelocs = (uint16_t)e->nrelocs, .nlinks = (uint16_t)e->nlinks,
            .copied = (uint16_t)e->copied, .remapped = (uint16_t)e->remapped,
            .memory = (uint16_t)e->memory, .fallback = (uint16_t)e->fallback,
            .grouped = (uint16_t)e->grouped,
            .fast_loops = fl ? 1u : 0u,
        };
        memcpy(t->words, item.words, words_bytes(&item.e));
        dbt_publish_template(t);
        arena += template_size(&item.e);
    }
    dbt_template_unlock_all();
    *out = h.entries;
    return APPINE_OK;
}

int appine_dbt_import_mapped_templates(const uint8_t *buf, size_t len, size_t map_len,
                                       bool owns_mmap, const struct appine_dbt_source *s,
                                       enum appine_dbt_regs regs, uint64_t expected_gen,
                                       size_t *out, uint64_t *out_gen)
{
    if (!out)
        return APPINE_EINVAL;
    *out = 0;
    if (out_gen)
        *out_gen = appine_dbt_template_generation();
    if (owns_mmap && map_len < len)
        return APPINE_EINVAL;
    struct disk_header h;
    if (!validate_header(buf, len, s, regs, &h))
        return APPINE_EINVAL;
    if (!h.entries) {
        if (len != sizeof(h) || h.flags != 0 || h.relro.len != 0 ||
            checksum(buf, len) != h.checksum)
            return APPINE_EINVAL;
        return APPINE_OK;
    }
    unsigned slot_bits = 4;
    while (((size_t)1 << slot_bits) < (size_t)h.entries * 2)
        slot_bits++;
    size_t nslots = (size_t)1 << slot_bits;
    size_t slot_mask = nslots - 1;
    unsigned slot_shift = 64 - slot_bits;
    size_t slots_bytes = nslots * sizeof(uint32_t);
    uint32_t *slots = dbt_zalloc(slots_bytes);
    if (!slots)
        return APPINE_ENOMEM;

    const struct regs *r = &dbt_reg_sets[regs];
    struct xxh64_stream xxh;
    xxh64_init(&xxh, buf, len);
    bool has_trace_hints = false;
    bool any_ro_folded = false;
    bool any_relro_folded = false;
    unsigned startup_entries = 0;
    uint64_t trace_hint_bloom[MAPPED_HINT_BLOOM_WORDS] = {0};
    size_t pos = sizeof(h);
    for (unsigned i = 0; i < h.entries; i++) {
        size_t rec_off = pos;
        struct record e;
        if (len - pos < sizeof(e)) {
            dbt_zfree(slots, slots_bytes);
            return APPINE_EINVAL;
        }
        memcpy(&e, buf + pos, sizeof(e));
        pos += sizeof(e);
        if (!valid_entry(&e, buf + pos, len - pos, &h.source, r)) {
            dbt_zfree(slots, slots_bytes);
            return APPINE_EINVAL;
        }
        pos += words_bytes(&e);
        if ((rec_off & 3u) != 0 || (rec_off >> 2) > MAPPED_SLOT_OFF_MASK) {
            dbt_zfree(slots, slots_bytes);
            return APPINE_EINVAL;
        }
        if (e.flags & RECORD_FLAG_RO_FOLDED)
            any_ro_folded = true;
        if (e.flags & RECORD_FLAG_RELRO_FOLDED)
            any_relro_folded = true;
        if (e.flags & RECORD_FLAG_STARTUP)
            startup_entries++;
        if (e.flags & RECORD_FLAG_TRACE_HEAD) {
            has_trace_hints = true;
            dbt_mapped_hint_add(trace_hint_bloom, e.pc);
        }
        uint64_t h = dbt_mapped_pc_hash(e.pc);
        size_t slot = dbt_mapped_slot_index(h, slot_shift);
        uint32_t tag = dbt_mapped_slot_tag(h);
        uint32_t entry;
        while ((entry = slots[slot]) != 0) {
            if (dbt_mapped_slot_has_tag(entry, tag) &&
                read64(buf + dbt_mapped_slot_off(entry)) == e.pc)
                break;
            slot = (slot + 1) & slot_mask;
        }
        if (!slots[slot])
            slots[slot] = dbt_mapped_slot_pack(rec_off, tag);
        if (pos >= xxh.hashed + (64u << 10))
            xxh64_advance(&xxh, buf, pos);
    }
    if (pos != len || any_ro_folded != (h.flags != 0) ||
        any_relro_folded != (h.relro.len != 0) || xxh64_finish(&xxh, buf, len) != h.checksum) {
        dbt_zfree(slots, slots_bytes);
        return APPINE_EINVAL;
    }
    struct mapped_template_image *img = calloc(1, sizeof(*img));
    if (!img) {
        dbt_zfree(slots, slots_bytes);
        return APPINE_ENOMEM;
    }
    atomic_init(&img->refs, 1u);
    img->base = buf;
    img->len = len;
    img->map_len = map_len;
    img->owns_mmap = owns_mmap;
    img->has_trace_hints = has_trace_hints;
    img->source = h.source;
    img->r = r;
    img->slots = slots;
    img->slot_mask = slot_mask;
    img->slots_bytes = slots_bytes;
    img->slot_shift = slot_shift;
    img->entries = h.entries;
    img->startup_entries = startup_entries;
    img->ro_flags = h.flags;
    img->relro = h.relro;
    img->source_start = h.source.start;
    img->source_end = h.source.start + h.source.len;
    memcpy(img->trace_hint_bloom, trace_hint_bloom, sizeof(img->trace_hint_bloom));
    int rc = dbt_template_publish_mapped(img, expected_gen, out_gen);
    if (rc != APPINE_OK) {
        dbt_zfree(slots, slots_bytes);
        free(img);
        return rc;
    }
    *out = h.entries;
    return APPINE_OK;
}

/* Open-addressed PC index into a dense list. Packs 43-bit `(pc - pc_base) >> 2` tag with a
 * 21-bit 1-based item index so lookups never touch `b->items`, out-of-image links reject without
 * probing `b->slots`, and tail-trimming (`b->n--`) stays valid without rebuilding `b->slots`. */
#define BATCH_SLOT_IDX_BITS 21u
#define BATCH_SLOT_IDX_MASK ((UINT64_C(1) << BATCH_SLOT_IDX_BITS) - 1u)
#define BATCH_SLOT_TAG_MASK ((UINT64_C(1) << (64u - BATCH_SLOT_IDX_BITS)) - 1u)
_Static_assert(KEEP_MAX_BLOCKS <= BATCH_SLOT_IDX_MASK, "batch slot idx fits KEEP_MAX_BLOCKS");

struct batch {
    struct item *items;
    uint64_t *slots;
    uint64_t pc_base;
    size_t n, capacity, mask;
};

static bool batch_new(struct batch *b, size_t capacity, uint64_t pc_base, uint64_t src_len)
{
    if (src_len > (BATCH_SLOT_TAG_MASK << 2))
        return false;
    size_t slots = 2;
    while (slots < capacity * 2)
        slots *= 2;
    b->pc_base = pc_base;
    b->capacity = capacity;
    b->mask = slots - 1;
    b->items = dbt_zalloc(capacity * sizeof(*b->items));
    b->slots = dbt_zalloc(slots * sizeof(*b->slots));
    return b->items && b->slots;
}

static void batch_free(struct batch *b)
{
    dbt_zfree(b->items, b->capacity * sizeof(*b->items));
    dbt_zfree(b->slots, (b->mask + 1) * sizeof(*b->slots));
}

static inline uint64_t batch_slot_tag(const struct batch *b, uint64_t pc)
{
    return ((pc - b->pc_base) >> 2) << BATCH_SLOT_IDX_BITS;
}

static inline uint32_t batch_slot_idx(uint64_t ent)
{
    return (uint32_t)(ent & BATCH_SLOT_IDX_MASK);
}

static inline size_t batch_hash(const struct batch *b, uint64_t pc)
{
    uint64_t h = (pc >> 2) * PRIME1;
    return (size_t)((h ^ (h >> 32)) & b->mask);
}

static inline uint64_t *batch_slot(const struct batch *b, uint64_t pc)
{
    uint64_t want_tag = batch_slot_tag(b, pc);
    size_t i = batch_hash(b, pc);
    while (b->slots[i] && (b->slots[i] & ~BATCH_SLOT_IDX_MASK) != want_tag)
        i = (i + 1) & b->mask;
    return &b->slots[i];
}

static inline uint32_t batch_find_active(const struct batch *b, uint64_t pc)
{
    if (UNLIKELY((pc & 3u) != 0 || pc < b->pc_base))
        return 0;
    uint64_t delta = (pc - b->pc_base) >> 2;
    if (UNLIKELY(delta > BATCH_SLOT_TAG_MASK))
        return 0;
    uint64_t want_tag = delta << BATCH_SLOT_IDX_BITS;
    size_t i = batch_hash(b, pc);
    for (;;) {
        uint64_t ent = b->slots[i];
        if (!ent)
            return 0;
        if ((ent & ~BATCH_SLOT_IDX_MASK) == want_tag) {
            uint32_t idx = batch_slot_idx(ent);
            return idx <= b->n ? idx : 0;
        }
        i = (i + 1) & b->mask;
    }
}

struct image_size {
    size_t entries, bytes, host_bytes;
    uint32_t ro_flags;
    struct relro_dep relro;
};

static size_t record_size(const struct record *e)
{
    return sizeof(*e) + words_bytes(e);
}

/* Leave 4 MiB of code-cache headroom during prewarming so the first runtime blocks do not
 * immediately trigger a full flush. Large multi-process `.dbt` images (> 16 MiB) are template-
 * imported on demand rather than eagerly prewarmed, so export/merge are bounded by
 * APPINE_DBT_DISK_MAX_BYTES and KEEP_MAX_BLOCKS rather than a single-space host-byte cap. */
#define PREWARM_HEADROOM_WORDS ((size_t)(4u << 20) / 4)

static bool item_fits(const struct batch *b, uint32_t idx, const struct record *e,
                      const struct image_size *size)
{
    return (idx || b->n < b->capacity) &&
           record_size(e) <= APPINE_DBT_DISK_MAX_BYTES - size->bytes;
}

static void select_item(struct batch *b, uint64_t *slot, const struct item *item,
                        struct image_size *size)
{
    uint32_t idx = batch_slot_idx(*slot);
    if (!idx) {
        idx = (uint32_t)++b->n;
        *slot = batch_slot_tag(b, item->e.pc) | idx;
    }
    b->items[idx - 1] = *item;
    size->entries++;
    size->bytes += record_size(&item->e);
    size->host_bytes += 4 * item->e.nhost;
}

static inline void merge_startup_origin(struct item *dst, uint8_t origin, size_t *startup_count)
{
    if (startup_count)
        (*startup_count)++;
    if (dst->e.flags & RECORD_FLAG_STARTUP) {
        dst->origin = ITEM_ORIGIN_BOTH;
    } else {
        dst->e.flags |= RECORD_FLAG_STARTUP;
        dst->origin = origin;
    }
}

static inline void drop_selected_item(struct item *prior_item, struct image_size *size)
{
    size->bytes -= record_size(&prior_item->e);
    size->host_bytes -= 4 * (size_t)prior_item->e.nhost;
    prior_item->words = NULL;
    size->entries--;
}

static inline void try_select_exported_item(struct batch *b, uint64_t *slot,
                                            const struct item *item,
                                            const struct appine_dbt_source *s, const struct regs *r,
                                            bool is_startup, size_t *startup_count,
                                            struct image_size *size)
{
    uint32_t merged = size->ro_flags;
    struct relro_dep merged_relro = size->relro;
    if (item_fits(b, batch_slot_idx(*slot), &item->e, size) &&
        (!(item->e.flags & RECORD_FLAG_RO_FOLDED) ||
         (item->ro_flags && dbt_ro_flags_valid(item->ro_flags, s) &&
          dbt_ro_flags_merge(&merged, item->ro_flags))) &&
        (!(item->e.flags & RECORD_FLAG_RELRO_FOLDED) ||
         (item->relro.len && dbt_relro_dep_valid(&item->relro) &&
          dbt_relro_dep_merge(&merged_relro, &item->relro))) &&
        valid_entry(&item->e, item->words, words_bytes(&item->e), s, r)) {
        size->ro_flags = merged;
        size->relro = merged_relro;
        if (is_startup && startup_count)
            (*startup_count)++;
        select_item(b, slot, item, size);
    }
}

/* Earlier images win on duplicate PCs. Each input has already passed validate(). */
static void select_image(struct batch *b, const uint8_t *records, unsigned entries,
                         uint32_t img_ro_flags, const struct relro_dep *img_relro,
                         bool allow_relro, uint8_t origin, size_t *startup_count,
                         struct image_size *size)
{
    for (unsigned i = 0; i < entries; i++) {
        struct item item = {0};
        records = next_item(records, &item);
        if ((item.e.flags & RECORD_FLAG_RELRO_FOLDED) && !allow_relro)
            continue;
        item.ro_flags = (item.e.flags & RECORD_FLAG_RO_FOLDED) ? img_ro_flags : 0;
        item.relro =
            (item.e.flags & RECORD_FLAG_RELRO_FOLDED) ? *img_relro : (struct relro_dep){0};
        item.origin = origin;
        uint64_t *slot = batch_slot(b, item.e.pc);
        uint32_t idx = batch_slot_idx(*slot);
        if (idx) {
            struct item *existing = &b->items[idx - 1];
            uint32_t want = item.e.flags & (RECORD_FLAG_TRACE_HEAD | RECORD_FLAG_STARTUP);
            if (want && existing->e.nguest == item.e.nguest &&
                !memcmp(existing->words, item.words, 4 * (size_t)item.e.nguest)) {
                if ((item.e.flags & RECORD_FLAG_TRACE_HEAD) &&
                    !(existing->e.flags & RECORD_FLAG_FAST_LOOP))
                    existing->e.flags |= RECORD_FLAG_TRACE_HEAD;
                if (item.e.flags & RECORD_FLAG_STARTUP)
                    merge_startup_origin(existing, origin, startup_count);
            }
        } else if (item_fits(b, idx, &item.e, size)) {
            uint32_t merged = size->ro_flags;
            struct relro_dep merged_relro = size->relro;
            if (!dbt_ro_flags_merge(&merged, item.ro_flags) ||
                !dbt_relro_dep_merge(&merged_relro, &item.relro))
                continue;
            size->ro_flags = merged;
            size->relro = merged_relro;
            if ((item.e.flags & RECORD_FLAG_STARTUP) && startup_count)
                (*startup_count)++;
            select_item(b, slot, &item, size);
        }
    }
}

static uint8_t *write_item_record(uint8_t *p, const struct item *item)
{
    memcpy(p, &item->e, sizeof(item->e));
    memcpy(p + sizeof(item->e), item->words, words_bytes(&item->e));
    return p + record_size(&item->e);
}

/* Copy while the selected words are still borrowed. The owned buffer can be checksummed
 * after releasing the template locks. Orders records in 4 deterministic tiers so background
 * prewarmers read common multi-process startup blocks first, followed by `primary_origin`'s
 * startup set, then secondary startup blocks, then non-startup blocks. */
static int write_image(const struct batch *b, const struct image_size *size,
                       const struct appine_dbt_source *s, enum appine_dbt_regs regs,
                       uint8_t primary_origin, uint8_t **out, size_t *len)
{
    uint32_t out_flags = 0;
    struct relro_dep out_relro = {0};
    for (size_t i = 0; i < b->n; i++) {
        const struct item *item = &b->items[i];
        if (!item->words)
            continue;
        if ((item->e.flags & RECORD_FLAG_RO_FOLDED) &&
            !dbt_ro_flags_merge(&out_flags, item->ro_flags))
            return APPINE_EINVAL;
        if ((item->e.flags & RECORD_FLAG_RELRO_FOLDED) &&
            (!item->relro.len || !dbt_relro_dep_merge(&out_relro, &item->relro)))
            return APPINE_EINVAL;
    }
    if (!dbt_ro_flags_valid(out_flags, s) || !dbt_relro_dep_valid(&out_relro))
        return APPINE_EINVAL;
    uint8_t *buf = disk_buf_alloc(size->bytes, NULL);
    if (!buf)
        return APPINE_ENOMEM;
    struct disk_header h = {.magic = "APPDBTC1", .version = DISK_VERSION, .header_size = sizeof(h),
                            .regs = regs, .flags = out_flags, .source = *s, .relro = out_relro,
                            .entries = (uint32_t)size->entries,
                            .payload = (uint32_t)(size->bytes - sizeof(h))};
    appine_dbt_cache_fingerprint(regs, h.fp);
    memcpy(buf, &h, sizeof(h));
    uint8_t *p = buf + sizeof(h);
    for (unsigned tier = 0; tier < 4; tier++) {
        for (size_t i = 0; i < b->n; i++) {
            const struct item *item = &b->items[i];
            if (!item->words)
                continue;
            unsigned item_tier = !(item->e.flags & RECORD_FLAG_STARTUP) ? 3u
                                 : item->origin == ITEM_ORIGIN_BOTH     ? 0u
                                 : item->origin == primary_origin       ? 1u
                                                                        : 2u;
            if (item_tier == tier)
                p = write_item_record(p, item);
        }
    }
    *out = buf;
    *len = size->bytes;
    return APPINE_OK;
}

static void finish_checksum(uint8_t *buf, size_t len)
{
    uint64_t sum = checksum(buf, len);
    memcpy(buf + offsetof(struct disk_header, checksum), &sum, sizeof(sum));
}

static uint32_t exportable_nguest(const struct appine_dbt *d, const struct block *b)
{
    if (!b->code || b->tag)
        return 0;
    if (!b->trace)
        return b->nguest;
    if (b->parked || !d->traces || b->first >= TRACE_MAX)
        return 0;
    const struct trace_meta *m = &d->traces[b->first];
    return m->block == b ? m->plain_nguest : 0;
}

static bool shared_in_source(const struct appine_dbt *d, const struct block *b,
                             const struct appine_dbt_source *s)
{
    uint32_t ng = exportable_nguest(d, b);
    return ng && contains(s, b->pc, ng);
}

static bool live_in_source(const struct appine_dbt *d, const struct block *b,
                           const struct appine_dbt_source *s)
{
    return !b->parked && shared_in_source(d, b, s);
}

static size_t source_live(const struct appine_dbt *d, const struct appine_dbt_source *s,
                          bool only_new)
{
    size_t n = 0;
    for (size_t i = 0; i < d->table_count; i++) {
        const struct block *b = &d->blocks[i];
        if (live_in_source(d, b, s) && (!only_new || !b->from_disk))
            n++;
    }
    if (UNLIKELY(d->flushed_live)) {
        for (size_t i = 0; i < d->flushed_count; i++) {
            uint64_t meta = d->flushed_items[i].meta;
            if (meta & FLUSHED_FLAG_DEAD)
                continue;
            if (only_new && (meta & FLUSHED_FLAG_FROM_DISK))
                continue;
            uint64_t pc = flushed_pc(meta);
            if (contains(s, pc, flushed_nguest(meta)) && !flushed_shadowed_by_live(d, pc))
                n++;
        }
    }
    return n;
}

size_t appine_dbt_source_block_count(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    if (!d || !valid_source(s))
        return 0;
    pthread_mutex_lock(&d->lock);
    size_t count = source_live(d, s, false);
    pthread_mutex_unlock(&d->lock);
    return count;
}

static size_t find_sorted_source(const struct appine_dbt_source *sources, size_t n, uint64_t pc)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (sources[mid].start + sources[mid].len <= pc)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static void count_source_entry(const struct appine_dbt_source *sources, size_t *total_counts,
                               size_t *new_counts, size_t n, bool sorted_disjoint, size_t *last,
                               uint64_t pc, uint32_t ng, bool from_disk)
{
    if (sorted_disjoint) {
        if (*last < n && contains(&sources[*last], pc, ng)) {
            total_counts[*last]++;
            if (new_counts && !from_disk)
                new_counts[*last]++;
            return;
        }
        size_t k = find_sorted_source(sources, n, pc);
        if (k < n && contains(&sources[k], pc, ng)) {
            total_counts[k]++;
            if (new_counts && !from_disk)
                new_counts[k]++;
            *last = k;
        }
    } else {
        for (size_t k = 0; k < n; k++) {
            if (valid_source(&sources[k]) && contains(&sources[k], pc, ng)) {
                total_counts[k]++;
                if (new_counts && !from_disk)
                    new_counts[k]++;
            }
        }
    }
}

void appine_dbt_source_persist_counts(struct appine_dbt *d,
                                      const struct appine_dbt_source *sources,
                                      size_t *total_counts, size_t *new_counts, size_t count)
{
    if (total_counts && count)
        memset(total_counts, 0, count * sizeof(*total_counts));
    if (new_counts && count)
        memset(new_counts, 0, count * sizeof(*new_counts));
    if (!d || !sources || !total_counts || !count)
        return;
    bool sorted_disjoint = true;
    for (size_t k = 0; k < count; k++) {
        if (!valid_source(&sources[k]) ||
            (k > 0 && sources[k - 1].start + sources[k - 1].len > sources[k].start)) {
            sorted_disjoint = false;
            break;
        }
    }
    pthread_mutex_lock(&d->lock);
    size_t last = count;
    for (size_t i = 0; i < d->table_count; i++) {
        const struct block *b = &d->blocks[i];
        if (b->parked)
            continue;
        uint32_t ng = exportable_nguest(d, b);
        if (!ng)
            continue;
        count_source_entry(sources, total_counts, new_counts, count, sorted_disjoint, &last, b->pc,
                           ng, b->from_disk != 0);
    }
    if (UNLIKELY(d->flushed_live)) {
        for (size_t i = 0; i < d->flushed_count; i++) {
            uint64_t meta = d->flushed_items[i].meta;
            if (meta & FLUSHED_FLAG_DEAD)
                continue;
            uint64_t pc = flushed_pc(meta);
            if (flushed_shadowed_by_live(d, pc))
                continue;
            count_source_entry(sources, total_counts, new_counts, count, sorted_disjoint, &last, pc,
                               flushed_nguest(meta), (meta & FLUSHED_FLAG_FROM_DISK) != 0);
        }
    }
    pthread_mutex_unlock(&d->lock);
}

void appine_dbt_source_block_counts(struct appine_dbt *d, const struct appine_dbt_source *sources,
                                    size_t *counts, size_t n)
{
    appine_dbt_source_persist_counts(d, sources, counts, NULL, n);
}

size_t appine_dbt_mark_source_from_disk(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    if (!d || !valid_source(s))
        return 0;
    struct mapped_template_image *m = dbt_mapped_retain(s, d->r);
    if (!m)
        return 0;
    size_t marked = 0;
    pthread_mutex_lock(&d->lock);
    if (UNLIKELY(d->flushed_live)) {
        for (size_t i = 0; i < d->flushed_count; i++) {
            struct flushed_block *fb = &d->flushed_items[i];
            uint64_t meta = fb->meta;
            if (meta & (FLUSHED_FLAG_DEAD | FLUSHED_FLAG_FROM_DISK))
                continue;
            uint64_t pc = flushed_pc(meta);
            uint32_t ng = flushed_nguest(meta);
            if (!contains(s, pc, ng))
                continue;
            struct record rec;
            const uint8_t *words = NULL;
            bool want_fl = (meta & FLUSHED_FLAG_FAST_LOOP) != 0;
            if (dbt_mapped_lookup_record(m, pc, &rec, &words) && rec.nguest == ng &&
                ((rec.flags & RECORD_FLAG_FAST_LOOP) != 0) == want_fl &&
                dbt_words_hash(words, ng) == fb->words_hash) {
                fb->meta = meta | FLUSHED_FLAG_FROM_DISK;
                marked++;
            }
        }
    }
    for (size_t i = 0; i < d->table_count; i++) {
        struct block *block = &d->blocks[i];
        if (block->from_disk || !live_in_source(d, block, s))
            continue;
        struct record rec;
        const uint8_t *words = NULL;
        if (!dbt_mapped_lookup_record(m, block->pc, &rec, &words))
            continue;
        if (block->trace) {
            const struct trace_meta *tm = &d->traces[block->first];
            if (rec.nguest == tm->plain_nguest &&
                dbt_words_hash(words, rec.nguest) == tm->plain_hash && tm->nsegs &&
                tm->segs[0].nguest) {
                uint32_t cmp = rec.nguest < tm->segs[0].nguest ? rec.nguest : tm->segs[0].nguest;
                if (memcmp(words, d->words + block->words + tm->segs[0].word_off,
                           4 * (size_t)cmp) == 0) {
                    block->from_disk = 1;
                    marked++;
                }
            }
        } else if (rec.nguest == block->nguest &&
                   memcmp(words, d->words + block->words, 4 * (size_t)block->nguest) == 0) {
            block->from_disk = 1;
            marked++;
        }
    }
    pthread_mutex_unlock(&d->lock);
    dbt_mapped_release(m);
    return marked;
}

#define HAS_BLOCKS_BUCKET_MAX_PAGES 256

static bool flushed_has_source_blocks_locked(const struct appine_dbt *d,
                                             const struct appine_dbt_source *s, uint64_t first,
                                             uint64_t pages)
{
    if (!flushed_may_overlap_pages(d, first, first + pages - 1))
        return false;
    if (pages <= HAS_BLOCKS_BUCKET_MAX_PAGES) {
        for (uint64_t p = first; p < first + pages; p++) {
            if (!flushed_bloom_hit(d, p))
                continue;
            for (uint32_t j = d->flushed_page_head[page_bucket(p)]; j;
                 j = d->flushed_page_next[j - 1]) {
                uint64_t meta = d->flushed_items[j - 1].meta;
                if (!(meta & FLUSHED_FLAG_DEAD) &&
                    contains(s, flushed_pc(meta), flushed_nguest(meta)))
                    return true;
            }
        }
        return false;
    }
    for (size_t i = 0; i < d->flushed_count; i++) {
        uint64_t meta = d->flushed_items[i].meta;
        if (!(meta & FLUSHED_FLAG_DEAD) && contains(s, flushed_pc(meta), flushed_nguest(meta)))
            return true;
    }
    return false;
}

bool appine_dbt_source_has_blocks(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    if (!d || !valid_source(s))
        return false;
    pthread_mutex_lock(&d->lock);
    bool found = false;
    uint64_t first = s->start >> APPINE_PAGE_SHIFT;
    uint64_t pages = s->len >> APPINE_PAGE_SHIFT;
    if (pages <= HAS_BLOCKS_BUCKET_MAX_PAGES) {
        for (uint64_t p = first; p < first + pages && !found; p++) {
            for (uint32_t j = d->page_head[page_bucket(p)]; j; j = d->blocks[j - 1].next) {
                if (shared_in_source(d, &d->blocks[j - 1], s)) {
                    found = true;
                    break;
                }
            }
        }
    } else {
        for (size_t i = 0; i < d->table_count; i++) {
            if (shared_in_source(d, &d->blocks[i], s)) {
                found = true;
                break;
            }
        }
    }
    if (!found && UNLIKELY(d->flushed_live))
        found = flushed_has_source_blocks_locked(d, s, first, pages);
    pthread_mutex_unlock(&d->lock);
    return found;
}

#define MAX_RECORD_BYTES \
    (sizeof(struct record) + 4u * (MAX_BLOCK_INSNS + MAX_BLOCK_WORDS + MAX_RELOCS + 4u * MAX_LINKS))

#define DISK_BUF_GROW_STEP ((size_t)16 << 20)

static bool stream_ensure_cap(uint8_t **buf, size_t *cap, size_t cur_bytes)
{
    size_t want = cur_bytes + MAX_RECORD_BYTES;
    if (want > APPINE_DBT_DISK_MAX_BYTES)
        want = APPINE_DBT_DISK_MAX_BYTES;
    if (want <= *cap)
        return true;
    size_t next_cap = *cap ? *cap : (size_t)64 << 10;
    while (next_cap < want) {
        if (next_cap < DISK_BUF_GROW_STEP)
            next_cap *= 2;
        else
            next_cap += DISK_BUF_GROW_STEP;
    }
    if (next_cap > APPINE_DBT_DISK_MAX_BYTES)
        next_cap = APPINE_DBT_DISK_MAX_BYTES;
    return disk_buf_grow(buf, cap, next_cap);
}

static void stream_append_record(const struct appine_dbt *d, const struct appine_dbt_source *s,
                                 const struct record *rec, const uint8_t *words,
                                 uint32_t item_ro_flags, const struct relro_dep *item_relro,
                                 uint8_t *buf, struct image_size *size)
{
    size_t wb = words_bytes(rec);
    size_t rb = sizeof(*rec) + wb;
    uint32_t merged = size->ro_flags;
    struct relro_dep merged_relro = size->relro;
    if ((rec->flags & RECORD_FLAG_RO_FOLDED) &&
        (!item_ro_flags || !dbt_ro_flags_valid(item_ro_flags, s) ||
         !dbt_ro_flags_merge(&merged, item_ro_flags)))
        return;
    if ((rec->flags & RECORD_FLAG_RELRO_FOLDED) &&
        (!item_relro->len || !dbt_relro_dep_valid(item_relro) ||
         !dbt_relro_dep_merge(&merged_relro, item_relro)))
        return;
    if (rb <= APPINE_DBT_DISK_MAX_BYTES - size->bytes &&
        valid_entry(rec, words, wb, s, d->r)) {
        memcpy(buf + size->bytes, rec, sizeof(*rec));
        memcpy(buf + size->bytes + sizeof(*rec), words, wb);
        size->entries++;
        size->bytes += rb;
        size->host_bytes += 4 * (size_t)rec->nhost;
        size->ro_flags = merged;
        size->relro = merged_relro;
    }
}

/* Stream live tag-0 blocks (and blocks preserved across pure capacity flushes) directly into a
 * growable buffer when `!merge` (the common DbtDiskCache teardown path), locking only one template
 * shard at a time (order: d->lock -> single shard) and pre-reserving buffer capacity before locking
 * so no allocation occurs under any shard lock. */
static int export_source_stream(struct appine_dbt *d, const struct appine_dbt_source *s,
                                enum appine_dbt_regs regs, size_t min_blocks,
                                size_t min_host_bytes, bool only_new, uint8_t **out, size_t *len)
{
    if (dbt_templates_empty())
        return APPINE_OK;
    const uint64_t ro_key = dbt_source_id_hash(s);
    pthread_mutex_lock(&d->lock);
    size_t remaining = source_live(d, s, only_new);
    if (!remaining || remaining < min_blocks) {
        pthread_mutex_unlock(&d->lock);
        return APPINE_OK;
    }
    struct image_size size = {.bytes = sizeof(struct disk_header)};
    uint8_t *buf = NULL;
    size_t cap = 0;
    int rc = APPINE_OK;
    /* Export pre-flush chronological startup blocks before post-flush live blocks so large `.dbt`
     * images naturally place startup blocks at the front of the file. */
    if (UNLIKELY(d->flushed_live)) {
        const bool has_nogroup = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed) > 0;
        for (size_t i = 0; i < d->flushed_count && size.entries < KEEP_MAX_BLOCKS; i++) {
            const struct flushed_block *fb = &d->flushed_items[i];
            uint64_t meta = fb->meta;
            if (meta & FLUSHED_FLAG_DEAD)
                continue;
            if (only_new && (meta & FLUSHED_FLAG_FROM_DISK))
                continue;
            uint64_t pc = flushed_pc(meta);
            uint32_t ng = flushed_nguest(meta);
            if (!contains(s, pc, ng) || flushed_shadowed_by_live(d, pc))
                continue;
            if (size.entries + remaining < min_blocks)
                break;
            remaining--;
            if ((has_nogroup && dbt_nogroup_bloom_hit(d, pc) && dbt_nogroup_key(d, pc)) ||
                !dbt_template_has_candidate(pc))
                continue;
            if (!stream_ensure_cap(&buf, &cap, size.bytes)) {
                rc = APPINE_ENOMEM;
                break;
            }
            bool want_fl = (meta & FLUSHED_FLAG_FAST_LOOP) != 0;
            pthread_mutex_t *shard = dbt_template_lock_shard(pc);
            struct record rec;
            const uint8_t *words = NULL;
            uint32_t item_ro_flags = 0;
            struct relro_dep item_relro = {0};
            if (dbt_disk_find_template_by_hash(pc, ng, fb->words_hash, d->r, ro_key, want_fl, &rec,
                                               &words, &item_ro_flags, &item_relro)) {
                rec.flags = (rec.flags & RECORD_FLAG_ANY_RO) | flushed_record_flags(meta);
                stream_append_record(d, s, &rec, words, item_ro_flags, &item_relro, buf, &size);
            }
            dbt_template_unlock_shard(shard);
        }
    }
    if (rc == APPINE_OK) {
        for (size_t i = 0; i < d->table_count && size.entries < KEEP_MAX_BLOCKS; i++) {
            const struct block *block = &d->blocks[i];
            if (!live_in_source(d, block, s) || (only_new && block->from_disk))
                continue;
            if (size.entries + remaining < min_blocks)
                break;
            remaining--;
            if (!dbt_template_has_candidate(block->pc))
                continue;
            if (!stream_ensure_cap(&buf, &cap, size.bytes)) {
                rc = APPINE_ENOMEM;
                break;
            }
            bool is_startup = block->startup || flushed_was_startup_locked(d, block->pc);
            pthread_mutex_t *shard = dbt_template_lock_shard(block->pc);
            struct record rec;
            const uint8_t *words = NULL;
            uint32_t item_ro_flags = 0;
            struct relro_dep item_relro = {0};
            bool found = false;
            if (block->trace) {
                const struct trace_meta *m = &d->traces[block->first];
                if (dbt_disk_find_template_by_hash(block->pc, m->plain_nguest, m->plain_hash, d->r,
                                                   ro_key, false, &rec, &words, &item_ro_flags,
                                                   &item_relro) &&
                    m->nsegs && m->segs[0].nguest) {
                    uint32_t cmp = rec.nguest < m->segs[0].nguest ? rec.nguest : m->segs[0].nguest;
                    if (!memcmp(words, d->words + block->words + m->segs[0].word_off,
                                4 * (size_t)cmp)) {
                        rec.flags = (rec.flags & RECORD_FLAG_ANY_RO) | RECORD_FLAG_TRACE_HEAD;
                        found = true;
                    }
                }
            } else {
                const uint32_t *guest = d->words + block->words;
                found = dbt_disk_find_template(block->pc, guest, block->nguest, d->r, ro_key, &rec,
                                               &words, &item_ro_flags, &item_relro);
            }
            if (found) {
                if (is_startup)
                    rec.flags |= RECORD_FLAG_STARTUP;
                stream_append_record(d, s, &rec, words, item_ro_flags, &item_relro, buf, &size);
            }
            dbt_template_unlock_shard(shard);
        }
    }
    pthread_mutex_unlock(&d->lock);
    if (rc == APPINE_OK && size.entries && size.entries >= min_blocks &&
        size.host_bytes >= min_host_bytes) {
        struct disk_header h = {
            .magic = "APPDBTC1", .version = DISK_VERSION, .header_size = sizeof(h),
            .regs = regs, .flags = size.ro_flags, .source = *s, .relro = size.relro,
            .entries = (uint32_t)size.entries, .payload = (uint32_t)(size.bytes - sizeof(h)),
        };
        appine_dbt_cache_fingerprint(regs, h.fp);
        memcpy(buf, &h, sizeof(h));
        finish_checksum(buf, size.bytes);
        disk_buf_trim_tail(buf, cap, size.bytes);
        *out = buf;
        *len = size.bytes;
    } else {
        appine_dbt_buf_free(buf, cap);
    }
    return rc;
}

int appine_dbt_export_new_source(struct appine_dbt *d, const struct appine_dbt_source *s,
                                 size_t min_blocks, size_t min_host_bytes, uint8_t **out,
                                 size_t *len)
{
    if (!out || !len)
        return APPINE_EINVAL;
    *out = NULL;
    *len = 0;
    if (!d || !valid_source(s))
        return APPINE_EINVAL;
    if (d->direct_arena_base)
        return APPINE_OK;
    return export_source_stream(d, s, regs_of(d), min_blocks, min_host_bytes, true, out, len);
}

int appine_dbt_export_source(struct appine_dbt *d, const struct appine_dbt_source *s,
                             const uint8_t *base, size_t base_len, size_t min_blocks,
                             size_t min_host_bytes, uint8_t **out, size_t *len)
{
    if (!out || !len)
        return APPINE_EINVAL;
    *out = NULL;
    *len = 0;
    if (!d || !valid_source(s))
        return APPINE_EINVAL;
    if (d->direct_arena_base)
        return APPINE_OK;
    enum appine_dbt_regs regs = regs_of(d);
    struct disk_header prior;
    bool merge = validate(base, base_len, s, regs, &prior, NULL);
    if (!merge)
        return export_source_stream(d, s, regs, min_blocks, min_host_bytes, false, out, len);
    struct appine_dbt_source out_src;
    if (!source_union(&prior.source, s, &out_src))
        return APPINE_EINVAL;
    pthread_mutex_lock(&d->lock);
    size_t live = source_live(d, s, false);
    size_t capacity = live + prior.entries;
    if (capacity > KEEP_MAX_BLOCKS)
        capacity = KEEP_MAX_BLOCKS;
    if (!capacity || capacity < min_blocks) {
        pthread_mutex_unlock(&d->lock);
        return APPINE_OK;
    }
    struct batch b = {0};
    int rc = APPINE_OK;
    if (!batch_new(&b, capacity, out_src.start, out_src.len)) {
        rc = APPINE_ENOMEM;
        goto done;
    }
    const uint64_t ro_key = dbt_source_id_hash(s);
    struct image_size size = {.bytes = sizeof(struct disk_header)};
    size_t a_startup = 0, b_startup = 0;
    const bool prior_relro_ok =
        !prior.relro.len ||
        relro_immutable_satisfies_mode(d->ro_immutable, s, &prior.relro, true, NULL);
    select_image(&b, base + sizeof(prior), prior.entries, prior.flags, &prior.relro, prior_relro_ok,
                 ITEM_ORIGIN_A, &a_startup, &size);
    dbt_template_lock_all();
    if (UNLIKELY(d->flushed_live)) {
        const bool has_nogroup = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed) > 0;
        for (size_t i = 0; i < d->flushed_count; i++) {
            const struct flushed_block *fb = &d->flushed_items[i];
            uint64_t meta = fb->meta;
            if (meta & FLUSHED_FLAG_DEAD)
                continue;
            uint64_t pc = flushed_pc(meta);
            uint32_t ng = flushed_nguest(meta);
            if (!contains(s, pc, ng) || flushed_shadowed_by_live(d, pc))
                continue;
            if (has_nogroup && dbt_nogroup_bloom_hit(d, pc) && dbt_nogroup_key(d, pc))
                continue;
            bool is_startup = (meta & FLUSHED_FLAG_STARTUP) != 0;
            uint64_t *slot = batch_slot(&b, pc);
            uint32_t idx = batch_slot_idx(*slot);
            if (idx) {
                struct item *prior_item = &b.items[idx - 1];
                if (prior_item->words) {
                    if (prior_item->e.nguest == ng &&
                        dbt_words_hash(prior_item->words, ng) == fb->words_hash) {
                        if ((meta & FLUSHED_FLAG_TRACE_HEAD) &&
                            !(prior_item->e.flags & RECORD_FLAG_FAST_LOOP))
                            prior_item->e.flags |= RECORD_FLAG_TRACE_HEAD;
                        if (is_startup)
                            merge_startup_origin(prior_item, ITEM_ORIGIN_B, &b_startup);
                        continue;
                    }
                    drop_selected_item(prior_item, &size);
                }
            }
            bool want_fl = (meta & FLUSHED_FLAG_FAST_LOOP) != 0;
            struct item item = {.origin = ITEM_ORIGIN_B};
            if (!dbt_disk_find_template_by_hash(pc, ng, fb->words_hash, d->r, ro_key, want_fl,
                                                &item.e, &item.words, &item.ro_flags, &item.relro))
                continue;
            item.e.flags = (item.e.flags & RECORD_FLAG_ANY_RO) | flushed_record_flags(meta);
            try_select_exported_item(&b, slot, &item, s, d->r, is_startup, &b_startup, &size);
        }
    }
    for (size_t i = 0; i < d->table_count; i++) {
        const struct block *block = &d->blocks[i];
        if (!live_in_source(d, block, s))
            continue;
        bool is_startup = block->startup || flushed_was_startup_locked(d, block->pc);
        uint64_t *slot = batch_slot(&b, block->pc);
        uint32_t idx = batch_slot_idx(*slot);
        if (block->trace) {
            const struct trace_meta *m = &d->traces[block->first];
            if (idx) {
                struct item *prior_item = &b.items[idx - 1];
                if (prior_item->words) {
                    if (prior_item->e.nguest == m->plain_nguest &&
                        dbt_words_hash(prior_item->words, m->plain_nguest) == m->plain_hash) {
                        if (!(prior_item->e.flags & RECORD_FLAG_FAST_LOOP))
                            prior_item->e.flags |= RECORD_FLAG_TRACE_HEAD;
                        if (is_startup)
                            merge_startup_origin(prior_item, ITEM_ORIGIN_B, &b_startup);
                        continue;
                    }
                    drop_selected_item(prior_item, &size);
                }
            }
            struct item item = {.origin = ITEM_ORIGIN_B};
            if (!dbt_disk_find_template_by_hash(block->pc, m->plain_nguest, m->plain_hash, d->r,
                                                ro_key, false, &item.e, &item.words,
                                                &item.ro_flags, &item.relro) ||
                !m->nsegs || !m->segs[0].nguest)
                continue;
            uint32_t cmp = item.e.nguest < m->segs[0].nguest ? item.e.nguest : m->segs[0].nguest;
            if (memcmp(item.words, d->words + block->words + m->segs[0].word_off, 4 * (size_t)cmp))
                continue;
            item.e.flags = (item.e.flags & RECORD_FLAG_ANY_RO) | RECORD_FLAG_TRACE_HEAD |
                           (is_startup ? RECORD_FLAG_STARTUP : 0);
            try_select_exported_item(&b, slot, &item, s, d->r, is_startup, &b_startup, &size);
            continue;
        }
        const uint32_t *guest = d->words + block->words;
        if (idx) {
            struct item *prior_item = &b.items[idx - 1];
            if (prior_item->words) {
                if (prior_item->e.nguest == block->nguest &&
                    !memcmp(prior_item->words, guest, 4 * block->nguest)) {
                    if (is_startup)
                        merge_startup_origin(prior_item, ITEM_ORIGIN_B, &b_startup);
                    continue;
                }
                /* A live PC supersedes the old version, including when the arena no longer
                 * contains its replacement. Keep its hash slot until selection is complete. */
                drop_selected_item(prior_item, &size);
            }
        }
        struct item item = {.origin = ITEM_ORIGIN_B};
        if (!dbt_disk_find_template(block->pc, guest, block->nguest, d->r, ro_key, &item.e,
                                    &item.words, &item.ro_flags, &item.relro))
            continue;
        if (is_startup)
            item.e.flags |= RECORD_FLAG_STARTUP;
        try_select_exported_item(&b, slot, &item, s, d->r, is_startup, &b_startup, &size);
    }
    if (size.entries && size.entries >= min_blocks && size.host_bytes >= min_host_bytes)
        rc = write_image(&b, &size, &out_src, regs,
                         b_startup > a_startup ? ITEM_ORIGIN_B : ITEM_ORIGIN_A, out, len);
    dbt_template_unlock_all();
done:
    pthread_mutex_unlock(&d->lock);
    batch_free(&b);
    if (*out)
        finish_checksum(*out, *len);
    return rc;
}

int appine_dbt_merge_images(const uint8_t *a, size_t a_len, const uint8_t *b_buf, size_t b_len,
                            const struct appine_dbt_source *s, enum appine_dbt_regs regs,
                            uint8_t **out, size_t *len)
{
    if (!out || !len)
        return APPINE_EINVAL;
    *out = NULL;
    *len = 0;
    struct disk_header ha, hb;
    if (!validate(a, a_len, s, regs, &ha, NULL) || !validate(b_buf, b_len, s, regs, &hb, NULL))
        return APPINE_EINVAL;
    struct appine_dbt_source out_src;
    if (!source_union(&ha.source, &hb.source, &out_src))
        return APPINE_EINVAL;
    size_t capacity = (size_t)ha.entries + (size_t)hb.entries;
    if (capacity > KEEP_MAX_BLOCKS)
        capacity = KEEP_MAX_BLOCKS;
    if (!capacity)
        return APPINE_OK;
    struct batch batch = {0};
    if (!batch_new(&batch, capacity, out_src.start, out_src.len)) {
        batch_free(&batch);
        return APPINE_ENOMEM;
    }
    struct image_size size = {.bytes = sizeof(struct disk_header)};
    size_t a_startup = 0, b_startup = 0;
    /* If both images carry RELRO-folded records for different RELRO hashes, `b_buf` is the newer
     * image superseding `a`: drop `a`'s stale RELRO records while keeping `a`'s non-RELRO blocks
     * so `.so` updates self-heal the on-disk cache cleanly. */
    const bool allow_a_relro =
        !ha.relro.len || !hb.relro.len || dbt_relro_dep_eq(&ha.relro, &hb.relro);
    select_image(&batch, a + sizeof(ha), ha.entries, ha.flags, &ha.relro, allow_a_relro,
                 ITEM_ORIGIN_A, &a_startup, &size);
    select_image(&batch, b_buf + sizeof(hb), hb.entries, hb.flags, &hb.relro, true, ITEM_ORIGIN_B,
                 &b_startup, &size);
    int rc = write_image(&batch, &size, &out_src, regs,
                         b_startup > a_startup ? ITEM_ORIGIN_B : ITEM_ORIGIN_A, out, len);
    if (*out)
        finish_checksum(*out, *len);
    batch_free(&batch);
    return rc;
}

/* -1 means stale code, 0 means unavailable, 1 means an exact match. Compare the first page
 * even if the second page of a fast loop is unavailable. */
static int guest_matches(const struct item *item, const struct appine_mmu *mmu,
                         const struct appine_dbt *d, struct exec_span_view *view, bool check_shared)
{
    uint64_t pc = item->e.pc;
    const uint8_t *words = item->words;
    size_t left = 4 * item->e.nguest;
    while (left) {
        size_t avail = 0;
        const uint8_t *host = dbt_exec_span_at(mmu, pc, view, &avail);
        if (!host)
            return 0;
        size_t bytes = avail < left ? avail : left;
        if (memcmp(host, words, bytes))
            return -1;
        if (UNLIKELY(check_shared) && !in_shared_range(d, pc, bytes))
            return 0;
        pc += bytes;
        words += bytes;
        left -= bytes;
    }
    return 1;
}

static bool parked(const struct appine_dbt *d, uint64_t pc)
{
    unsigned bucket = page_bucket(pc >> APPINE_PAGE_SHIFT);
    if (!d->page_parked[bucket])
        return false;
    for (uint32_t j = d->page_head[bucket]; j; j = d->blocks[j - 1].next) {
        const struct block *b = &d->blocks[j - 1];
        if (b->pc == pc && !b->tag && b->parked)
            return true;
    }
    return false;
}

static void stage(const struct appine_dbt *d, struct item *item)
{
    const uint8_t *host = host_words(&item->e, item->words);
    const uint8_t *relocs = relocations(&item->e, item->words);
    item->fp_entry = dbt_insn_is_fp_entry_cbz(d->r, read32(host + 4));
    memcpy(rw(d, item->code), host, 4 * item->e.nhost);
    for (unsigned j = 0; j < item->e.nrelocs; j++) {
        uint32_t reloc = read32(relocs + 4 * j);
        uint32_t *site = item->code + (reloc >> 4);
        *rw(d, site) = enc_b((intptr_t)routine(d, reloc & 15) - (intptr_t)site);
    }
}

static void link_batch(struct appine_dbt *d, struct batch *batch, const struct item *item,
                       uint32_t **code_cursor, bool has_trace_hints,
                       bool has_table, bool has_memops, bool trace_on)
{
    const struct record *e = &item->e;
    const uint8_t *link = record_links(e, item->words);
    for (unsigned j = 0; j < e->nlinks; j++, link += 16) {
        uint32_t stub = read32(link), branch = read32(link + 4);
        uint64_t pc = read64(link + 8);
        uint32_t *site = item->code + (stub & ~LINK_FLAGS);
        unsigned found;
        uint32_t index = batch_find_active(batch, pc);
        uint32_t *target = index     ? batch->items[index - 1].code
                           : has_table ? dbt_table_find_locked(d, pc, 0, &found)
                                       : NULL;
        bool linked = false;
        if (target) {
            uint32_t *base_code = target;
            target = index ? dbt_link_entry_target_known(base_code, batch->items[index - 1].fp_entry,
                                                         (stub & LINK_FWD) != 0,
                                                         (stub & LINK_FP_LIVE) != 0)
                           : dbt_link_entry_target(d, base_code, (stub & LINK_FWD) != 0,
                                                   (stub & LINK_FP_LIVE) != 0);
            uint32_t *link_target = target;
            bool skip_link = false;
            /* Route eligible prewarmed loop back-edges through deduplicated, collision-free
             * sequentially allocated profiling trampolines. When the image carries trace-head
             * hints, emit trampolines only for hinted hot loop heads so cold loops in large
             * binaries neither starve hot loops nor add wasted trampoline overhead. */
            if (trace_on && !(stub & LINK_PROF_SKIP) &&
                (!has_memops || find_memop(d, pc) == APPINE_MEMOP_NONE)) {
                if (index) {
                    struct item *dst = &batch->items[index - 1];
                    bool hinted = (dst->e.flags & RECORD_FLAG_TRACE_HEAD) != 0;
                    if (!(dst->e.flags & RECORD_FLAG_FAST_LOOP) && (!has_trace_hints || hinted)) {
                        if (!dst->tramp)
                            dst->tramp = dbt_trace_emit_prewarm_trampoline(
                                d, code_cursor, pc, base_code,
                                hinted ? &d->prewarm_hint_slot : &d->prewarm_next_slot, hinted);
                        if (dst->tramp)
                            link_target = dst->tramp;
                    }
                } else if (!has_trace_hints && dbt_trace_block_eligible_locked(d, pc, 0, target)) {
                    skip_link = true;
                }
            }
            if (!skip_link && link_target != site) {
                uint32_t *branch_target = dbt_branch_target_locked(d, site, link_target);
                if (branch_target) {
                    *rw(d, site) = enc_b((intptr_t)branch_target - (intptr_t)site);
                    if (branch != NO_BRANCH)
                        dbt_relink_word(d, item->code + branch, link_target);
                    linked = true;
                }
            }
        }
        dbt_link_finish_cold_locked(d, item->code, item->fp_entry, site, stub, branch, pc, 0,
                                    linked);
    }
}

struct verification {
    struct appine_dbt *d;
    const struct appine_mmu *mmu;
    const struct appine_dbt_source *source; /* image header source (matches ro_flags) */
    const struct appine_dbt_source *target; /* caller's live VMA span */
    const uint8_t *records;
    unsigned entries;
    uint32_t ro_flags;
    struct relro_dep relro;
    uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS];
    struct batch *batch;
    size_t start_w;
    size_t guest, host, cold;
    bool mismatch;
    bool unguarded;
};

/* Pick a contiguous arena slice for a prewarm batch: stay in Arena A up to d->cold_a_words
 * (no headroom holdback needed while Arena B is empty) if at least `headroom` words remain, else
 * spill to Arena B leaving `headroom` words before d->cold_b_words. Returns available words in the
 * chosen arena and writes its starting word index to `*out_start`. Lock held. */
static size_t prewarm_pick_arena(const struct appine_dbt *d, size_t headroom, size_t *out_start)
{
    size_t cur = d->used_words;
    if (cur < ARENA_A_END_WORDS) {
        size_t a_rem = d->cold_a_words > cur ? d->cold_a_words - cur : 0;
        if (a_rem >= headroom) {
            *out_start = cur;
            return a_rem;
        }
        cur = ARENA_B_START_WORDS;
    }
    *out_start = cur;
    size_t lim = d->cold_b_words;
    size_t max_used = lim > headroom ? lim - headroom : 0;
    return cur < max_used ? max_used - cur : 0;
}

/* A file can be truncated while its executable PTE still points at the mapping. Only
 * scratch storage is modified until the entire pass succeeds. */
static enum appine_exit verify_guest(void *ctx, struct appine_cpu *cpu)
{
    (void)cpu;
    struct verification *v = ctx;
    if (!appine_guard_armed()) {
        v->unguarded = true;
        return APPINE_EXIT_NONE;
    }
    struct appine_dbt *d = v->d;
    appine_guard_hold(&d->lock, false);
    /* d->lock is held across verification, so empty-space properties and source-level shared-range
     * containment are loop-invariant. */
    const bool has_table = d->table_count > 0;
    const bool has_parked = d->nparked > 0;
    const bool has_nogroup = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed) > 0;
    const struct memop_table *memops = __atomic_load_n(&d->memops, __ATOMIC_ACQUIRE);
    const bool has_memops = memops && memops->n > 0;
    const bool check_shared =
        d->shared != NULL && !in_shared_range(d, v->target->start, v->target->len);
    const bool ro_ok =
        !v->ro_flags ||
        ro_immutable_satisfies_mode(d->ro_immutable, v->source, v->ro_flags, true, v->ro_used_mask);
    const bool relro_ok =
        !v->relro.len ||
        relro_immutable_satisfies_mode(d->ro_immutable, v->source, &v->relro, true, v->ro_used_mask);
    const size_t avail_host = prewarm_pick_arena(d, PREWARM_HEADROOM_WORDS, &v->start_w);
    struct exec_span_view view = EXEC_SPAN_VIEW_INIT;
    const uint8_t *p = v->records;
    for (unsigned i = 0; i < v->entries; i++) {
        struct item item = {0};
        p = next_item(p, &item);
        if (!contains(v->target, item.e.pc, item.e.nguest))
            continue;
        if (((item.e.flags & RECORD_FLAG_RO_FOLDED) && !ro_ok) ||
            ((item.e.flags & RECORD_FLAG_RELRO_FOLDED) && !relro_ok))
            continue;
        int matches = guest_matches(&item, v->mmu, d, &view, check_shared);
        if (matches < 0) {
            v->mismatch = true;
            break;
        }
        uint64_t pc = item.e.pc;
        unsigned found;
        if (!matches || (has_memops && find_memop(d, pc)) ||
            (has_table && dbt_table_find_locked(d, pc, 0, &found)) ||
            (has_parked && parked(d, pc)) ||
            (has_nogroup && dbt_nogroup_bloom_hit(d, pc) && dbt_nogroup_key(d, pc)))
            continue;
        size_t item_cold = (size_t)item.e.nlinks * COLD_STUB_WORDS;
        if (v->host + item.e.nhost + v->cold + item_cold > avail_host ||
            d->table_count + v->batch->n >= TABLE_LIMIT ||
            d->words_used + v->guest + item.e.nguest > WORDS_LIMIT)
            continue;
        uint64_t *slot = batch_slot(v->batch, pc);
        if (*slot)
            continue;
        v->batch->items[v->batch->n++] = item;
        *slot = batch_slot_tag(v->batch, pc) | (uint32_t)v->batch->n;
        v->guest += item.e.nguest;
        v->host += item.e.nhost;
        v->cold += item_cold;
    }
    appine_guard_drop();
    return APPINE_EXIT_NONE;
}

/* All guest words and capacity checks succeeded under d->lock. Link the whole batch
 * before the single icache sync, then make its entries visible to runners. */
static void install_verified(struct appine_dbt *d, struct batch *b, size_t start_w,
                             size_t cold_total, const uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS])
{
    if (start_w != d->used_words)
        d->arena_a_used = d->used_words;
    size_t cold_a_before = d->cold_a_words, cold_b_before = d->cold_b_words;
    uint32_t *start = d->cache + start_w, *code = start;
    bool has_trace_hints = false;
    for (size_t i = 0; i < b->n; i++) {
        b->items[i].code = code;
        stage(d, &b->items[i]);
        code += b->items[i].e.nhost;
        if (b->items[i].e.flags & RECORD_FLAG_TRACE_HEAD)
            has_trace_hints = true;
    }
    const bool has_table = d->table_count > 0;
    const struct memop_table *memops = __atomic_load_n(&d->memops, __ATOMIC_ACQUIRE);
    const bool has_memops = memops && memops->n > 0;
    const bool trace_on = dbt_trace_enabled();
    d->cold_reserve = cold_total;
    for (size_t i = 0; i < b->n; i++)
        link_batch(d, b, &b->items[i], &code, has_trace_hints, has_table, has_memops, trace_on);
    d->cold_reserve = 0;
    struct syncs sync = {.n = 0};
    dbt_sync_add(&sync, start, code);
    dbt_sync_cold_span(d, &sync, cold_a_before, cold_b_before);
    dbt_sync_all(d, &sync);
    __atomic_store_n(&d->used_words, (size_t)(code - d->cache), __ATOMIC_RELAXED);
    /* An attached runner may already be preparing one of these PCs outside the lock. */
    dbt_advance_inval_seq(d);
    if (d->threads)
        d->had_peers = true;
    bool any_ro = false;
    for (size_t i = 0; i < b->n; i++) {
        const struct item *item = &b->items[i];
        dbt_perf_map(item->code, 4 * item->e.nhost, item->e.pc);
        struct block *blk = dbt_table_insert(d, item->e.pc, 0, item->code, item->words,
                                             item->e.nguest, item->e.nhost);
        blk->from_disk = 1;
        if (item->e.flags & RECORD_FLAG_FAST_LOOP) {
            blk->fast_loop = 1;
            dbt_no_prof_bloom_add(d, item->e.pc);
        }
        if (item->e.flags & RECORD_FLAG_ANY_RO) {
            blk->ro_folded = 1;
            any_ro = true;
        }
    }
    if (any_ro) {
        d->has_ro_folded = true;
        ro_immutable_mark_used_locked(d->ro_immutable, ro_used_mask);
    }
}

size_t appine_dbt_image_entries(const uint8_t *buf, size_t len)
{
    if (!buf || len < sizeof(struct disk_header))
        return 0;
    struct disk_header h;
    memcpy(&h, buf, sizeof(h));
    if (memcmp(h.magic, "APPDBTC1", 8) || h.version != DISK_VERSION || h.header_size != sizeof(h))
        return 0;
    return h.entries;
}

int appine_dbt_validate_image(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                              enum appine_dbt_regs regs)
{
    struct disk_header h;
    return validate(buf, len, s, regs, &h, NULL) ? APPINE_OK : APPINE_EINVAL;
}

static int prewarm_checked(struct appine_dbt *d, const struct appine_mmu *mmu, const uint8_t *buf,
                           const struct disk_header *h, const struct appine_dbt_source *target,
                           size_t *out)
{
    if (!h->entries)
        return APPINE_OK;
    struct batch b = {0};
    if (!batch_new(&b, h->entries, target->start, target->len)) {
        batch_free(&b);
        return APPINE_ENOMEM;
    }
    int rc = APPINE_OK;
    pthread_mutex_lock(&d->lock);
    /* A tagged space whose share() allocation failed has d->shared == NULL and treats every PC
     * as private; never publish tag-0 blocks into it. */
    if (d->poisoned || dbt_flush_pending_relaxed(d) || (d->next_tag > 1 && !d->shared))
        goto done;
    struct verification v = {
        .d = d, .mmu = mmu, .source = &h->source, .target = target, .records = buf + sizeof(*h),
        .entries = h->entries, .ro_flags = h->flags, .relro = h->relro, .batch = &b,
    };
    if (appine_guard_run(verify_guest, &v, NULL) == APPINE_EXIT_HOST_FAULT) {
        /* The guard released d->lock. */
        batch_free(&b);
        return APPINE_EINVAL;
    }
    if (v.unguarded)
        goto done;
    if (v.mismatch) {
        rc = APPINE_EINVAL;
        goto done;
    }
    if (!b.n || v.start_w + v.host + v.cold > dbt_cache_arena_end(d, v.start_w) ||
        d->table_count + b.n > TABLE_LIMIT || d->words_used + v.guest > WORDS_LIMIT)
        goto done;
    unsigned bits = d->table->bits;
    if (d->table_occupied + b.n > ((size_t)3 << bits) / 4) {
        while (d->table_occupied - d->table_dead + b.n > ((size_t)3 << bits) / 4)
            bits++;
        if (!dbt_table_resize(d, bits)) {
            rc = APPINE_ENOMEM;
            goto done;
        }
    }
    install_verified(d, &b, v.start_w, v.cold, v.ro_used_mask);
    *out = b.n;
done:
    pthread_mutex_unlock(&d->lock);
    batch_free(&b);
    return rc;
}

int appine_dbt_prewarm_source(struct appine_dbt *d, const struct appine_mmu *mmu,
                              const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                              size_t *out)
{
    if (!out)
        return APPINE_EINVAL;
    *out = 0;
    struct disk_header h;
    if (!d || !mmu || !validate(buf, len, s, regs_of(d), &h, NULL))
        return APPINE_EINVAL;
    if (d->direct_arena_base)
        return APPINE_OK;
    return prewarm_checked(d, mmu, buf, &h, s, out);
}

/* Prewarm an image that already passed appine_dbt_validate_image(buf, len, s, regs_of(d)) off the
 * BKL. Skips XXH64 checksumming and per-record validation while still checking header/source/regs
 * consistency in O(1). */
int appine_dbt_prewarm_validated(struct appine_dbt *d, const struct appine_mmu *mmu,
                                 const uint8_t *buf, size_t len,
                                 const struct appine_dbt_source *s, size_t *out)
{
    if (!out)
        return APPINE_EINVAL;
    *out = 0;
    if (!d || !mmu || !buf || len < sizeof(struct disk_header) || len > APPINE_DBT_DISK_MAX_BYTES ||
        !valid_source(s))
        return APPINE_EINVAL;
    if (d->direct_arena_base)
        return APPINE_OK;
    struct disk_header h;
    memcpy(&h, buf, sizeof(h));
    if (memcmp(h.magic, "APPDBTC1", 8) || h.version != DISK_VERSION || h.header_size != sizeof(h) ||
        h.regs != (unsigned)regs_of(d) || !valid_source(&h.source) ||
        !dbt_source_same_file_base(&h.source, s) || !dbt_ro_flags_valid(h.flags, &h.source) ||
        (h.relro.len && !dbt_relro_dep_valid(&h.relro)) || h.reserved != 0 ||
        h.entries > KEEP_MAX_BLOCKS || h.payload != len - sizeof(h))
        return APPINE_EINVAL;
    return prewarm_checked(d, mmu, buf, &h, s, out);
}

/* Leave 16 MiB headroom in the 128 MiB code cache when background-prewarming large mapped `.dbt`
 * images so subsequent runtime/JIT blocks do not trigger a mid-startup flush. */
#define BG_PREWARM_HEADROOM_WORDS ((size_t)(16u << 20) / 4)
#define BG_PREWARM_SYNC_CHUNK_WORDS ((size_t)(2u << 20) / 4)

static inline bool bg_prewarm_cancelled(const struct appine_dbt *d)
{
    return dbt_flush_pending_relaxed(d) ||
           atomic_load_explicit(&d->bg_cancel, memory_order_acquire);
}

static bool link_bg_batch(struct appine_dbt *d, struct batch *batch, const struct item *item,
                          uint32_t **tramp_cursor, uint32_t *tramp_limit, uint32_t **cold_cursor,
                          uint32_t *cold_limit, uint16_t *tramp_slot, uint16_t tramp_slot_limit,
                          bool has_trace_hints, bool trace_on, unsigned *emitted_tramps)
{
    const struct record *e = &item->e;
    const uint8_t *link = record_links(e, item->words);
    for (unsigned j = 0; j < e->nlinks; j++, link += 16) {
        uint32_t stub = read32(link), branch = read32(link + 4);
        uint64_t pc = read64(link + 8);
        uint32_t *site = item->code + (stub & ~LINK_FLAGS);
        uint32_t index = batch_find_active(batch, pc);
        bool linked = false;
        if (index) {
            struct item *dst = &batch->items[index - 1];
            uint32_t *base_code = dst->code;
            uint32_t *target = dbt_link_entry_target_known(
                base_code, dst->fp_entry, (stub & LINK_FWD) != 0, (stub & LINK_FP_LIVE) != 0);
            uint32_t *link_target = target;
            bool hinted = (dst->e.flags & RECORD_FLAG_TRACE_HEAD) != 0;
            if (trace_on && !(stub & LINK_PROF_SKIP) && !(dst->e.flags & RECORD_FLAG_FAST_LOOP) &&
                (!has_trace_hints || hinted)) {
                if (!dst->tramp) {
                    dst->tramp = dbt_trace_emit_bg_prewarm_trampoline(
                        d, tramp_cursor, tramp_limit, pc, base_code, tramp_slot, tramp_slot_limit,
                        hinted);
                    if (dst->tramp)
                        (*emitted_tramps)++;
                }
                if (dst->tramp)
                    link_target = dst->tramp;
            }
            if (link_target != site && dbt_in_b_range(site, link_target)) {
                *rw(d, site) = enc_b((intptr_t)link_target - (intptr_t)site);
                if (branch != NO_BRANCH)
                    dbt_relink_word(d, item->code + branch, link_target);
                linked = true;
            }
        }
        if (!linked) {
            if ((size_t)(*cold_cursor - cold_limit) < COLD_STUB_WORDS)
                return false;
            *cold_cursor -= COLD_STUB_WORDS;
            dbt_emit_cold_stub_at(d, *cold_cursor, item->fp_entry, site, stub, branch, pc, 0);
            *rw(d, site) = enc_b((intptr_t)*cold_cursor - (intptr_t)site);
        }
    }
    return true;
}

static void batch_rebuild_slots(struct batch *b)
{
    memset(b->slots, 0, (b->mask + 1) * sizeof(*b->slots));
    for (size_t i = 0; i < b->n; i++)
        *batch_slot(b, b->items[i].e.pc) = batch_slot_tag(b, b->items[i].e.pc) | (uint32_t)(i + 1);
}

static bool bg_prewarm_sync_chunks(struct appine_dbt *d, uint32_t *start, uint32_t *end)
{
    for (uint32_t *cur = start; cur < end;) {
        if (bg_prewarm_cancelled(d))
            return false;
        size_t rem = (size_t)(end - cur);
        size_t step = rem < BG_PREWARM_SYNC_CHUNK_WORDS ? rem : BG_PREWARM_SYNC_CHUNK_WORDS;
        dbt_sync_range(d, cur, cur + step);
        cur += step;
    }
    return true;
}

/* Count links in `b` that will allocate a cold stub in Phase 3 (target absent from active
 * `b->items[0..b->n)`, or rare self-forward link where `site` could equal the block's body entry).
 * Uses `batch_find_active` so neither hits nor misses touch `b->items`, and tail trimming requires
 * no `batch_rebuild_slots`. */
static size_t bg_prewarm_count_unresolved(const struct batch *b)
{
    size_t unresolved = 0;
    for (size_t i = 0; i < b->n; i++) {
        const struct record *e = &b->items[i].e;
        const uint8_t *link = record_links(e, b->items[i].words);
        for (unsigned j = 0; j < e->nlinks; j++, link += 16) {
            uint32_t stub = read32(link);
            uint32_t idx = batch_find_active(b, read64(link + 8));
            if (!idx || (idx - 1 == i && (stub & LINK_FWD) != 0))
                unresolved++;
        }
    }
    return unresolved;
}

struct bg_prewarm_plan {
    size_t host, guest, links;
    unsigned hinted;
};

struct bg_prewarm_budget {
    size_t old_used, reserved_start, avail_words, avail_blocks, avail_guest;
    bool trace_on;
};

static inline bool item_is_hinted_trace(const struct item *it)
{
    return (it->e.flags & RECORD_FLAG_TRACE_HEAD) && !(it->e.flags & RECORD_FLAG_FAST_LOOP);
}

static inline void bg_prewarm_pop_tail(struct batch *b, struct bg_prewarm_plan *plan,
                                       bool track_hints)
{
    const struct item *it = &b->items[--b->n];
    plan->host -= it->e.nhost;
    plan->guest -= it->e.nguest;
    plan->links -= it->e.nlinks;
    if (track_hints && item_is_hinted_trace(it) && plan->hinted > 0)
        plan->hinted--;
}

static inline size_t bg_prewarm_hinted_tramp_words(bool track_hints, unsigned hinted,
                                                   size_t slot_cap)
{
    if (!track_hints)
        return 0;
    size_t n = hinted < slot_cap ? hinted : slot_cap;
    return n * TRACE_TRAMP_WORDS;
}

/* Unlocked estimate of remaining Arena A/B + cumulative bg_prewarm budget for Phase 1 scanning so
 * callers with large max_host_bytes do not scan blocks past the available arena slice. */
static size_t bg_prewarm_est_avail_words(const struct appine_dbt *d, size_t max_host_words)
{
    size_t used_bg = __atomic_load_n(&d->bg_prewarm_words, __ATOMIC_RELAXED);
    if (used_bg >= max_host_words)
        return 0;
    size_t rem = max_host_words - used_bg;
    size_t cur = __atomic_load_n(&d->used_words, __ATOMIC_RELAXED);
    if (cur < ARENA_A_END_WORDS) {
        size_t cold_a = __atomic_load_n(&d->cold_a_words, __ATOMIC_ACQUIRE);
        size_t a_rem = cold_a > cur ? cold_a - cur : 0;
        if (a_rem >= BG_PREWARM_HEADROOM_WORDS)
            return rem < a_rem ? rem : a_rem;
        cur = ARENA_B_START_WORDS;
    }
    size_t cold_b = __atomic_load_n(&d->cold_b_words, __ATOMIC_ACQUIRE);
    size_t max_b = cold_b > BG_PREWARM_HEADROOM_WORDS ? cold_b - BG_PREWARM_HEADROOM_WORDS : 0;
    size_t arena_rem = cur < max_b ? max_b - cur : 0;
    return rem < arena_rem ? rem : arena_rem;
}

static bool bg_prewarm_space_valid_locked(const struct appine_dbt *d,
                                          const struct appine_dbt_source *s)
{
    return !d->poisoned && !bg_prewarm_cancelled(d) && !(d->next_tag > 1 && !d->shared) &&
           d->nparked == 0 &&
           immutable_source_covers_span_mode(d->immutable, s->start, s->len, s->id, true, NULL) &&
           (!d->shared || in_shared_range(d, s->start, s->len));
}

static void bg_prewarm_snapshot_budget_locked(const struct appine_dbt *d, size_t max_host_words,
                                              struct bg_prewarm_budget *out)
{
    size_t bg_rem = d->bg_prewarm_words < max_host_words ? max_host_words - d->bg_prewarm_words : 0;
    out->old_used = d->used_words;
    out->avail_words = prewarm_pick_arena(d, BG_PREWARM_HEADROOM_WORDS, &out->reserved_start);
    if (out->avail_words > bg_rem)
        out->avail_words = bg_rem;
    out->avail_blocks = d->table_count < TABLE_LIMIT ? TABLE_LIMIT - d->table_count : 0;
    out->avail_guest = d->words_used < WORDS_LIMIT ? WORDS_LIMIT - d->words_used : 0;
    out->trace_on = dbt_trace_enabled() &&
                    atomic_load_explicit(&d->trace_live, memory_order_relaxed) < TRACE_MAX;
}

static inline bool bg_prewarm_needs_trim(const struct batch *b, const struct bg_prewarm_plan *plan,
                                         const struct bg_prewarm_budget *budget,
                                         size_t cold_reserve_words, size_t req_tramp_words)
{
    return b->n > budget->avail_blocks || plan->guest > budget->avail_guest ||
           plan->host + cold_reserve_words + req_tramp_words > budget->avail_words;
}

/* Rebuild `b->slots` only if Phase 2 compacted filtered items, count exact intra-batch unresolved
 * links, and trim tail items unlocked until hot code + exact cold stubs + reserved hinted
 * trampolines fit within `(max_blocks, max_guest, max_words)`. Tail trimming relies on
 * `batch_find_active` (`idx <= b->n`) so `batch_rebuild_slots` never runs more than once. */
static bool bg_prewarm_trim_unlocked(const struct appine_dbt *d, struct batch *b,
                                     struct bg_prewarm_plan *plan, bool track_hints,
                                     bool need_slot_rebuild, size_t max_blocks, size_t max_guest,
                                     size_t max_words, size_t tramp_slot_cap,
                                     size_t *out_unresolved)
{
    while (b->n > max_blocks || plan->guest > max_guest)
        bg_prewarm_pop_tail(b, plan, track_hints);
    if (!b->n) {
        *out_unresolved = 0;
        return true;
    }
    if (bg_prewarm_cancelled(d))
        return false;
    if (need_slot_rebuild)
        batch_rebuild_slots(b);
    size_t unresolved = bg_prewarm_count_unresolved(b);
    for (;;) {
        size_t tramp_words = bg_prewarm_hinted_tramp_words(track_hints, plan->hinted, tramp_slot_cap);
        if (!b->n || plan->host + unresolved * COLD_STUB_WORDS + tramp_words <= max_words)
            break;
        if (bg_prewarm_cancelled(d))
            return false;
        while (b->n > 0) {
            tramp_words = bg_prewarm_hinted_tramp_words(track_hints, plan->hinted, tramp_slot_cap);
            if (plan->host + unresolved * COLD_STUB_WORDS + tramp_words <= max_words)
                break;
            bg_prewarm_pop_tail(b, plan, track_hints);
        }
        if (!b->n) {
            unresolved = 0;
            break;
        }
        unresolved = bg_prewarm_count_unresolved(b);
    }
    *out_unresolved = unresolved;
    return true;
}

/* Compute prewarm trampoline slots under d->lock from the hinted or unhinted counter bank.
 * Hinted images prioritize every non-rejected RECORD_FLAG_TRACE_HEAD (`enforce_rem_words == false`
 * reports required slots ahead of trimming so hot blocks never starve hinted trampolines); unhinted
 * images take best-effort slots strictly out of leftover `rem_words`. */
static unsigned bg_prewarm_calc_tramp_slots_locked(const struct appine_dbt *d, bool trace_on,
                                                   bool has_trace_hints, unsigned hinted_count,
                                                   size_t batch_n, size_t rem_words,
                                                   bool enforce_rem_words, uint16_t *out_base)
{
    uint16_t slot_base = has_trace_hints ? d->prewarm_hint_slot : d->prewarm_next_slot;
    uint16_t bank_cap = has_trace_hints ? TRACE_PREWARM_HINT_SLOTS : TRACE_PREWARM_UNHINTED_SLOTS;
    *out_base = slot_base;
    if (!trace_on || slot_base >= bank_cap)
        return 0;
    unsigned cur_tramps = atomic_load_explicit(&d->prof_tramps, memory_order_relaxed);
    unsigned rem_tramps = cur_tramps < TRACE_TRAMP_MAX ? TRACE_TRAMP_MAX - cur_tramps : 0;
    if (!rem_tramps)
        return 0;
    unsigned rem_slots = (unsigned)(bank_cap - slot_base);
    unsigned want = has_trace_hints ? hinted_count
                                    : (batch_n < rem_slots ? (unsigned)batch_n : rem_slots);
    if (want > rem_slots)
        want = rem_slots;
    if (want > rem_tramps)
        want = rem_tramps;
    if (enforce_rem_words || !has_trace_hints) {
        size_t max_by_words = rem_words / TRACE_TRAMP_WORDS;
        if (want > max_by_words)
            want = (unsigned)max_by_words;
    }
    return want;
}

/* Refuse synthetic vDSO (all-ones id) and clamp strictly to eagerly-mapped non-EOF file pages
 * so corrupted cache entries past file EOF can never install code for a SIGBUS page. */
static uint64_t bg_prewarm_mapped_end(const struct appine_dbt_source *s)
{
    if (s->id[0] == UINT64_MAX || s->id[2] > s->id[4])
        return 0;
    uint64_t file_rem = s->id[4] - s->id[2];
    uint64_t avail = file_rem > UINT64_MAX - PAGE_MASK
                         ? s->len
                         : ((file_rem + PAGE_MASK) & ~(uint64_t)PAGE_MASK);
    if (avail > s->len)
        avail = s->len;
    return avail ? s->start + avail : 0;
}

/* Phase 1 (unlocked): scan startup-tagged records from the immutable mapped image up to
 * `max_host_words`, preserving the image's 4-tier priority ordering. Exact unresolved cold-stub
 * counting is deferred to Phase 2 (`bg_prewarm_trim_unlocked`) after filtering live/conflict
 * blocks so `bg_prewarm_count_unresolved` runs only once instead of in both Phase 1 and Phase 2.
 * Returns false if cancelled. */
static bool bg_prewarm_scan_phase1(const struct appine_dbt *d,
                                   const struct mapped_template_image *m,
                                   const struct appine_dbt_source *s, uint64_t mapped_end,
                                   size_t max_host_words, size_t cap, struct batch *b)
{
    size_t sel_host = 0, sel_guest = 0;
    const uint8_t *p = m->base + sizeof(struct disk_header);
    for (unsigned i = 0; i < m->entries && b->n < cap; i++) {
        if ((i & 4095u) == 0 && bg_prewarm_cancelled(d))
            return false;
        struct item item = {0};
        p = next_item(p, &item);
        if (!(item.e.flags & RECORD_FLAG_STARTUP))
            continue;
        if (item.e.pc < s->start || item.e.pc + 4ull * item.e.nguest > mapped_end)
            continue;
        if (sel_host + item.e.nhost > max_host_words || sel_guest + item.e.nguest > WORDS_LIMIT)
            break;
        uint64_t *slot = batch_slot(b, item.e.pc);
        if (*slot)
            continue;
        b->items[b->n++] = item;
        *slot = batch_slot_tag(b, item.e.pc) | (uint32_t)b->n;
        sel_host += item.e.nhost;
        sel_guest += item.e.nguest;
    }
    return true;
}

/* Phase 3 (unlocked): prefault reserved hot and cold cache slices via MADV_POPULATE_WRITE, stage
 * host code, link intra-batch edges (emitting pre-reserved trace trampolines and unresolved cold
 * stubs), and icache-sync both hot and cold slices in 2 MiB abortable chunks on the background
 * core with zero d->lock contention. Returns false if aborted. */
static bool bg_prewarm_stage_phase3(struct appine_dbt *d, struct batch *b, size_t reserved_start,
                                    size_t reserved_end, size_t cold_reserved_start,
                                    size_t cold_reserved_end, uint16_t tramp_slot_base,
                                    unsigned tramp_slots, bool has_trace_hints, bool trace_on,
                                    uint32_t **out_sync_end, uint32_t **out_cold_start,
                                    unsigned *out_emitted_tramps)
{
    if (!dbt_prefault_slice_unlocked(d, reserved_start, reserved_end) ||
        !dbt_prefault_slice_unlocked(d, cold_reserved_start, cold_reserved_end))
        return false;
    uint32_t *start = d->cache + reserved_start;
    uint32_t *code = start;
    for (size_t i = 0; i < b->n; i++) {
        if ((i & 2047u) == 0 && bg_prewarm_cancelled(d))
            return false;
        b->items[i].code = code;
        stage(d, &b->items[i]);
        code += b->items[i].e.nhost;
    }
    uint32_t *tramp_cursor = code;
    uint32_t *tramp_limit = d->cache + reserved_end;
    uint32_t *cold_end = d->cache + cold_reserved_end;
    uint32_t *cold_cursor = cold_end;
    uint32_t *cold_limit = d->cache + cold_reserved_start;
    uint16_t tramp_slot = tramp_slot_base;
    uint16_t tramp_slot_limit = (uint16_t)(tramp_slot_base + tramp_slots);
    unsigned emitted_tramps = 0;
    for (size_t i = 0; i < b->n; i++) {
        if ((i & 2047u) == 0 && bg_prewarm_cancelled(d))
            return false;
        if (!link_bg_batch(d, b, &b->items[i], &tramp_cursor, tramp_limit, &cold_cursor, cold_limit,
                           &tramp_slot, tramp_slot_limit, has_trace_hints,
                           trace_on && tramp_slots > 0, &emitted_tramps))
            return false;
    }
    uint32_t *sync_end = tramp_cursor;
    if (!bg_prewarm_sync_chunks(d, start, sync_end) ||
        !bg_prewarm_sync_chunks(d, cold_cursor, cold_end))
        return false;
    *out_sync_end = sync_end;
    *out_cold_start = cold_cursor;
    *out_emitted_tramps = emitted_tramps;
    return true;
}

/* Forward collided batch entries straight to the live entry recorded in `item.tramp` so
 * intra-batch links targeting them cannot bypass future invalidation/retirement of the live block.
 * Batches icache syncs via `struct syncs` to amortize dsb/isb across all collisions. */
static void bg_prewarm_forward_collisions_locked(struct appine_dbt *d, struct batch *b)
{
    struct syncs syncs = {.n = 0};
    for (size_t i = 0; i < b->n; i++) {
        uint32_t *existing = b->items[i].tramp;
        if (!existing)
            continue;
        uint32_t *c = b->items[i].code;
        bool fp = b->items[i].fp_entry;
        unsigned body = fp ? 2 * ENTRY_CHECK_WORDS : ENTRY_CHECK_WORDS;
        uint32_t *target = (dbt_in_b_range(c, existing) && dbt_in_b_range(c + body, existing))
                               ? existing
                               : dbt_veneer_for_locked(d, existing);
        if (!target) {
            dbt_request_flush(d);
            b->items[i].code = NULL;
            continue;
        }
        *rw(d, c) = enc_b((intptr_t)target - (intptr_t)c);
        *rw(d, c + ENTRY_CHECK_WORDS) =
            enc_b((intptr_t)target - (intptr_t)(c + ENTRY_CHECK_WORDS));
        if (fp)
            *rw(d, c + 2 * ENTRY_CHECK_WORDS) =
                enc_b((intptr_t)target - (intptr_t)(c + 2 * ENTRY_CHECK_WORDS));
        if (syncs.n >= PENDING_RELINK_CAP)
            dbt_sync_all(d, &syncs);
        dbt_sync_add(&syncs, c, c + body + 1);
        b->items[i].code = NULL;
    }
    dbt_sync_all(d, &syncs);
}

/* Rewind a Phase 2 cache reservation and its bg_prewarm_words charge when no concurrent
 * allocation advanced d->used_words past reserved_end. When aborting a reservation that spilled
 * from Arena A (`old_used < ARENA_A_END_WORDS`) to Arena B (`reserved_start == ARENA_B_START_WORDS`),
 * restore `d->used_words = old_used` so Arena B stays completely untouched. Lock held. */
static void bg_prewarm_rewind_locked(struct appine_dbt *d, size_t old_used, size_t reserved_start,
                                     size_t reserved_end, size_t target_end)
{
    if (d->used_words != reserved_end || target_end >= reserved_end)
        return;
    size_t freed = reserved_end - target_end;
    size_t dec = freed < d->bg_prewarm_words ? freed : d->bg_prewarm_words;
    if (target_end == reserved_start && reserved_start == ARENA_B_START_WORDS &&
        old_used < ARENA_A_END_WORDS) {
        d->arena_a_used = 0;
        __atomic_store_n(&d->used_words, old_used, __ATOMIC_RELAXED);
    } else {
        __atomic_store_n(&d->used_words, target_end, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&d->bg_prewarm_words, d->bg_prewarm_words - dec, __ATOMIC_RELAXED);
}

static void bg_prewarm_rewind_cold_locked(struct appine_dbt *d, bool in_a,
                                          size_t cold_reserved_start, size_t cold_reserved_end,
                                          size_t target_start)
{
    size_t *cold_slot = in_a ? &d->cold_a_words : &d->cold_b_words;
    if (*cold_slot != cold_reserved_start || target_start <= cold_reserved_start ||
        target_start > cold_reserved_end)
        return;
    size_t freed = target_start - cold_reserved_start;
    size_t dec = freed < d->bg_prewarm_words ? freed : d->bg_prewarm_words;
    __atomic_store_n(cold_slot, target_start, __ATOMIC_RELEASE);
    __atomic_store_n(&d->bg_prewarm_words, d->bg_prewarm_words - dec, __ATOMIC_RELAXED);
}

int appine_dbt_prewarm_mapped(struct appine_dbt *d, const struct appine_dbt_source *s,
                              size_t max_host_bytes, size_t *out)
{
    if (!out)
        return APPINE_EINVAL;
    *out = 0;
    if (!d || !valid_source(s) || !max_host_bytes)
        return APPINE_EINVAL;
    if (d->direct_arena_base || bg_prewarm_cancelled(d))
        return APPINE_OK;
    const size_t max_host_words = max_host_bytes / 4;
    const size_t scan_budget = bg_prewarm_est_avail_words(d, max_host_words);
    if (!scan_budget)
        return APPINE_OK;
    uint64_t mapped_end = bg_prewarm_mapped_end(s);
    if (!mapped_end)
        return APPINE_OK;

    struct mapped_template_image *m = dbt_mapped_retain(s, d->r);
    if (!m)
        return APPINE_OK;
    if (!m->startup_entries) {
        dbt_mapped_release(m);
        return APPINE_OK;
    }
    /* When the mapped `.dbt` image contains GNU_RELRO-folded records, defer prewarm until the
     * dynamic linker has `mprotect(PROT_READ)`ed this file's RELRO segment (`sync_ro_sources` ->
     * `prewarm_relro_sources`). Running a premature pass with `relro_ok == false` would install
     * only non-RELRO blocks and emit unresolved cold stubs for every non-RELRO <-> RELRO edge,
     * splitting the startup graph into two unlinked halves and doubling `exits_chain`. If a RELRO
     * entry for this file IS already registered (with a mismatched hash), proceed so non-RELRO
     * blocks still prewarm. */
    if (m->relro.len) {
        pthread_mutex_lock(&d->lock);
        bool ready = relro_immutable_satisfies_mode(d->ro_immutable, &m->source, &m->relro, true,
                                                    NULL) ||
                     ro_immutable_has_relro_for_file_locked(d->ro_immutable, &m->source);
        pthread_mutex_unlock(&d->lock);
        if (!ready) {
            dbt_mapped_release(m);
            return APPINE_OK;
        }
    }

    size_t cap = m->startup_entries < KEEP_MAX_BLOCKS ? m->startup_entries : KEEP_MAX_BLOCKS;
    size_t max_by_budget = scan_budget / (ENTRY_CHECK_WORDS + 1);
    if (!max_by_budget) {
        dbt_mapped_release(m);
        return APPINE_OK;
    }
    if (cap > max_by_budget)
        cap = max_by_budget;
    struct batch b = {0};
    if (!batch_new(&b, cap, s->start, s->len)) {
        batch_free(&b);
        dbt_mapped_release(m);
        return APPINE_ENOMEM;
    }

    if (!bg_prewarm_scan_phase1(d, m, s, mapped_end, scan_budget, cap, &b) || !b.n) {
        batch_free(&b);
        dbt_mapped_release(m);
        return APPINE_OK;
    }

    /* Phase 2 (short d->lock): validate immutable/ro/shared state, filter live/memop/nogroup
     * conflicts, reserve exclusive hot and cold d->cache slices, and pin against flush_world. */
    int rc = APPINE_OK;
    uint64_t ro_used_mask[IMMUTABLE_VALID_WORDS] = {0};
    pthread_mutex_lock(&d->lock);
    if (!bg_prewarm_space_valid_locked(d, s))
        goto done_locked;
    const bool ro_ok = !m->ro_flags ||
                       ro_immutable_satisfies_mode(d->ro_immutable, &m->source, m->ro_flags, true,
                                                   ro_used_mask);
    const bool relro_ok =
        !m->relro.len ||
        relro_immutable_satisfies_mode(d->ro_immutable, &m->source, &m->relro, true, ro_used_mask);
    const bool has_table = d->table_count > 0;
    const unsigned saved_nogroup = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    const bool has_nogroup = saved_nogroup > 0;
    const struct memop_table *saved_memops = __atomic_load_n(&d->memops, __ATOMIC_ACQUIRE);
    const bool has_memops = saved_memops && saved_memops->n > 0;
    const bool has_trace_hints = m->has_trace_hints;

    struct bg_prewarm_budget budget;
    bg_prewarm_snapshot_budget_locked(d, max_host_words, &budget);

    struct bg_prewarm_plan plan = {0};
    size_t kept = 0;
    bool any_ro = false;
    bool any_relro = false;
    for (size_t i = 0; i < b.n; i++) {
        const struct item *it = &b.items[i];
        uint64_t pc = it->e.pc;
        unsigned found;
        if (((it->e.flags & RECORD_FLAG_RO_FOLDED) && !ro_ok) ||
            ((it->e.flags & RECORD_FLAG_RELRO_FOLDED) && !relro_ok) ||
            (has_memops && find_memop(d, pc)) ||
            (has_table && dbt_table_find_locked(d, pc, 0, &found)) ||
            (has_nogroup && dbt_nogroup_bloom_hit(d, pc) && dbt_nogroup_key(d, pc)))
            continue;
        if (kept >= budget.avail_blocks || plan.host + it->e.nhost > budget.avail_words ||
            plan.guest + it->e.nguest > budget.avail_guest)
            break;
        if (kept != i)
            b.items[kept] = *it;
        if (it->e.flags & RECORD_FLAG_RO_FOLDED)
            any_ro = true;
        if (it->e.flags & RECORD_FLAG_RELRO_FOLDED)
            any_relro = true;
        if (budget.trace_on && has_trace_hints && item_is_hinted_trace(&b.items[kept])) {
            if (dbt_trace_is_rejected_locked(d, pc))
                b.items[kept].e.flags &= ~RECORD_FLAG_TRACE_HEAD;
            else
                plan.hinted++;
        }
        kept++;
        plan.host += it->e.nhost;
        plan.guest += it->e.nguest;
        plan.links += it->e.nlinks;
    }
    bool need_slot_rebuild = (kept != b.n);
    bool need_count = true;
    size_t exact_unresolved = 0;
    size_t cold_reserve_words = 0;
    uint16_t tramp_slot_base = 0;
    unsigned want_tramps = bg_prewarm_calc_tramp_slots_locked(
        d, budget.trace_on, has_trace_hints, plan.hinted, kept, budget.avail_words, false,
        &tramp_slot_base);
    size_t req_tramp_words = has_trace_hints ? (size_t)want_tramps * TRACE_TRAMP_WORDS : 0;
    b.n = kept;

    /* Count exact intra-batch unresolved links unlocked (rebuilding `b.slots` only if Phase 2
     * filtered live items, and retrying once if foreground code compiled concurrently) so we
     * never count twice in Phase 1 + Phase 2 or prematurely trim to worst-case cold words. */
    for (int pass = 0;
         pass < 2 && b.n > 0 &&
         (need_count ||
          bg_prewarm_needs_trim(&b, &plan, &budget, cold_reserve_words, req_tramp_words));
         pass++) {
        size_t trim_words = budget.avail_words;
        if (pass > 0) {
            size_t margin = budget.avail_words / 16;
            if (margin > (size_t)(64u << 10) / 4)
                margin = (size_t)(64u << 10) / 4;
            trim_words = budget.avail_words - margin;
        }
        size_t tramp_cap = has_trace_hints ? want_tramps : 0;
        const uint64_t recount_gen = d->generation;
        pthread_mutex_unlock(&d->lock);
        bool ok = bg_prewarm_trim_unlocked(d, &b, &plan, budget.trace_on && has_trace_hints,
                                           need_slot_rebuild, budget.avail_blocks,
                                           budget.avail_guest, trim_words, tramp_cap,
                                           &exact_unresolved);
        if (!ok || !b.n) {
            batch_free(&b);
            dbt_mapped_release(m);
            return APPINE_OK;
        }
        pthread_mutex_lock(&d->lock);
        memset(ro_used_mask, 0, sizeof(ro_used_mask));
        bool ro_recheck =
            (!any_ro ||
             ro_immutable_satisfies_mode(d->ro_immutable, &m->source, m->ro_flags, true,
                                         ro_used_mask)) &&
            (!any_relro ||
             relro_immutable_satisfies_mode(d->ro_immutable, &m->source, &m->relro, true,
                                            ro_used_mask));
        if (d->generation != recount_gen || !bg_prewarm_space_valid_locked(d, s) || !ro_recheck)
            goto done_locked;
        bg_prewarm_snapshot_budget_locked(d, max_host_words, &budget);
        need_count = false;
        need_slot_rebuild = false;
        cold_reserve_words = exact_unresolved * COLD_STUB_WORDS;
        want_tramps = bg_prewarm_calc_tramp_slots_locked(
            d, budget.trace_on, has_trace_hints, plan.hinted, b.n, budget.avail_words, false,
            &tramp_slot_base);
        req_tramp_words = has_trace_hints ? (size_t)want_tramps * TRACE_TRAMP_WORDS : 0;
    }

    if (b.n > 0 && bg_prewarm_needs_trim(&b, &plan, &budget, cold_reserve_words, req_tramp_words)) {
        /* Last-resort fallback under sustained concurrent allocation: reserve worst-case cold
         * words while still keeping hinted trampoline headroom (unused tail rewound in Phase 4). */
        while (b.n > 0) {
            want_tramps = bg_prewarm_calc_tramp_slots_locked(
                d, budget.trace_on, has_trace_hints, plan.hinted, b.n, budget.avail_words, false,
                &tramp_slot_base);
            req_tramp_words = has_trace_hints ? (size_t)want_tramps * TRACE_TRAMP_WORDS : 0;
            if (!bg_prewarm_needs_trim(&b, &plan, &budget, plan.links * COLD_STUB_WORDS,
                                       req_tramp_words))
                break;
            bg_prewarm_pop_tail(&b, &plan, budget.trace_on && has_trace_hints);
        }
        cold_reserve_words = plan.links * COLD_STUB_WORDS;
    }
    if (!b.n)
        goto done_locked;

    size_t rem_words = budget.avail_words > plan.host + cold_reserve_words
                           ? budget.avail_words - plan.host - cold_reserve_words
                           : 0;
    unsigned tramp_slots = bg_prewarm_calc_tramp_slots_locked(
        d, budget.trace_on, has_trace_hints, plan.hinted, b.n, rem_words, true, &tramp_slot_base);
    size_t reserved_words = plan.host + (size_t)tramp_slots * TRACE_TRAMP_WORDS;
    size_t reserved_end = budget.reserved_start + reserved_words;
    const bool in_a = budget.reserved_start < ARENA_A_END_WORDS;
    size_t *cold_slot = in_a ? &d->cold_a_words : &d->cold_b_words;
    size_t cold_reserved_end = *cold_slot;
    if (reserved_end > cold_reserved_end || cold_reserve_words > cold_reserved_end - reserved_end)
        goto done_locked;
    size_t cold_reserved_start = cold_reserved_end - cold_reserve_words;
    if (budget.reserved_start != budget.old_used)
        d->arena_a_used = budget.old_used;
    __atomic_store_n(&d->used_words, reserved_end, __ATOMIC_RELAXED);
    __atomic_store_n(cold_slot, cold_reserved_start, __ATOMIC_RELEASE);
    __atomic_store_n(&d->bg_prewarm_words,
                     d->bg_prewarm_words + reserved_words + cold_reserve_words, __ATOMIC_RELAXED);
    dbt_cache_note_end_locked(d, reserved_end);
    if (cold_reserve_words)
        dbt_cold_note_start_locked(d, cold_reserved_start);
    uint16_t *slot_alloc = has_trace_hints ? &d->prewarm_hint_slot : &d->prewarm_next_slot;
    uint16_t tramp_slot_end = (uint16_t)(tramp_slot_base + tramp_slots);
    *slot_alloc = tramp_slot_end;
    d->bg_prewarm_active++;
    const uint64_t saved_gen = d->generation;
    pthread_mutex_unlock(&d->lock);

    /* Phase 3 (unlocked). */
    uint32_t *sync_end = d->cache + budget.reserved_start;
    uint32_t *cold_start = d->cache + cold_reserved_end;
    unsigned emitted_tramps = 0;
    bool staged_ok = bg_prewarm_stage_phase3(
        d, &b, budget.reserved_start, reserved_end, cold_reserved_start, cold_reserved_end,
        tramp_slot_base, tramp_slots, has_trace_hints, budget.trace_on, &sync_end, &cold_start,
        &emitted_tramps);

    /* Phase 4 (re-lock d->lock): unpin, re-verify state, forward any raced collisions, and publish
     * all blocks atomically under one d->lock hold. */
    pthread_mutex_lock(&d->lock);
    d->bg_prewarm_active--;
    const struct memop_table *cur_memops = __atomic_load_n(&d->memops, __ATOMIC_ACQUIRE);
    const bool check_memops = (cur_memops != saved_memops) && cur_memops && cur_memops->n > 0;
    const unsigned cur_nogroup = atomic_load_explicit(&d->nogroup_count, memory_order_relaxed);
    const bool check_nogroup = (cur_nogroup != saved_nogroup) && cur_nogroup > 0;
    memset(ro_used_mask, 0, sizeof(ro_used_mask));
    bool ro_still_ok =
        (!any_ro ||
         ro_immutable_satisfies_mode(d->ro_immutable, &m->source, m->ro_flags, true,
                                     ro_used_mask)) &&
        (!any_relro ||
         relro_immutable_satisfies_mode(d->ro_immutable, &m->source, &m->relro, true,
                                        ro_used_mask));
    bool valid = staged_ok && d->generation == saved_gen && bg_prewarm_space_valid_locked(d, s) &&
                 ro_still_ok;
    if (!valid) {
        if (d->generation == saved_gen) {
            bg_prewarm_rewind_locked(d, budget.old_used, budget.reserved_start, reserved_end,
                                     budget.reserved_start);
            bg_prewarm_rewind_cold_locked(d, in_a, cold_reserved_start, cold_reserved_end,
                                          cold_reserved_end);
            if (*slot_alloc == tramp_slot_end)
                *slot_alloc = tramp_slot_base;
        }
        goto done_locked;
    }
    bg_prewarm_rewind_locked(d, budget.old_used, budget.reserved_start, reserved_end,
                             (size_t)(sync_end - d->cache));
    bg_prewarm_rewind_cold_locked(d, in_a, cold_reserved_start, cold_reserved_end,
                                  (size_t)(cold_start - d->cache));
    if (*slot_alloc == tramp_slot_end && emitted_tramps < tramp_slots)
        *slot_alloc = (uint16_t)(tramp_slot_base + emitted_tramps);

    /* Count publishable (non-collided) blocks and record any live collision target in
     * `b.items[i].tramp` (unused after Phase 3) so we avoid a second hash scan. */
    bool any_collision = false;
    size_t pub_count = 0, pub_guest = 0;
    for (size_t i = 0; i < b.n; i++) {
        unsigned found;
        uint32_t *existing = dbt_table_find_locked(d, b.items[i].e.pc, 0, &found);
        b.items[i].tramp = existing;
        if (existing) {
            any_collision = true;
        } else {
            pub_count++;
            pub_guest += b.items[i].e.nguest;
        }
    }
    if (!pub_count || d->table_count + pub_count > TABLE_LIMIT ||
        d->words_used + pub_guest > WORDS_LIMIT)
        goto done_locked;

    unsigned bits = d->table->bits;
    if (d->table_occupied + pub_count > ((size_t)3 << bits) / 4) {
        while (bits < TABLE_BITS &&
               d->table_occupied - d->table_dead + pub_count > ((size_t)3 << bits) / 4)
            bits++;
        if (!dbt_table_resize(d, bits)) {
            rc = APPINE_ENOMEM;
            goto done_locked;
        }
    }
    if (any_collision)
        bg_prewarm_forward_collisions_locked(d, &b);
    if (emitted_tramps > 0)
        atomic_fetch_add_explicit(&d->prof_tramps, emitted_tramps, memory_order_release);
    dbt_advance_inval_seq(d);
    if (d->threads)
        d->had_peers = true;
    bool any_ro_pub = false;
    size_t published = 0;
    struct retire_batch retire = {.n = 0};
    bool retire_full = false;
    for (size_t i = 0; i < b.n; i++) {
        const struct item *item = &b.items[i];
        if (!item->code)
            continue;
        dbt_perf_map(item->code, 4 * item->e.nhost, item->e.pc);
        struct block *blk = dbt_table_insert(d, item->e.pc, 0, item->code, item->words,
                                             item->e.nguest, item->e.nhost);
        blk->from_disk = 1;
        blk->startup = 1;
        if (item->e.flags & RECORD_FLAG_FAST_LOOP) {
            blk->fast_loop = 1;
            dbt_no_prof_bloom_add(d, item->e.pc);
        }
        if (item->e.flags & RECORD_FLAG_ANY_RO) {
            blk->ro_folded = 1;
            any_ro_pub = true;
        }
        /* If a rare concurrent memop or ungroup hit this PC while Phase 3 ran unlocked, retire it
         * before unlocking so intra-batch links jump through its forwarding stub cleanly. */
        if ((check_memops && find_memop(d, item->e.pc)) ||
            (check_nogroup && dbt_nogroup_bloom_hit(d, item->e.pc) &&
             dbt_nogroup_key(d, item->e.pc))) {
            if (!dbt_retire_add(d, &retire, blk, false))
                retire_full = true;
            continue;
        }
        published++;
    }
    dbt_retire_flush(d, &retire);
    if (retire_full)
        dbt_request_flush(d);
    if (any_ro_pub) {
        d->has_ro_folded = true;
        ro_immutable_mark_used_locked(d->ro_immutable, ro_used_mask);
    }
    *out = published;
done_locked:
    pthread_mutex_unlock(&d->lock);
    batch_free(&b);
    dbt_mapped_release(m);
    return rc;
}

#undef record
#else
void appine_dbt_cache_fingerprint(enum appine_dbt_regs regs, uint64_t out[4])
{
    (void)regs;
    memset(out, 0, 4 * sizeof(*out));
}

size_t appine_dbt_block_count(const struct appine_dbt *d)
{
    (void)d;
    return 0;
}

bool appine_dbt_has_blocks(const struct appine_dbt *d)
{
    (void)d;
    return false;
}

size_t appine_dbt_source_block_count(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    (void)d; (void)s;
    return 0;
}

void appine_dbt_source_block_counts(struct appine_dbt *d, const struct appine_dbt_source *sources,
                                    size_t *counts, size_t n)
{
    (void)d; (void)sources;
    if (counts && n)
        memset(counts, 0, n * sizeof(*counts));
}

void appine_dbt_source_persist_counts(struct appine_dbt *d,
                                      const struct appine_dbt_source *sources,
                                      size_t *total_counts, size_t *new_counts, size_t count)
{
    (void)d; (void)sources;
    if (total_counts && count)
        memset(total_counts, 0, count * sizeof(*total_counts));
    if (new_counts && count)
        memset(new_counts, 0, count * sizeof(*new_counts));
}

bool appine_dbt_source_has_blocks(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    (void)d; (void)s;
    return false;
}

size_t appine_dbt_mark_source_from_disk(struct appine_dbt *d, const struct appine_dbt_source *s)
{
    (void)d; (void)s;
    return 0;
}

int appine_dbt_export_source(struct appine_dbt *d, const struct appine_dbt_source *s,
                             const uint8_t *base, size_t base_len, size_t min_blocks,
                             size_t min_host_bytes, uint8_t **out, size_t *len)
{
    (void)d; (void)s; (void)base; (void)base_len; (void)min_blocks; (void)min_host_bytes;
    if (out) *out = NULL;
    if (len) *len = 0;
    return APPINE_EINVAL;
}

int appine_dbt_export_new_source(struct appine_dbt *d, const struct appine_dbt_source *s,
                                 size_t min_blocks, size_t min_host_bytes, uint8_t **out,
                                 size_t *len)
{
    (void)d; (void)s; (void)min_blocks; (void)min_host_bytes;
    if (out) *out = NULL;
    if (len) *len = 0;
    return APPINE_EINVAL;
}

int appine_dbt_merge_images(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
                            const struct appine_dbt_source *s, enum appine_dbt_regs regs,
                            uint8_t **out, size_t *len)
{
    (void)a; (void)a_len; (void)b; (void)b_len; (void)s; (void)regs;
    if (out) *out = NULL;
    if (len) *len = 0;
    return APPINE_EINVAL;
}

int appine_dbt_import_templates(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                                enum appine_dbt_regs regs, size_t *out)
{
    (void)buf; (void)len; (void)s; (void)regs;
    if (out) *out = 0;
    return APPINE_EINVAL;
}

int appine_dbt_import_mapped_templates(const uint8_t *buf, size_t len, size_t map_len,
                                       bool owns_mmap, const struct appine_dbt_source *s,
                                       enum appine_dbt_regs regs, uint64_t expected_gen,
                                       size_t *out, uint64_t *out_gen)
{
    (void)buf; (void)len; (void)map_len; (void)owns_mmap; (void)s; (void)regs; (void)expected_gen;
    if (out) *out = 0;
    if (out_gen) *out_gen = 0;
    return APPINE_EINVAL;
}

size_t appine_dbt_image_entries(const uint8_t *buf, size_t len)
{
    (void)buf; (void)len;
    return 0;
}

int appine_dbt_validate_image(const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                              enum appine_dbt_regs regs)
{
    (void)buf; (void)len; (void)s; (void)regs;
    return APPINE_EINVAL;
}

int appine_dbt_prewarm_source(struct appine_dbt *d, const struct appine_mmu *mmu,
                              const uint8_t *buf, size_t len, const struct appine_dbt_source *s,
                              size_t *out)
{
    (void)d; (void)mmu; (void)buf; (void)len; (void)s;
    if (out) *out = 0;
    return APPINE_EINVAL;
}

int appine_dbt_prewarm_validated(struct appine_dbt *d, const struct appine_mmu *mmu,
                                 const uint8_t *buf, size_t len,
                                 const struct appine_dbt_source *s, size_t *out)
{
    (void)d; (void)mmu; (void)buf; (void)len; (void)s;
    if (out) *out = 0;
    return APPINE_EINVAL;
}

int appine_dbt_prewarm_mapped(struct appine_dbt *d, const struct appine_dbt_source *s,
                              size_t max_host_bytes, size_t *out)
{
    (void)d; (void)s; (void)max_host_bytes;
    if (out) *out = 0;
    return APPINE_EINVAL;
}

uint64_t appine_dbt_disk_checksum_for_test(const uint8_t *buf, size_t len)
{
    (void)buf; (void)len;
    return 0;
}
#endif
