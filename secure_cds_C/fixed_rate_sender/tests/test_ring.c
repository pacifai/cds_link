/*
 * test_ring.c -- unit tests for include/ring.h: the single-producer,
 * single-consumer ring and the triple-buffered snapshot box that carry
 * key objects, era keys and era snapshots between the peer's threads.
 * Single-threaded checks first, then one producer and one consumer thread
 * (the configuration `make tsan` runs under ThreadSanitizer).
 */

#include <pthread.h>

#include "test_main.h"

#include "ring.h"

typedef struct {
    uint32_t seq;
    uint8_t  pad[28];
} item_t;

/** Items come out in the order they went in; a full ring refuses; an empty ring has nothing. */
static void test_ring_order_and_bounds(void)
{
    item_t storage[4], in, out;
    ring_t r;
    ring_init(&r, storage, 4, sizeof(item_t));
    CHECK(!ring_take(&r, &out));
    for (uint32_t i = 0; i < 4; i++) {
        in.seq = i;
        memset(in.pad, (int)i, sizeof in.pad);
        CHECK(ring_put(&r, &in));
    }
    in.seq = 99;
    CHECK(!ring_put(&r, &in));                      /* full */
    for (uint32_t i = 0; i < 4; i++) {
        CHECK(ring_take(&r, &out));
        CHECK_EQ(out.seq, i);
        CHECK_EQ(out.pad[7], i);
    }
    CHECK(!ring_take(&r, &out));                    /* empty again */
}

/** A taken slot is wiped: the ring keeps no copy of a secret. */
static void test_ring_wipes_taken_slots(void)
{
    item_t storage[2], in, out;
    ring_t r;
    ring_init(&r, storage, 2, sizeof(item_t));
    in.seq = 0xDEADBEEF;
    memset(in.pad, 0xAB, sizeof in.pad);
    CHECK(ring_put(&r, &in));
    CHECK(ring_take(&r, &out));
    CHECK_EQ(out.seq, 0xDEADBEEF);
    const uint8_t *raw = (const uint8_t *)&storage[0];
    for (size_t i = 0; i < sizeof(item_t); i++) {
        if (raw[i] != 0) { CHECK_MSG(false, "taken ring slot byte %zu is 0x%02x (want 0: wiped)", i, raw[i]); break; }
    }
}

/** The ring works across the 32-bit counter wrap. */
static void test_ring_counter_wrap(void)
{
    item_t storage[4], in = {0}, out;
    ring_t r;
    ring_init(&r, storage, 4, sizeof(item_t));
    atomic_store(&r.put_count, UINT32_MAX - 1);
    atomic_store(&r.take_count, UINT32_MAX - 1);
    for (uint32_t i = 0; i < 6; i++) {
        in.seq = i;
        CHECK(ring_put(&r, &in));
        CHECK(ring_take(&r, &out));
        CHECK_EQ(out.seq, i);
    }
}

typedef struct { uint64_t era; uint8_t key[32]; } snap_t;
typedef SNAPSHOT_BOX(snap_t) box_t;

/** Nothing is published before the first write; each write is read back whole; the latest wins. */
static void test_snapshot_box_latest_wins(void)
{
    box_t  box;
    snap_t in, out;
    bool   ok;
    snapshot_box_init(&box);
    snapshot_box_read(&box, &out, ok);
    CHECK(!ok);
    for (uint64_t e = 1; e <= 10; e++) {
        in.era = e;
        memset(in.key, (int)e, sizeof in.key);
        snapshot_box_write(&box, &in);
        snapshot_box_read(&box, &out, ok);
        CHECK(ok);
        CHECK_EQ(out.era, e);
        CHECK_EQ(out.key[31], e);
    }
}

/**
 * The box uses all three buffers, never writes the one a reader has announced,
 * and wipes every buffer but the published one and the announced one, so old
 * eras' keys do not linger.
 */
static void test_snapshot_box_three_buffers_and_wipe(void)
{
    box_t  box;
    snap_t in;
    bool   used[SNAPSHOT_BUFFERS] = {false};
    snapshot_box_init(&box);
    for (uint64_t e = 1; e <= 6; e++) {
        in.era = e;
        memset(in.key, (int)e, sizeof in.key);
        snapshot_box_write(&box, &in);
        int pub = atomic_load(&box.published);
        used[pub] = true;
        for (int i = 0; i < SNAPSHOT_BUFFERS; i++) {
            if (i != pub) {
                snap_t inside;
                snapshot_box_copy_out(&box, i, &inside);
                CHECK_MSG(inside.era == 0 && inside.key[0] == 0,
                          "after era %llu, unpublished buffer %d still holds era %llu",
                          (unsigned long long)e, i, (unsigned long long)inside.era);
            }
        }
    }
    /* A reader still copying an older buffer while the writer publishes twice: the second write
     * needs the third buffer, and the reader's buffer stays whole throughout. */
    int held = atomic_load(&box.published);                   /* holds era 6 */
    atomic_store(&box.reading, held);
    in.era = 7;
    snapshot_box_write(&box, &in);
    int pub7 = atomic_load(&box.published);
    in.era = 8;
    snapshot_box_write(&box, &in);
    int pub8 = atomic_load(&box.published);
    CHECK_MSG(pub7 != held && pub8 != held && pub8 != pub7, "buffers %d, %d, %d: want three different ones",
              held, pub7, pub8);
    snap_t still;
    snapshot_box_copy_out(&box, held, &still);
    CHECK_MSG(still.era == 6, "the buffer being read was wiped or overwritten (era %llu, want 6)",
              (unsigned long long)still.era);
    used[pub7] = used[pub8] = true;
    atomic_store(&box.reading, -1);
    CHECK_MSG(used[0] && used[1] && used[2], "only %d of the 3 buffers were ever used", used[0] + used[1] + used[2]);
}

/* ---- two threads --------------------------------------------------------- */

enum { ITEMS = 200000 };

typedef struct {
    ring_t  *ring;
    uint64_t sum;
    uint32_t count;
    bool     out_of_order;
} consumer_t;

static void *producer(void *arg)
{
    ring_t *r = arg;
    item_t  in = {0};
    for (uint32_t i = 0; i < ITEMS; i++) {
        in.seq = i;
        while (!ring_put(r, &in)) {
            sched_yield();
        }
    }
    return NULL;
}

static void *consumer(void *arg)
{
    consumer_t *c = arg;
    item_t      out;
    uint32_t    expect = 0;
    while (expect < ITEMS) {
        if (ring_take(c->ring, &out)) {
            if (out.seq != expect) {
                c->out_of_order = true;
            }
            c->sum += out.seq;
            c->count++;
            expect++;
        } else {
            sched_yield();
        }
    }
    return NULL;
}

/** One producer and one consumer: every item arrives, once, in order. */
static void test_ring_two_threads(void)
{
    static item_t storage[16];
    ring_t     r;
    consumer_t c = { &r, 0, 0, false };
    ring_init(&r, storage, 16, sizeof(item_t));
    pthread_t p, q;
    pthread_create(&p, NULL, producer, &r);
    pthread_create(&q, NULL, consumer, &c);
    pthread_join(p, NULL);
    pthread_join(q, NULL);
    CHECK_EQ(c.count, ITEMS);
    CHECK(!c.out_of_order);
    CHECK(c.sum == (uint64_t)ITEMS * (ITEMS - 1) / 2);
}

typedef struct {
    box_t   *box;
    uint64_t reads, torn, ok_reads;
    _Atomic bool *stop;
} reader_t;

static void *writer(void *arg)
{
    box_t *box = arg;
    snap_t in;
    for (uint64_t e = 1; e <= 20000; e++) {
        in.era = e;
        memset(in.key, (int)(e & 0xFF), sizeof in.key);
        snapshot_box_write(box, &in);
    }
    return NULL;
}

static void *reader(void *arg)
{
    reader_t *rd = arg;
    snap_t    out;
    bool      ok;
    while (!atomic_load(rd->stop)) {
        snapshot_box_read(rd->box, &out, ok);
        rd->reads++;
        if (ok) {
            rd->ok_reads++;
            for (size_t i = 0; i < sizeof out.key; i++) {
                if (out.key[i] != (uint8_t)(out.era & 0xFF)) {
                    rd->torn++;
                    break;
                }
            }
        }
    }
    return NULL;
}

/** A reader never sees a torn snapshot while the writer publishes continuously. */
static void test_snapshot_box_two_threads(void)
{
    static box_t box;
    _Atomic bool stop = false;
    reader_t rd = { &box, 0, 0, 0, &stop };
    snapshot_box_init(&box);
    pthread_t w, r;
    pthread_create(&r, NULL, reader, &rd);
    pthread_create(&w, NULL, writer, &box);
    pthread_join(w, NULL);
    atomic_store(&stop, true);
    pthread_join(r, NULL);
    CHECK(rd.ok_reads > 0);
    CHECK_EQ(rd.torn, 0);
    snap_t out; bool ok;
    snapshot_box_read(&box, &out, ok);
    CHECK(ok);
    CHECK_EQ(out.era, 20000);
}

static const test_case_t tests[] = {
    TEST(test_ring_order_and_bounds),
    TEST(test_ring_wipes_taken_slots),
    TEST(test_ring_counter_wrap),
    TEST(test_snapshot_box_latest_wins),
    TEST(test_snapshot_box_three_buffers_and_wipe),
    TEST(test_ring_two_threads),
    TEST(test_snapshot_box_two_threads),
};

TEST_MAIN(tests)
