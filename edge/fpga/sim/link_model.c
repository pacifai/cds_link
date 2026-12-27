/*
 * link_model.c -- see link_model.h.  It sets up one receive handle of the C model
 * (edge/tests/engine_io_links.c) with the rings the model's receive diode uses, and turns each
 * message into bytes and back.
 */

#define ENGINE_IO_LINKS   /* peer.h then takes the model's handles, not the threads' */

#include <string.h>

#include "bytes.h"
#include "constants.h"
#include "engine_io.h"
#include "engine_io_links.h"
#include "peer.h"   /* OBJECT_RING_SLOTS, KEY_RING_SLOTS */

#include "link_model.h"

enum {
    KEY_BYTES    = RUN_ID_BYTES + 8 + 32,
    HEARD_OFFSET = RUN_ID_BYTES + 32 + 8,
    OBJECT_BYTES = HEARD_OFFSET + 8 + 1 + 8 + 2 + KEY_OBJ_MAX_BYTES
};

static receiver_t     receiver;   /* the model reads three of its fields; nothing here runs it */
static engine_io_tx_t tx;
static engine_io_rx_t rx;
static ring_t         keys, objects;
static era_key_t      key_slots[KEY_RING_SLOTS];
static key_object_t   object_slots[OBJECT_RING_SLOTS];
static uint64_t       model_now_ns;

void link_model_init(void)
{
    memset(&receiver, 0, sizeof receiver);
    memset(&tx, 0, sizeof tx);
    memset(key_slots, 0, sizeof key_slots);
    memset(object_slots, 0, sizeof object_slots);
    ring_init(&keys, key_slots, KEY_RING_SLOTS, sizeof(era_key_t));
    ring_init(&objects, object_slots, OBJECT_RING_SLOTS, sizeof(key_object_t));
    model_now_ns = 0;
    engine_io_links_rx_init(&rx, &keys, &objects, &receiver, &tx, 1000, model_now_ns);
}

void link_model_slot(void)
{
    model_now_ns += LINK_SLOT_NS;
    engine_io_links_rx_tick(&rx, model_now_ns);   /* exactly one slot boundary */
}

unsigned link_model_key_bytes(void) { return KEY_BYTES; }
unsigned link_model_object_bytes(void) { return OBJECT_BYTES; }
unsigned link_model_key_send_queue(void) { return LINKS_QUEUE_MAX; }
unsigned link_model_key_recv_queue(void) { return rx.key_cap; }
unsigned link_model_object_send_queue(void) { return OBJECT_RING_SLOTS; }
unsigned link_model_object_recv_queue(void) { return rx.object_cap; }
unsigned link_model_heard_offset(void) { return HEARD_OFFSET; }

static void store_le(uint8_t *out, uint64_t value, unsigned bytes)
{
    for (unsigned n = 0; n < bytes; n++) {
        out[n] = (uint8_t)(value >> (8 * n));
    }
}

static uint64_t load_le(const uint8_t *in, unsigned bytes)
{
    uint64_t value = 0;
    for (unsigned n = 0; n < bytes; n++) {
        value |= (uint64_t)in[n] << (8 * n);
    }
    return value;
}

static void key_from_bytes(era_key_t *key, const uint8_t *message)
{
    memset(key, 0, sizeof *key);
    memcpy(key->run_id, message, RUN_ID_BYTES);
    key->era = load_le(message + RUN_ID_BYTES, 8);
    memcpy(key->key, message + RUN_ID_BYTES + 8, 32);
}

static void key_to_bytes(uint8_t *message, const era_key_t *key)
{
    memcpy(message, key->run_id, RUN_ID_BYTES);
    store_le(message + RUN_ID_BYTES, key->era, 8);
    memcpy(message + RUN_ID_BYTES + 8, key->key, 32);
}

static void object_from_bytes(key_object_t *object, const uint8_t *message)
{
    const uint8_t *p = message;
    memset(object, 0, sizeof *object);
    memcpy(object->run_id, p, RUN_ID_BYTES);
    p += RUN_ID_BYTES;
    memcpy(object->peer_root, p, 32);
    p += 32;
    object->run_epoch = load_le(p, 8);
    p += 8;
    object->heard_counter = load_le(p, 8);
    p += 8;
    object->kind = *p++;
    object->num  = load_le(p, 8);
    p += 8;
    object->length = (uint16_t)load_le(p, 2);
    p += 2;
    memcpy(object->bytes, p, KEY_OBJ_MAX_BYTES);
}

static void object_to_bytes(uint8_t *message, const key_object_t *object)
{
    uint8_t *p = message;
    memcpy(p, object->run_id, RUN_ID_BYTES);
    p += RUN_ID_BYTES;
    memcpy(p, object->peer_root, 32);
    p += 32;
    store_le(p, object->run_epoch, 8);
    p += 8;
    store_le(p, object->heard_counter, 8);
    p += 8;
    *p++ = object->kind;
    store_le(p, object->num, 8);
    p += 8;
    store_le(p, object->length, 2);
    p += 2;
    memcpy(p, object->bytes, KEY_OBJ_MAX_BYTES);
}

bool link_model_put_key(const uint8_t *message)
{
    era_key_t key;
    key_from_bytes(&key, message);
    return engine_io_put_era_key(&rx, &key);
}

bool link_model_take_key(uint8_t *message)
{
    era_key_t key;
    if (!ring_take(&keys, &key)) {
        return false;
    }
    key_to_bytes(message, &key);
    return true;
}

uint64_t link_model_keys_lost(void) { return rx.keys_lost; }

bool link_model_put_object(const uint8_t *message)
{
    static key_object_t object;
    object_from_bytes(&object, message);
    return ring_put(&objects, &object);
}

bool link_model_take_object(uint8_t *message)
{
    static key_object_t object;
    if (!engine_io_take_key_object(&rx, &object)) {
        return false;
    }
    object_to_bytes(message, &object);
    return true;
}

uint64_t link_model_objects_lost(void) { return rx.objects_lost; }

/* ------------------------------------------------------------------------ */
/* The snapshot link                                                        */
/* ------------------------------------------------------------------------ */

static sender_t       sender;    /* the model reads its counter and era, and raises its limit */
static era_box_t      box;       /* the transmit diode's side of the link */
static engine_io_tx_t snapshot_tx;
static uint64_t       tx_now_ns;

void link_model_tx_init(void)
{
    memset(&sender, 0, sizeof sender);
    snapshot_box_init(&box);
    tx_now_ns = 0;
    engine_io_links_tx_init(&snapshot_tx, &box, &sender, tx_now_ns);
}

void link_model_tx_slot(void)
{
    tx_now_ns += LINK_SLOT_NS;
    engine_io_links_tx_tick(&snapshot_tx, tx_now_ns);   /* exactly one slot boundary */
}

unsigned link_model_snapshot_bytes_max(void)
{
    return 8 + 32 + 32 + CAROUSEL_FRAGS_MAX * (2 + FRAG_BODY_BYTES_MAX);
}

unsigned link_model_piece_bytes(void) { return LINK_PIECE_BYTES; }

void link_model_publish(const uint8_t *bytes, unsigned length)
{
    static era_snapshot_t snapshot;
    const uint8_t        *p = bytes, *end = bytes + length;
    memset(&snapshot, 0, sizeof snapshot);
    snapshot.era = load_le(p, 8);
    p += 8;
    memcpy(snapshot.data_key, p, 32);
    p += 32;
    memcpy(snapshot.next_key, p, 32);
    p += 32;
    while (p < end && snapshot.frag_count < CAROUSEL_FRAGS_MAX) {
        uint16_t frag_len = (uint16_t)load_le(p, 2);
        p += 2;
        snapshot.frag_len[snapshot.frag_count] = frag_len;
        memcpy(snapshot.frags[snapshot.frag_count], p, frag_len);
        p += frag_len;
        snapshot.frag_count++;
    }
    engine_io_publish_snapshot(&snapshot_tx, &snapshot);
}

bool link_model_take_snapshot(uint8_t *bytes, unsigned *length)
{
    static era_snapshot_t snapshot;
    bool                  ok;
    snapshot_box_read(&box, &snapshot, ok);
    if (!ok) {
        return false;
    }
    uint8_t *p = bytes;
    store_le(p, snapshot.era, 8);
    p += 8;
    memcpy(p, snapshot.data_key, 32);
    p += 32;
    memcpy(p, snapshot.next_key, 32);
    p += 32;
    for (unsigned i = 0; i < snapshot.frag_count; i++) {
        store_le(p, snapshot.frag_len[i], 2);
        p += 2;
        memcpy(p, snapshot.frags[i], snapshot.frag_len[i]);
        p += snapshot.frag_len[i];
    }
    *length = (unsigned)(p - bytes);
    return true;
}

uint64_t link_model_replaced(void) { return snapshot_tx.replaced; }
