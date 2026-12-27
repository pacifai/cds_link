/*
 * link_model.h -- the C model of the fixed-rate links (edge/tests/engine_io_links.c), as
 * tb_fixed_rate_link.cpp uses it: one receive handle with its two links, the era-key link from
 * the engine to the receive diode and the key-object link back, and each message as the bytes
 * that cross.
 *
 * The model's messages are structures, era_key_t and key_object_t.  The functions here pack a
 * structure's fields in order, with no padding and the integers little-endian:
 *
 *   an era key     run_id (16) || era (8) || key (32)
 *   a key object   run_id (16) || peer_root (32) || run_epoch (8) || heard_counter (8) ||
 *                  kind (1) || num (8) || length (2) || bytes (KEY_OBJ_MAX_BYTES)
 *
 * engine_io_take_key_object also dates an object unless its heard_counter is UINT64_MAX; a
 * testbench that wants the bytes back as it put them sets those eight bytes to 0xFF.
 */

#ifndef LINK_MODEL_H
#define LINK_MODEL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Starts the model again: both links idle, every queue empty. */
void link_model_init(void);

/* One slot boundary of the receive diode: each link carries its oldest message, if it has one. */
void link_model_slot(void);

/* The lengths of the two messages, and of the four queues. */
unsigned link_model_key_bytes(void);
unsigned link_model_object_bytes(void);
unsigned link_model_key_send_queue(void);      /* the engine's queue of era keys            */
unsigned link_model_key_recv_queue(void);      /* the receive diode's queue of era keys     */
unsigned link_model_object_send_queue(void);   /* the receive diode's queue of key objects  */
unsigned link_model_object_recv_queue(void);   /* the engine's queue of key objects         */
unsigned link_model_heard_offset(void);        /* where heard_counter is in a key object    */

/* The era-key link: the engine puts (engine_io_put_era_key), the receive diode takes (ring_take). */
bool     link_model_put_key(const uint8_t *message);
bool     link_model_take_key(uint8_t *message);
uint64_t link_model_keys_lost(void);

/* The key-object link: the receive diode puts (ring_put), the engine takes (engine_io_take_key_object). */
bool     link_model_put_object(const uint8_t *message);
bool     link_model_take_object(uint8_t *message);
uint64_t link_model_objects_lost(void);

/*
 * The snapshot link, from the engine to the transmit diode, for tb_snapshot_link.cpp.  A
 * snapshot's bytes are
 *
 *   era (8) || data_key (32) || next_key (32) || for each key frame: its length (2) || its bytes
 *
 * which is the count that the model's snapshot_pieces makes.
 */

/* Starts the model's transmit handle again: nothing waiting, crossing or delivered. */
void link_model_tx_init(void);

/* One slot boundary of the transmit diode: one piece crosses, and the snapshot is delivered with its last. */
void link_model_tx_slot(void);

unsigned link_model_snapshot_bytes_max(void);
unsigned link_model_piece_bytes(void);

/* The engine publishes a snapshot (engine_io_publish_snapshot). */
void link_model_publish(const uint8_t *bytes, unsigned length);

/* The transmit diode reads the latest snapshot that has crossed (snapshot_box_read). */
bool link_model_take_snapshot(uint8_t *bytes, unsigned *length);

/* Snapshots replaced in the engine's queue before they were sent. */
uint64_t link_model_replaced(void);

#ifdef __cplusplus
}
#endif

#endif /* LINK_MODEL_H */
