# Secure link (fixed-rate, encrypted, erasure-coded)

This folder is the data plane of the link: a fixed-rate, fixed-size, encrypted
UDP sender and the matching receiver.  It is protocol version 8, shared byte
for byte with the Python reference in [`../compare_py`](../compare_py).

```
stdin ─▶ stream ─▶ block build ─▶ seal ─▶ UDP ─▶ open ─▶ reorder window ─▶ stdout
        (bytes)   (k sources +    (one per   diode   (per packet)  (deliver blocks
                   r repairs)      tick)                             in order)
```

- **Byte stream, not messages.** Whatever is written to the sender is sent, in
  order, cut into fixed-size symbols wherever the ticks fall.  The receiver
  writes the recovered bytes to standard output with no framing added.  An
  application that needs record boundaries frames them itself.
- **Constant rate.** One packet leaves at every tick.  When the stream has
  nothing to send, the symbol is a decoy (`T_DUMMY`); encryption makes it
  indistinguishable from data on the wire.
- **Erasure coding.** Every `m` consecutive packets form a block: `k` carry the
  stream, `r = m − k` carry Reed–Solomon repairs, so any `k` of the `m` rebuild
  the block.  The forward channel is `(m, k) = (22, 16)`, the backward `(12, 8)`.
  The repairs are built incrementally, one source's contribution per tick, so
  every tick does the same small amount of work and no tick carries a whole
  block's encoding.
- **One direction (a data diode).** Nothing is acknowledged; loss up to `r` per
  block is repaired, and a larger loss is a hole in the stream.

## Wire format (version 8)

```
packet = HEADER(32) || ChaCha20-Poly1305(symbol) || tag(16)      (fixed size)
HEADER = version(1)=8 || reserved(3)=0 || session_id(16) || counter(8 BE) || masked_gen(4 BE)
symbol = length(2 BE) || type(1) || body || zero pad             type 0 app, 1 key, 2 dummy
```

The 32-byte header puts every field, and the ciphertext, on a 16-byte boundary.
The generation field is XORed with four ChaCha20 keystream bytes under a
per-session mask key, so key-carrying packets cannot be singled out, at the cost
of one cipher block (not an HKDF) per packet.  The header (with the masked
generation) and the true generation are the AEAD's associated data; the nonce is
the counter.  A receiver rejects, before any key work, a packet of the wrong
size, a wrong version, or non-zero reserved bytes.

The mask key is derived without a salt: `HKDF(salt = empty, ikm = session_root,
"udp-link/v8 mask key")`, as in the Python.  This is deliberate: the session
root is already a uniform per-session key (the session id is its salt), so a
salt here would add nothing.  Two consequences to keep in mind.  An empty salt
and the bootstrap packet key's all-zero salt are the same HMAC key, so in the
bootstrap generation the two keys are kept apart by their labels alone, which
must stay distinct.  And the mask key never changes within a session: it is
not refreshed by the key ratchet, so anyone who obtains it can read the
generation numbers of the whole session, though not the data.

This stage uses only the bootstrap generation (`GEN_NONE`): every packet is
sealed under a key derived from the pre-shared key and the two identity keys.
The quantum-safe key exchange and key ratchet are a later stage.

## Keys and roles

Both ends derive their keys from a shared passphrase (`--secret`) and a role
(`--role enclave|external`), exactly as the Python reference's `--secret` mode.
The role fixes the channels: the **external** sends the forward channel and
receives the backward one; the **enclave** does the reverse.  The passphrase is
visible to other users in `ps`; this is a testing convenience, not a key
management scheme.

## Building and the `DEBUG` flag

```sh
make            # production build: no packet statistics compiled in
make DEBUG=1    # debug build: prints statistics on standard error
make clean
```

`make` builds the crypto primitives in [`../primitives`](../primitives) first,
then links `libcrypto.a`.  Run:

```sh
./cdslink --receiver PORT --secret PHRASE --role enclave > out
./cdslink --sender DEST_IP DEST_PORT PPS [CPU] --secret PHRASE --role external < in
```

As before, the production build prints only errors, warnings and the sender's
one-time startup report.  Everything that depends on the traffic — the sender's
end-of-run totals and the receiver's totals on Ctrl-C — is compiled in only with
`DEBUG=1`, because output that depends on what was sent is a side channel.  The
statistics are always *counted* (`sender_stats_t`, `receiver_stats_t`); only the
printing is gated.

## Design notes

- **Uniform per-tick work.** The packet for tick `t+1` is sealed during tick
  `t`, and the block's repairs are accumulated one source at a time, so the time
  a packet leaves does not depend on whether it carries data, a decoy or a
  repair.  The link tests check this with a statistical timing comparison.
- **Skipped ticks are losses, not catch-up.** If the sender is held up and
  misses ticks, it drops them (the counter still advances); the missing symbols
  are a loss the erasure code absorbs, up to `r` per block.
- **Fixed memory.** The sender holds a 256 KiB stream and one block; the
  receiver a reorder window of nine blocks.  Nothing is allocated at run time.
  Secrets and decrypted symbols are zeroed (`secure_zero`) when done: the
  sender's keys, block and stream on stop; the receiver's keys, each opened
  symbol, each delivered slot, and the whole window on stop.
- **Entropy.** The only system call outside the sockets is one `getentropy` for
  the session id, in `sender_start`, never in the data path.

See [`tests/README.md`](tests/README.md) for what the tests check.
