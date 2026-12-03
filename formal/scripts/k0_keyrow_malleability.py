"""A holder of K0 rewrites application data in an FEC-rebuilt block by forging a key row.

The concrete counterpart of CdsLink/Delivery.lean `current_rule_unsound`, with the real
Reed-Solomon code and the forward preset (k = 16, m = 22, one key row, 976-byte symbols).
It uses the reference RSCode and symbol layout from ref_python/secure_link.py and does no
cryptography: the attacker's only power is the one K0 gives, to seal any symbol it likes
at a key row (and to read the genuine one), plus dropping one packet.

Here the attacker shifts data it cannot read.  On an idle link the dropped data row is a
decoy, whose contents are public, so the same shift can make the rebuilt row any
application data the attacker chooses: injection, not only alteration (SPEC/PROTOCOL-edge.md 5.6).

    ~/.venvs/cds-vectors/bin/python3 -I formal/scripts/k0_keyrow_malleability.py ref_python
"""
import sys

sys.path.insert(0, sys.argv[1])
import secure_link as sl  # noqa: E402

k, m, payload, key_rows = 16, 22, 976, 1
rs = sl.RSCode(k, m)

# The sender's block in a keyed era: row 0 a key frame (under K0), rows 1..15 data and
# the 6 repairs (under K_g).
rows = [sl.make_symbol(bytes([sl.K_EK]) + bytes(40), sl.T_KEY, payload)]
for j in range(1, k):
    rows.append(sl.make_symbol(f"row {j:2d}: PAY 100 TO ALICE".encode(), sl.T_APP, payload))
coded = rs.encode(rows)
label = {i: ("K0" if i < key_rows else "K_g") for i in range(m)}

# The attacker drops data row 5, so the receiver must decode, and replaces key row 0.
target = 5
received = {i: coded[i] for i in range(m) if i != target}
use = sorted(received)[:k]                      # rs_decode / RSCode.decode: lowest indices first
A = [([1 if j == i else 0 for j in range(k)] if i < k else rs.C[i - k]) for i in use]
weight = sl._gf_mat_inv(A)[target][use.index(0)]   # how much key row 0 counts in rebuilt row 5

old, new = b"PAY 100 TO ALICE", b"PAY 900 TO MALLO"
at = 3 + len(b"row  5: ")
want = bytearray(payload)
for t, (a, b) in enumerate(zip(old, new)):
    want[at + t] = a ^ b                        # the change to make in row 5's plaintext
scale = sl.gf_inv(weight)
received[0] = bytes(x ^ sl._gf_mul(scale, d) for x, d in zip(coded[0], want))   # sealed under K0

# The receiver's rule (SPEC/PROTOCOL-edge.md 4.2 step 5): deliver if no data row or repair opened under K0.
passes = all(label[i] == "K_g" for i in received if i >= key_rows)
out = rs.decode(received)
typ, body = sl.parse_symbol(out[target])

print("key row 0 used by the decoder:", 0 in use, "  weight in row 5:", weight)
print("block passes the K0 rule:     ", passes)
print("sender's row 5:  ", sl.parse_symbol(rows[target])[1])
print("delivered row 5: ", body, "(type", typ, ")")
print("other data rows unchanged:    ", all(out[j] == rows[j] for j in range(key_rows, k) if j != target))
sys.exit(0 if (passes and body != sl.parse_symbol(rows[target])[1]) else 1)
