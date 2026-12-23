"""Demonstrates an accepted flaw: a holder of K0 can change delivered application data.

Exit status 0 means the attack succeeded: the receiver's rule passed the block and the
delivered row differs from the sender's.

The rule under attack (SPEC/PROTOCOL-edge.md 4.2 step 5): deliver application data only
from a block in which no data row or repair opened under K0.  K0 is the bootstrap key,
which a thief of one end's long-term keys holds; data rows and repairs are sealed under
an era key K_g, which the thief does not hold.

Why the rule is not enough: key rows are always sealed under K0, and the Reed-Solomon
decoder uses them.  When a data row is lost, the decoder rebuilds it as a linear
combination of the k lowest-numbered rows it has, key rows included.  So changing a key
row changes the rebuilt data row, by an amount that depends only on the code.

The attack, on one block of the forward preset (k = 16, m = 22, one key row, 976-byte
symbols):

1. Drop data row 5, so the receiver must rebuild it.
2. Replace key row 0 by the genuine one XOR (the wanted change / the weight key row 0
   has in rebuilt row 5).  Holding K0 lets the attacker read the genuine row and seal
   the replacement.
3. The block passes the rule, since the only forged row is a key row.  Rebuilt row 5
   reads "PAY 900 TO MALLO" where the sender wrote "PAY 100 TO ALICE"; the other data
   rows are unchanged.

The attacker needs only the XOR of the old and new text, not the old text itself.  This
script shows that alteration.  It does not show the stronger variant of 5.6: on an idle
link the dropped row is a decoy, whose contents are public, so the attacker can make the
rebuilt row any application data it chooses.

What is modelled: the real RSCode and symbol layout of ref_python/secure_link.py.  There
is no encryption: which key sealed a row is a label, and the attacker's power is to
replace a row labelled K0.  What the receiver makes of the forged key row is not modelled.

This is the concrete counterpart of `current_rule_unsound` in CdsLink/Delivery.lean,
which proves the same with a single XOR parity; `fixed_rule_sound` there proves a
receiver-only fix.  The flaw is documented in formal/README.md (finding 1) and
SPEC/PROTOCOL-edge.md 5.6.

    python3 -I formal/scripts/k0_keyrow_malleability.py ref_python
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
