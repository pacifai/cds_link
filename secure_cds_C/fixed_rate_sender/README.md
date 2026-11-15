# Fixed-Rate Sender (and receiver)

This folder implements a fixed-rate, fixed packet-size sender (and associated receiver).
Data is staged to the sender through a first-in first-out (FIFO) data structure:
-  Data arrives at the FIFO and is staged one tick ahead of transmission.
  - This avoid a correlation between data processing and transmission.
- Data is sent at every tick.
  - If nothing is queue for a transmission, a dummy packet of all zeroes is used instead.
  - It is expect that an encryption layer will render the dummy indistinguishable from data packets.
- Data is transmitted over UDP in a single direction (i.e., *a data diode*).
