#!/usr/bin/env bash

# Libraries for ref_python/.  pqcrypto (C ML-KEM) is optional for secure_link.py; kyber-py is needed
# by guard_ref.py and the vector generators, and is secure_link.py's fallback.
pip install numpy cryptography pqcrypto kyber-py
