"""Measure how many passwords one core can try in a second.

Usage: guess.py

Each line has another cost of Argon2id. The program guesses one password at a time.
"""

import time

from store_reader import password_hash

SALT = bytes(16)
SECONDS = 2

for memory, passes in ((8, 1), (64, 3), (256, 3)):
    guesses = 0
    start = time.monotonic()
    while (elapsed := time.monotonic() - start) < SECONDS:
        password_hash(f"guess {guesses}".encode(), SALT, passes, memory)
        guesses += 1

    print(f"{memory} MiB, passes {passes}: {guesses / elapsed:.1f} guesses in a second")
