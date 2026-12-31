"""Write another memory cost into the first slot of a key file, as an attacker would.

Usage: set_cost.py MIB FILE...

The program also computes the checksum again. It cannot compute the MAC, because it
has no key.
"""

import sys
from pathlib import Path

from store_reader import HASH_SIZE, checksum

# The slot starts at byte 35, with four bytes of passes.
MEMORY = 39

memory, *files = sys.argv[1:]
for file in files:
    path = Path(file)
    body = path.read_bytes()[:-HASH_SIZE]
    body = body[:MEMORY] + int(memory).to_bytes(4, "little") + body[MEMORY + 4 :]
    path.write_bytes(body + checksum(body))
