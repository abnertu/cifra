"""Print each field of a key file. This needs no password.

Usage: show_keys.py FILE
"""

import sys
from pathlib import Path

from store_reader import check_key_file

key_file = check_key_file(Path(sys.argv[1]))
print(f"store ID: {key_file.store_id.hex()}")
print(f"generation: {key_file.generation}")
for number, slot in enumerate(key_file.slots, start=1):
    print(f"slot {number}: {slot.memory} MiB, passes {slot.passes}")
    print(f"  salt: {slot.salt.hex()}")
    print(f"  nonce: {slot.nonce.hex()}")
    print(f"  sealed master key: {slot.sealed.hex()}")

print(f"MAC: {key_file.mac.hex()}")
