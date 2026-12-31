"""Find the items that have an attribute. This needs no password.

Usage: guess_attribute.py NAME VALUE FILE
"""

import sys
from pathlib import Path

from store_reader import attribute_hash, check_collection

name, value, file = sys.argv[1:]
collection = check_collection(Path(file))
guess = attribute_hash(collection.index_salt, name.encode(), value.encode())
for item in collection.items:
    if guess in item.hashes:
        print(f"item {item.id} has {name}={value}")
