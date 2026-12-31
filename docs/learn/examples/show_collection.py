"""Print what a collection file shows without a password.

Usage: show_collection.py FILE
"""

import sys
from pathlib import Path

from store_reader import check_collection

collection = check_collection(Path(sys.argv[1]))
print(f"collection: {collection.name}, label {collection.label}")
print(f"generation: {collection.generation}")
for item in collection.items:
    print(f"item {item.id}: created {item.created}, modified {item.modified}")
    for value in item.hashes:
        print(f"  attribute hash: {value.hex()}")

    print(f"  sealed meta: {len(item.meta)} bytes")
    print(f"  sealed secret: {len(item.secret)} bytes")
