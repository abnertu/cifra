"""Change one byte in the sealed secret of the first item, as a decayed disk would.

Usage: change_byte.py FILE
"""

import sys
from pathlib import Path

from store_reader import check_collection

path = Path(sys.argv[1])
collection = check_collection(path)
item = collection.items[0]
place = collection.data.index(item.secret)
data = bytearray(collection.data)
data[place] ^= 1
path.write_bytes(data)

print(f"changed byte {place}, in the secret of item {item.id}")
