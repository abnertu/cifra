"""Compute the checksum of a file again. This needs no key.

Usage: fix_checksum.py FILE
"""

import sys
from pathlib import Path

from store_reader import HASH_SIZE, checksum

path = Path(sys.argv[1])
body = path.read_bytes()[:-HASH_SIZE]
path.write_bytes(body + checksum(body))
