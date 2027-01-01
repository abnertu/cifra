"""Print what a keyring file of gnome-keyring shows without a password.

Usage: show_old_keyring.py FILE
"""

import struct
import sys
from pathlib import Path


class Reader:
    """The fields of docs/gnome-keyring-file.md, one after the other."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def take(self, size: int) -> bytes:
        """The next bytes."""
        found, self.data = self.data[:size], self.data[size:]

        return found

    def number(self) -> int:
        """An integer of 4 bytes."""
        return struct.unpack(">I", self.take(4))[0]

    def text(self) -> str:
        """A text with its length before it."""
        return self.take(self.number()).decode()


file = Reader(Path(sys.argv[1]).read_bytes())
# The magic and the version.
file.take(20)
print(f"label: {file.text()}")
# The times, the flags and the lock timeout.
file.take(24)
print(f"passes of the password hash: {file.number()}")
# The salt and the reserved fields.
file.take(24)
for _ in range(file.number()):
    print(f"item {file.number()}: type {file.number()}")
    for _ in range(file.number()):
        name, is_number = file.text(), file.number()
        value = file.number() if is_number else file.text()
        print(f"  {name}: {value}")

print(f"encrypted part: {file.number()} bytes")
