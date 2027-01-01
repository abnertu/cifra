"""A writer of the keyring file of gnome-keyring.

It follows docs/gnome-keyring-file.md and shares no code with the crate `legacy`.
It also makes files that gnome-keyring never writes.
"""

import hashlib
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"GnomeKeyring\n\r\0\n"
NO_STRING = 0xFFFFFFFF
SALT = b"saltsalt"


@dataclass
class OldItem:
    """An item of the file. A value that is a number makes an attribute of that kind."""

    id: int
    label: bytes | None = b"label"
    secret: bytes | None = b"synthetic"
    attributes: list[tuple[bytes | None, bytes | int | None]] = field(default_factory=list)
    kind: int = 0
    created: int = 1_700_000_000
    modified: int = 1_700_000_001
    access: int = 0
    reserved: int = 0


def number(*values: int) -> bytes:
    """The values in 4 bytes each."""
    return struct.pack(f">{len(values)}I", *values)


def string(value: bytes | None) -> bytes:
    """A string with its length, or the mark for no string."""
    return number(NO_STRING) if value is None else number(len(value)) + value


def derive(password: bytes, salt: bytes, iterations: int) -> Cipher[modes.CBC]:
    """The cipher of a file."""
    digest = password + salt
    for _ in range(iterations):
        digest = hashlib.sha256(digest).digest()

    return Cipher(algorithms.AES(digest[:16]), modes.CBC(digest[16:]))


def write_item(item: OldItem) -> bytes:
    """The decrypted part of one item."""
    parts = [
        string(item.label),
        string(item.secret),
        struct.pack(">QQ", item.created, item.modified),
        string(None),
        number(item.reserved, 0, 0, 0, len(item.attributes)),
    ]
    for name, value in item.attributes:
        kind = number(1, value) if isinstance(value, int) else number(0) + string(value)
        parts += [string(name), kind]

    line = number(7) + string(b"app") + string(b"/bin/app") + string(None) + number(0)
    parts += [number(item.access), line * item.access]

    return b"".join(parts)


def write(
    items: list[OldItem],
    password: bytes,
    iterations: int = 2000,
    *,
    claim: int | None = None,
    timeout: int = 0,
    end: bytes = b"",
) -> bytes:
    """A file with the items. `claim` is the number of iterations that the file asks for."""
    plain = b"".join(map(write_item, items)) + end
    plain += bytes(-len(plain) % 16)
    encryptor = derive(password, SALT, iterations).encryptor()
    checksum = hashlib.md5(plain, usedforsecurity=False).digest()
    encrypted = encryptor.update(checksum + plain) + encryptor.finalize()
    heads = b"".join(number(item.id, item.kind, 0) for item in items)

    return b"".join(
        [
            MAGIC,
            bytes(4),
            string(b"Login"),
            struct.pack(">QQ", 111, 222),
            number(0, timeout, claim or iterations),
            SALT,
            number(0, 0, 0, 0, len(items)),
            heads,
            string(encrypted),
        ]
    )
