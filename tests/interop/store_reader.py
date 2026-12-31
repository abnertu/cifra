"""A second reader of the store format, written from docs/format.md alone.

It shares no code and no libsodium with the daemon, so a fault of one reader or
an unclear sentence of the document shows as a difference between the two.

`read_store` reads a whole store, `read_key_file` one key file, and `check` runs
the checks that need no key.
"""

import errno
import hmac
import os
import stat
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import blake2b
from itertools import pairwise
from pathlib import Path
from typing import Literal

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import ChaCha20_Poly1305

KEYS_MAGIC = bytes.fromhex("894F504B0D0A1A0A")
COLLECTION_MAGIC = bytes.fromhex("894F50430D0A1A0A")
VERSION = 1
SUFFIX = ".collection"

HEAD_SIZE = 10
HASH_SIZE = 32
TAG_SIZE = 16
NONCE_SIZE = 24
BLOCK = 64
# The errors that a damaged file or its mode gives. Another one says nothing about the file.
UNREADABLE = (errno.EACCES, errno.EIO, errno.EUCLEAN, errno.EBADMSG)
SMALLEST_FILE = HEAD_SIZE + 2 * HASH_SIZE
KEYS_CAP = 24_579
COLLECTION_CAP = 64 * 1024 * 1024

PASSWORD_SIZES = range(1, 1024 + 1)
SLOTS = range(1, 8 + 1)
PASSES = range(3, 10 + 1)
MEMORY = range(64, 1024 + 1)
COUNTERS = range(1, 2**64 - 1)
NAME_SIZES = range(1, 64 + 1)
NAME_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
LABEL_SIZES = range(1024 + 1)
ITEMS = range(65_536 + 1)
ATTRIBUTES = range(64 + 1)
ATTRIBUTE_NAME_SIZES = range(256 + 1)
ATTRIBUTE_VALUE_SIZES = range(4096 + 1)
VALUE_SIZES = range(1_048_576 + 1)
META_SIZES = range(80, 279_888 + 1)
SECRET_SIZES = range(80, 1_048_912 + 1)

META = 1
SECRET = 2

type Reason = Literal[
    "length",
    "unreadable",
    "magic",
    "version",
    "checksum",
    "limit",
    "cost",
    "order",
    "text",
    "foreign",
    "password",
    "mac",
    "sealed",
    "index",
]


class StoreError(Exception):
    """A store that the reader does not open."""


class Refused(StoreError):
    """A file that breaks a rule of the format."""

    def __init__(self, reason: Reason, file: str) -> None:
        super().__init__(f"{file}: {reason}")
        self.reason: Reason = reason
        self.file = file


class MissingKeyFile(StoreError):
    """The store has no `keys` and no usable `keys.copy`."""


class NoResources(StoreError):
    """The system gave no memory for the password hash. The password can be right."""


class UnsafeDirectory(StoreError):
    """Another user owns the directory of the store or has access to it."""


class _Fault(Exception):
    """A broken rule, before `_refusing` adds the name of the file."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason)
        self.reason: Reason = reason


@contextmanager
def _refusing(file: str) -> Iterator[None]:
    """Turn a fault into the refusal of this file."""
    try:
        yield
    except _Fault as fault:
        raise Refused(fault.reason, file) from None
    except OSError as error:
        if error.errno in UNREADABLE:
            raise Refused("unreadable", file) from None

        raise


def _demand(condition: bool, reason: Reason) -> None:
    """Refuse the file with this reason unless the condition holds."""
    if not condition:
        raise _Fault(reason)


# The parsed files


@dataclass(frozen=True)
class Slot:
    """The master key, sealed with the key of one password."""

    passes: int
    memory: int
    salt: bytes
    nonce: bytes
    sealed: bytes


@dataclass(frozen=True)
class KeyFile:
    """A key file that passed the checks without a key."""

    store_id: bytes
    generation: int
    slots: tuple[Slot, ...]
    mac: bytes
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class SealedItem:
    """An item with its two parts still sealed."""

    id: int
    created: int
    modified: int
    hashes: tuple[bytes, ...]
    meta_nonce: bytes
    meta: bytes = field(repr=False)
    secret_nonce: bytes
    secret: bytes = field(repr=False)


@dataclass(frozen=True)
class SealedCollection:
    """A collection file that passed the checks without a key."""

    store_id: bytes
    file_id: int
    generation: int
    created: int
    modified: int
    index_salt: bytes
    next_id: int
    name: str
    label: str
    items: tuple[SealedItem, ...]
    mac: bytes
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class Item:
    """An open item."""

    id: int
    created: int
    modified: int
    hashes: tuple[bytes, ...]
    label: str
    attributes: dict[str, str]
    content_type: str
    value: bytes = field(repr=False)


@dataclass(frozen=True)
class Collection:
    """An open collection."""

    store_id: bytes
    file_id: int
    generation: int
    created: int
    modified: int
    index_salt: bytes
    next_id: int
    name: str
    label: str
    items: tuple[Item, ...]


@dataclass(frozen=True)
class OtherKeyFile:
    """The state of the key file that the reader did not use."""

    state: Literal["same", "differs", "missing", "refused"]
    reason: Reason | None = None


@dataclass(frozen=True)
class Store:
    """An open store."""

    key_file: KeyFile
    used: Literal["keys", "keys.copy"]
    other: OtherKeyFile
    collections: dict[str, Collection]


# The primitives


def password_hash(password: bytes, salt: bytes, passes: int, memory: int) -> bytes:
    """`PWHASH`. The memory is in MiB."""
    try:
        return hash_secret_raw(
            password,
            salt,
            time_cost=passes,
            memory_cost=memory * 1024,
            parallelism=1,
            hash_len=32,
            type=Type.ID,
            version=0x13,
        )
    except HashingError as error:
        raise NoResources(str(error)) from error


def unseal(key: bytes, nonce: bytes, associated: bytes, sealed: bytes) -> bytes | None:
    """The plain text of `SEAL`, or nothing when the tag is wrong."""
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(associated)
    try:
        return cipher.decrypt_and_verify(sealed[:-TAG_SIZE], sealed[-TAG_SIZE:])
    except ValueError:
        return None


def subkey(master_key: bytes, context: bytes, number: int) -> bytes:
    """`KDF`."""
    return blake2b(
        key=master_key,
        digest_size=32,
        salt=number.to_bytes(8, "little") + bytes(8),
        person=context + bytes(8),
    ).digest()


def mac(key: bytes, message: bytes) -> bytes:
    """`MAC`."""
    return blake2b(message, key=key, digest_size=32).digest()


def checksum(message: bytes) -> bytes:
    """`H`."""
    return blake2b(message, digest_size=32).digest()


def attribute_hash(index_salt: bytes, name: bytes, value: bytes) -> bytes:
    """The attribute hash, which is `INDEX` over the encoded attribute."""
    message = struct.pack("<H", len(name)) + name + struct.pack("<H", len(value)) + value

    return blake2b(message, key=index_salt, digest_size=32).digest()


def remove_padding(padded: bytes) -> bytes:
    """The text that `PAD` got. Refuse each form that `PAD` does not make."""
    _demand(len(padded) > 0 and len(padded) % BLOCK == 0, "sealed")
    marked = padded.rstrip(b"\x00")
    _demand(marked.endswith(b"\x80") and len(marked) > len(padded) - BLOCK, "sealed")

    return marked[:-1]


# The parser


class _Cursor:
    """Takes fields from bytes. Missing or left bytes are a fault with one reason."""

    def __init__(self, data: bytes, reason: Reason) -> None:
        self._data = data
        self._place = 0
        self._reason: Reason = reason

    def take(self, size: int) -> bytes:
        """The next bytes."""
        _demand(size <= len(self._data) - self._place, self._reason)
        self._place += size

        return self._data[self._place - size : self._place]

    def number(self, size: int) -> int:
        """The next integer."""
        return int.from_bytes(self.take(size), "little")

    def bounded(self, size: int, allowed: range, reason: Reason) -> int:
        """The next integer, which must be in the range."""
        number = self.number(size)
        _demand(number in allowed, reason)

        return number

    def end(self) -> None:
        """Refuse a byte that is left."""
        _demand(self._place == len(self._data), self._reason)


def _text(data: bytes, reason: Reason) -> str:
    """Decode a text, which holds no byte 0."""
    _demand(b"\x00" not in data, reason)
    try:
        return data.decode()
    except UnicodeDecodeError:
        raise _Fault(reason) from None


def _open_regular(path: Path) -> int:
    """Open a regular file. Follow no symbolic link and wait for no FIFO."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        # The errors for a symbolic link and for a socket.
        if error.errno in (errno.ELOOP, errno.ENXIO):
            raise _Fault("length") from None

        raise

    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)

        raise _Fault("length")

    return descriptor


def _read_file(path: Path, magic: bytes, cap: int) -> bytes:
    """Read a file and check its magic, version, size and checksum, in this order."""
    with os.fdopen(_open_regular(path), "rb") as file:
        data = file.read(HEAD_SIZE)
        _demand(len(data) == HEAD_SIZE, "length")
        _demand(data[:8] == magic, "magic")
        _demand(int.from_bytes(data[8:], "little") == VERSION, "version")
        data += file.read(cap + 1 - HEAD_SIZE)

    _demand(SMALLEST_FILE <= len(data) <= cap, "length")
    _demand(checksum(data[:-HASH_SIZE]) == data[-HASH_SIZE:], "checksum")

    return data


def _parse_slot(cursor: _Cursor) -> Slot:
    return Slot(
        passes=cursor.bounded(4, PASSES, "cost"),
        memory=cursor.bounded(4, MEMORY, "cost"),
        salt=cursor.take(16),
        nonce=cursor.take(NONCE_SIZE),
        sealed=cursor.take(32 + TAG_SIZE),
    )


def _parse_key_file(data: bytes) -> KeyFile:
    cursor = _Cursor(data[HEAD_SIZE : -2 * HASH_SIZE], "length")
    store_id = cursor.take(16)
    generation = cursor.bounded(8, COUNTERS, "limit")
    count = cursor.bounded(1, SLOTS, "limit")
    slots = tuple(_parse_slot(cursor) for _ in range(count))
    cursor.end()

    return KeyFile(store_id, generation, slots, data[-2 * HASH_SIZE : -HASH_SIZE], data)


def _parse_hashes(cursor: _Cursor) -> tuple[bytes, ...]:
    count = cursor.bounded(2, ATTRIBUTES, "limit")
    hashes = tuple(cursor.take(HASH_SIZE) for _ in range(count))
    _demand(_ascending(hashes), "order")

    return hashes


def _ascending(values: tuple[bytes, ...]) -> bool:
    """Whether each value is above the one before it. Python orders bytes as the format does."""
    return all(low < high for low, high in pairwise(values))


def _parse_part(cursor: _Cursor, sizes: range) -> tuple[bytes, bytes]:
    """The nonce and the sealed bytes of a part."""
    nonce = cursor.take(NONCE_SIZE)
    size = cursor.bounded(4, sizes, "limit")
    _demand((size - TAG_SIZE) % BLOCK == 0, "length")

    return nonce, cursor.take(size)


def _parse_item(cursor: _Cursor, previous: int, next_id: int) -> SealedItem:
    item_id = cursor.number(8)
    # The first item has the previous ID 0, so this refuses the ID 0 too.
    _demand(item_id > previous, "order")
    _demand(item_id < next_id, "order")
    created = cursor.number(8)
    modified = cursor.number(8)
    hashes = _parse_hashes(cursor)
    meta_nonce, meta = _parse_part(cursor, META_SIZES)
    secret_nonce, secret = _parse_part(cursor, SECRET_SIZES)

    return SealedItem(item_id, created, modified, hashes, meta_nonce, meta, secret_nonce, secret)


def _parse_items(cursor: _Cursor, next_id: int) -> tuple[SealedItem, ...]:
    items: list[SealedItem] = []
    previous = 0
    for _ in range(cursor.bounded(4, ITEMS, "limit")):
        items.append(_parse_item(cursor, previous, next_id))
        previous = items[-1].id

    return tuple(items)


def _is_name(name: bytes) -> bool:
    """Whether a collection can have this name."""
    return len(name) in NAME_SIZES and NAME_BYTES.issuperset(name)


def _parse_name(cursor: _Cursor) -> str:
    name = cursor.take(cursor.bounded(1, NAME_SIZES, "limit"))
    _demand(_is_name(name), "text")

    return name.decode()


def _parse_collection(data: bytes) -> SealedCollection:
    cursor = _Cursor(data[HEAD_SIZE : -2 * HASH_SIZE], "length")
    store_id = cursor.take(16)
    file_id = cursor.number(8)
    generation = cursor.bounded(8, COUNTERS, "limit")
    created = cursor.number(8)
    modified = cursor.number(8)
    index_salt = cursor.take(16)
    next_id = cursor.bounded(8, COUNTERS, "limit")
    name = _parse_name(cursor)
    label = _text(cursor.take(cursor.bounded(2, LABEL_SIZES, "limit")), "text")
    items = _parse_items(cursor, next_id)
    cursor.end()

    return SealedCollection(
        store_id=store_id,
        file_id=file_id,
        generation=generation,
        created=created,
        modified=modified,
        index_salt=index_salt,
        next_id=next_id,
        name=name,
        label=label,
        items=items,
        mac=data[-2 * HASH_SIZE : -HASH_SIZE],
        data=data,
    )


# The checks without a key


def check_key_file(path: Path) -> KeyFile:
    """Run the checks without a key on a key file."""
    with _refusing(path.name):
        return _parse_key_file(_read_file(path, KEYS_MAGIC, KEYS_CAP))


def check_collection(path: Path, store_id: bytes | None = None) -> SealedCollection:
    """Run the checks without a key on a collection file.

    Without the store ID of the key file, a file of another store passes.
    """
    with _refusing(path.name):
        _demand(
            _is_name(path.name.removesuffix(SUFFIX).encode(errors="surrogateescape")), "foreign"
        )
        collection = _parse_collection(_read_file(path, COLLECTION_MAGIC, COLLECTION_CAP))
        _demand(collection.name + SUFFIX == path.name, "foreign")
        _demand(store_id in (None, collection.store_id), "foreign")

        return collection


def check(path: Path, store_id: bytes | None = None) -> KeyFile | SealedCollection:
    """Run the checks without a key on one file. Its name tells the kind."""
    if path.name.endswith(SUFFIX):
        return check_collection(path, store_id)

    return check_key_file(path)


# The key file


def _open_slot(key_file: KeyFile, slot: Slot, password: bytes) -> bytes | None:
    """The master key in the slot, or nothing when the password does not open it."""
    key = password_hash(password, slot.salt, slot.passes, slot.memory)
    associated = (
        KEYS_MAGIC
        + struct.pack("<H", VERSION)
        + key_file.store_id
        + struct.pack("<II", slot.passes, slot.memory)
        + slot.salt
    )

    return unseal(key, slot.nonce, associated, slot.sealed)


def _has_mac(key_file: KeyFile, master_key: bytes) -> bool:
    expected = mac(subkey(master_key, b"opkeymac", 0), key_file.data[: -2 * HASH_SIZE])

    return hmac.compare_digest(expected, key_file.mac)


def unlock(key_file: KeyFile, password: bytes, file: str = "keys") -> bytes:
    """The master key. A slot is open only when the MAC of the file is right too."""
    if len(password) in PASSWORD_SIZES:
        for slot in key_file.slots:
            master_key = _open_slot(key_file, slot, password)
            if master_key is not None and _has_mac(key_file, master_key):
                return master_key

    raise Refused("password", file)


def read_key_file(path: Path, password: bytes) -> tuple[KeyFile, bytes]:
    """Open one key file by itself. Returns the file and its master key."""
    key_file = check_key_file(path)

    return key_file, unlock(key_file, password, path.name)


# The collection file


def _part_key(collection: SealedCollection, master_key: bytes) -> bytes:
    return subkey(master_key, b"opcolrec", collection.file_id)


def _open_part(
    collection: SealedCollection, key: bytes, item: SealedItem, part: Literal[1, 2]
) -> _Cursor:
    """The plain text of a part, without its padding."""
    nonce, sealed = (
        (item.meta_nonce, item.meta) if part == META else (item.secret_nonce, item.secret)
    )
    associated = (
        COLLECTION_MAGIC
        + struct.pack("<H", VERSION)
        + collection.store_id
        + struct.pack("<QQB", collection.file_id, item.id, part)
    )
    padded = unseal(key, nonce, associated, sealed)
    if padded is None:
        raise _Fault("sealed")

    return _Cursor(remove_padding(padded), "sealed")


def _sized(cursor: _Cursor, size: int, allowed: range) -> bytes:
    """A field of a plain text with its length before it."""
    return cursor.take(cursor.bounded(size, allowed, "sealed"))


def _decode_meta(cursor: _Cursor) -> tuple[str, tuple[tuple[bytes, bytes], ...]]:
    """The label and the attributes, which have the form of a text but stay bytes."""
    label = _text(_sized(cursor, 2, LABEL_SIZES), "sealed")
    attributes = tuple(
        (_sized(cursor, 2, ATTRIBUTE_NAME_SIZES), _sized(cursor, 2, ATTRIBUTE_VALUE_SIZES))
        for _ in range(cursor.bounded(2, ATTRIBUTES, "sealed"))
    )
    cursor.end()
    _demand(_ascending(tuple(name for name, _ in attributes)), "sealed")

    return label, attributes


def _decode_secret(cursor: _Cursor) -> tuple[str, bytes]:
    """The content type and the value."""
    content_type = _text(_sized(cursor, 1, range(256)), "sealed")
    value = _sized(cursor, 4, VALUE_SIZES)
    cursor.end()

    return content_type, value


def _open_item(collection: SealedCollection, key: bytes, item: SealedItem) -> Item:
    label, pairs = _decode_meta(_open_part(collection, key, item, META))
    attributes = {_text(name, "sealed"): _text(value, "sealed") for name, value in pairs}
    hashes = sorted(attribute_hash(collection.index_salt, *pair) for pair in pairs)
    _demand(tuple(hashes) == item.hashes, "index")
    content_type, value = _decode_secret(_open_part(collection, key, item, SECRET))

    return Item(
        id=item.id,
        created=item.created,
        modified=item.modified,
        hashes=item.hashes,
        label=label,
        attributes=attributes,
        content_type=content_type,
        value=value,
    )


def open_collection(collection: SealedCollection, master_key: bytes) -> Collection:
    """Check the MAC, and then open both parts of each item."""
    with _refusing(collection.name + SUFFIX):
        mac_key = subkey(master_key, b"opcolmac", collection.file_id)
        expected = mac(mac_key, collection.data[: -2 * HASH_SIZE])
        _demand(hmac.compare_digest(expected, collection.mac), "mac")
        key = _part_key(collection, master_key)
        items = tuple(_open_item(collection, key, item) for item in collection.items)

    return Collection(
        store_id=collection.store_id,
        file_id=collection.file_id,
        generation=collection.generation,
        created=collection.created,
        modified=collection.modified,
        index_salt=collection.index_salt,
        next_id=collection.next_id,
        name=collection.name,
        label=collection.label,
        items=items,
    )


# The store


def _check_directory(directory: Path) -> None:
    status = directory.stat()
    if status.st_uid != os.getuid() or status.st_mode & 0o077:
        raise UnsafeDirectory(f"{directory}: needs mode 0700 and must belong to the user")


def _try_key_file(path: Path) -> KeyFile | Refused | None:
    """The file, the refusal, or nothing when the file is missing."""
    try:
        return check_key_file(path)
    except Refused as refused:
        return refused
    except FileNotFoundError:
        return None


def _describe(other: KeyFile | Refused | None, used: KeyFile) -> OtherKeyFile:
    if other is None:
        return OtherKeyFile("missing")

    if isinstance(other, Refused):
        return OtherKeyFile("refused", other.reason)

    return OtherKeyFile("same" if other.data == used.data else "differs")


def choose_key_file(
    directory: Path,
) -> tuple[KeyFile, Literal["keys", "keys.copy"], OtherKeyFile]:
    """The key file to use, its name and the state of the other one."""
    keys = _try_key_file(directory / "keys")
    # A newer program wrote it. The copy can be older, so it is no replacement.
    if isinstance(keys, Refused) and keys.reason == "version":
        raise keys

    copy = _try_key_file(directory / "keys.copy")
    if isinstance(keys, KeyFile):
        return keys, "keys", _describe(copy, keys)

    if isinstance(copy, KeyFile):
        return copy, "keys.copy", _describe(keys, copy)

    raise keys or MissingKeyFile(f"{directory}: no key file")


def read_store(directory: Path, password: bytes) -> Store:
    """Read the whole store and open each part. The first refused file ends the read."""
    _check_directory(directory)
    key_file, used, other = choose_key_file(directory)
    master_key = unlock(key_file, password, used)
    collections = {}
    for name in sorted(os.listdir(directory)):
        if name.endswith(SUFFIX):
            sealed = check_collection(directory / name, key_file.store_id)
            collections[sealed.name] = open_collection(sealed, master_key)

    return Store(key_file, used, other, collections)
