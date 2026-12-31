#!/usr/bin/env python3
"""Build the example store and the refused files of docs/format.md.

Without an option, this writes `tests/vectors/v1/`. The builder also writes forms
that the format forbids, so it runs no check of the reader. It shares only the
primitives with the reader.

Exit status: 0, or 1 when `--check` finds a difference.
"""

import argparse
import struct
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305
from store_reader import (
    COLLECTION_MAGIC,
    KEYS_MAGIC,
    attribute_hash,
    checksum,
    mac,
    password_hash,
    subkey,
)

VECTORS = Path(__file__).resolve().parent.parent / "vectors" / "v1"

VERSION = struct.pack("<H", 1)
VERSION_2 = struct.pack("<H", 2)
STORE_ID = bytes(range(0xA0, 0xB0))
MASTER_KEY = bytes(range(0x40, 0x60))
FILE_ID = 0x0102030405060708
INDEX_SALT = bytes(range(0x60, 0x70))
PASSWORD = b"synthetic"

# The offsets of the fields that a refused file changes.
VERSION_AT = 8
GENERATION_AT = 26
SLOT_COUNT_AT = 34
PASSES_AT = 35
MEMORY_AT = 39
SLOTS_AT = 35
COLLECTION_GENERATION_AT = 34
NEXT_ID_AT = 74


def seal(key: bytes, nonce: bytes, associated: bytes, plain: bytes) -> bytes:
    """`SEAL`."""
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(associated)

    return b"".join(cipher.encrypt_and_digest(plain))


def pad(plain: bytes) -> bytes:
    """`PAD`."""
    marked = plain + b"\x80"

    return marked + bytes(-len(marked) % 64)


def sized(form: str, data: bytes) -> bytes:
    """The data after its length."""
    return struct.pack(form, len(data)) + data


def finish(body: bytes, stored_mac: bytes) -> bytes:
    """Add the MAC and the checksum."""
    return body + stored_mac + checksum(body + stored_mac)


def patch(data: bytes, place: int, new: bytes) -> bytes:
    """Replace bytes and compute only the checksum again."""
    changed = data[:place] + new + data[place + len(new) :]

    return changed[:-32] + checksum(changed[:-32])


def flip(data: bytes, place: int) -> bytes:
    """Change bit 0 of one byte, and leave the checksum."""
    return data[:place] + bytes([data[place] ^ 1]) + data[place + 1 :]


# The key file


def key_slot(password: bytes, passes: int, memory: int, salt: bytes, nonce: bytes) -> bytes:
    """One slot with the master key."""
    cost = struct.pack("<II", passes, memory)
    key = password_hash(password, salt, passes, memory)
    associated = KEYS_MAGIC + VERSION + STORE_ID + cost + salt

    return cost + salt + nonce + seal(key, nonce, associated, MASTER_KEY)


def first_slot(password: bytes = PASSWORD, passes: int = 3, memory: int = 64) -> bytes:
    """A slot with the salt and the nonce of the example."""
    return key_slot(password, passes, memory, bytes(range(0x10, 0x20)), bytes(range(0x20, 0x38)))


def key_file(slots: Sequence[bytes], generation: int = 3) -> bytes:
    """A key file with a right MAC."""
    body = KEYS_MAGIC + VERSION + STORE_ID + struct.pack("<QB", generation, len(slots))
    body += b"".join(slots)

    return finish(body, mac(subkey(MASTER_KEY, b"opkeymac", 0), body))


def two_slots() -> bytes:
    """The key file with two passwords."""
    second = key_slot(PASSWORD, 4, 65, bytes(range(0xC0, 0xD0)), bytes(range(0xD0, 0xE8)))

    return key_file([first_slot(b"synthetic-old"), second], generation=4)


def bad_passwords() -> bytes:
    """The key file with slots for two passwords that no program accepts, and a good one."""
    return key_file([first_slot(b""), first_slot(b"n" * 1025), first_slot()])


def refused_key_files(example: bytes) -> dict[str, bytes]:
    """Each refused key file by its name without the suffix."""
    head, slot, old_mac = example[:SLOT_COUNT_AT], example[SLOTS_AT:-64], example[-64:-32]
    newer = patch(example, VERSION_AT, VERSION_2)

    return {
        "length--cut": example[:60],
        "magic--collection-magic": patch(example, 0, COLLECTION_MAGIC),
        "version--2": newer,
        "version--2-other-end": newer[:-64] + b"\xff" * 40,
        "version--2-short": newer[:10],
        "version--2-long": newer[:10].ljust(24_580, b"\xff"),
        "checksum--one-bit": flip(example, 40),
        "limit--no-slot": finish(head + b"\x00", old_mac),
        "limit--nine-slots": finish(head + b"\x09" + slot * 9, old_mac),
        "limit--generation-0": patch(example, GENERATION_AT, struct.pack("<Q", 0)),
        "limit--generation-max": patch(example, GENERATION_AT, struct.pack("<Q", 2**64 - 1)),
        "length--slot-missing": patch(example, SLOT_COUNT_AT, b"\x02"),
        "length--byte-added": finish(example[:-64] + b"\x00", old_mac),
        "cost--memory-63": key_file([first_slot(memory=63)]),
        "cost--passes-2": key_file([first_slot(passes=2)]),
        "cost--memory-1025": patch(example, MEMORY_AT, struct.pack("<I", 1025)),
        "cost--passes-11": patch(example, PASSES_AT, struct.pack("<I", 11)),
        "password--generation": patch(example, GENERATION_AT, struct.pack("<Q", 4)),
    }


# The collection file


@dataclass(frozen=True)
class Item:
    """The content of an item. A sealed field or the hashes replace what the content gives."""

    id: int
    created: int
    modified: int
    label: bytes
    attributes: tuple[tuple[bytes, bytes], ...]
    content_type: bytes
    value: bytes
    meta_nonce: bytes
    secret_nonce: bytes
    store_id: bytes = STORE_ID
    hashes: tuple[bytes, ...] | None = None
    sealed_meta: bytes | None = None
    sealed_secret: bytes | None = None

    def part(self, number: int, nonce: bytes, padded: bytes) -> bytes:
        """The nonce, the length and the sealed bytes of a part."""
        associated = COLLECTION_MAGIC + VERSION + self.store_id
        associated += struct.pack("<QQB", FILE_ID, self.id, number)
        key = subkey(MASTER_KEY, b"opcolrec", FILE_ID)

        return nonce + sized("<I", seal(key, nonce, associated, padded))

    def meta(self) -> bytes:
        """The label and the attributes as a part."""
        plain = sized("<H", self.label) + struct.pack("<H", len(self.attributes))
        for name, value in self.attributes:
            plain += sized("<H", name) + sized("<H", value)

        return self.part(1, self.meta_nonce, pad(plain))

    def secret_plain(self) -> bytes:
        """The content type and the value."""
        return sized("<B", self.content_type) + sized("<I", self.value)

    def secret(self) -> bytes:
        """The content type and the value as a part."""
        return self.part(2, self.secret_nonce, pad(self.secret_plain()))

    def attribute_hashes(self) -> tuple[bytes, ...]:
        """The distinct hashes of the attributes, in their order."""
        return tuple(sorted({attribute_hash(INDEX_SALT, *pair) for pair in self.attributes}))

    def encode(self) -> bytes:
        """The item as in the file."""
        hashes = self.attribute_hashes() if self.hashes is None else self.hashes

        return b"".join(
            (
                struct.pack("<QQQH", self.id, self.created, self.modified, len(hashes)),
                *hashes,
                self.meta() if self.sealed_meta is None else self.sealed_meta,
                self.secret() if self.sealed_secret is None else self.sealed_secret,
            )
        )


ITEM_1 = Item(
    id=1,
    created=1767225600,
    modified=1767225601,
    label=b"synthetic one",
    attributes=((b"application", b"operculum"), (b"number", b"one")),
    content_type=b"text/plain",
    value=b"synthetic-secret-1",
    meta_nonce=b"\x70" * 24,
    secret_nonce=b"\x71" * 24,
)
ITEM_2 = Item(
    id=2,
    created=1767225602,
    modified=1767225603,
    label="synthetisch zwei ü".encode(),
    attributes=(),
    content_type=b"",
    value=b"",
    meta_nonce=b"\x72" * 24,
    secret_nonce=b"\x73" * 24,
)
ITEM_5 = Item(
    id=5,
    created=1767225604,
    modified=1767225605,
    label=b"",
    attributes=((b"application", b"operculum"), (b"xdg:schema", b"org.example.Synthetic")),
    content_type=b"application/octet-stream",
    value=bytes(range(100)),
    meta_nonce=b"\x74" * 24,
    secret_nonce=b"\x75" * 24,
)


def collection(
    *items: Item,
    store_id: bytes = STORE_ID,
    next_id: int = 6,
    name: bytes = b"login",
    label: bytes = b"Login",
    count: int | None = None,
    stored_mac: bytes | None = None,
) -> bytes:
    """A collection file. Without a stored MAC, it gets the right one."""
    body = COLLECTION_MAGIC + VERSION + store_id
    body += struct.pack("<QQQQ", FILE_ID, 7, 1767225600, 1767225605)
    body += INDEX_SALT + struct.pack("<Q", next_id) + sized("<B", name) + sized("<H", label)
    body += struct.pack("<I", len(items) if count is None else count)
    body += b"".join(item.encode() for item in items)

    return finish(body, stored_mac or mac(subkey(MASTER_KEY, b"opcolmac", FILE_ID), body))


def with_item_1(**changes: object) -> bytes:
    """The example with another first item."""
    return collection(replace(ITEM_1, **changes), ITEM_2, ITEM_5)


def large_value() -> bytes:
    """The collection whose first value is one byte over the limit."""
    return with_item_1(value=bytes(1_048_577))


def refused_open_fields(example: bytes) -> dict[str, bytes]:
    """The refused collection files with a fault in an open field and the old MAC."""
    old_mac = example[-64:-32]
    meta = ITEM_1.meta()
    longer_meta = meta[:24] + sized("<I", meta[28:] + b"\x00")
    many_hashes = tuple(bytes([number]) * 32 for number in range(65))
    later = replace(ITEM_2, modified=ITEM_2.modified + 1)

    def build(*items: Item, **changes: int | bytes) -> bytes:
        return collection(*items, **changes, stored_mac=old_mac)  # pyright: ignore[reportArgumentType]

    return {
        "version--2": patch(example, VERSION_AT, VERSION_2),
        "checksum--one-bit": flip(example, 100),
        "length--item-missing": build(ITEM_1, ITEM_2, ITEM_5, count=4),
        "length--part-not-padded": build(replace(ITEM_1, sealed_meta=longer_meta), ITEM_2, ITEM_5),
        "limit--name-65": build(ITEM_1, ITEM_2, ITEM_5, name=b"n" * 65),
        "limit--hash-count-65": build(replace(ITEM_1, hashes=many_hashes), ITEM_2, ITEM_5),
        "limit--generation-0": patch(example, COLLECTION_GENERATION_AT, bytes(8)),
        "limit--next-id-0": build(next_id=0),
        "limit--next-id-max": patch(example, NEXT_ID_AT, b"\xff" * 8),
        "mac--time": build(ITEM_1, later, ITEM_5),
        "mac--changed-part": build(replace(ITEM_1, sealed_meta=flip(meta, 28)), ITEM_2, ITEM_5),
    }


def refused_structure() -> dict[str, bytes]:
    """The refused collection files with a fault in an open field and a right MAC."""
    low, high = ITEM_1.attribute_hashes()
    other_store = bytes(range(0xB0, 0xC0))
    foreign = [replace(item, store_id=other_store) for item in (ITEM_1, ITEM_2, ITEM_5)]

    return {
        "order--items": collection(ITEM_2, ITEM_1, ITEM_5),
        "order--id-above-next": collection(ITEM_1, ITEM_2, ITEM_5, next_id=5),
        "order--id-0": with_item_1(id=0),
        "order--id-twice": collection(ITEM_1, ITEM_2, ITEM_2),
        "order--hashes": with_item_1(hashes=(high, low)),
        "order--hash-twice": with_item_1(hashes=(low, low)),
        "text--name": collection(ITEM_1, ITEM_2, ITEM_5, name=b"log-in"),
        "text--label": collection(ITEM_1, ITEM_2, ITEM_5, label=b"Log\xffn"),
        "text--nul-in-label": collection(ITEM_1, ITEM_2, ITEM_5, label=b"Log\x00n"),
        "foreign--store": collection(*foreign, store_id=other_store),
        "foreign--name": collection(ITEM_1, ITEM_2, ITEM_5, name=b"other"),
    }


def refused_parts() -> dict[str, bytes]:
    """The refused collection files with a fault in a part."""
    application, number = ITEM_1.attributes
    two_blocks = pad(ITEM_2.secret_plain()) + bytes(64)
    byte_left = pad(ITEM_1.secret_plain() + b"\x00")
    many = tuple((f"n{number:02}".encode(), b"") for number in range(65))
    exchanged = replace(ITEM_2, sealed_meta=ITEM_2.secret(), sealed_secret=ITEM_2.meta())
    longer = replace(ITEM_2, sealed_secret=ITEM_2.part(2, ITEM_2.secret_nonce, two_blocks))
    other_pair = replace(ITEM_1, attributes=(application, (b"number", b"two")))

    return {
        "sealed--part-of-another-item": with_item_1(sealed_secret=ITEM_5.secret()),
        "sealed--parts-exchanged": collection(ITEM_1, exchanged, ITEM_5),
        "sealed--padding-two-blocks": collection(ITEM_1, longer, ITEM_5),
        "sealed--attributes-order": with_item_1(attributes=(number, application)),
        "sealed--byte-left": with_item_1(
            sealed_secret=ITEM_1.part(2, ITEM_1.secret_nonce, byte_left)
        ),
        "sealed--nul-in-label": with_item_1(label=b"a\x00b"),
        "sealed--attribute-twice": with_item_1(attributes=(application, number, number)),
        "sealed--label-1025": with_item_1(label=b"n" * 1025),
        "sealed--name-257": with_item_1(attributes=(application, (b"n" * 257, b"one"))),
        "sealed--value-4097": with_item_1(attributes=(application, (b"number", b"n" * 4097))),
        "sealed--attributes-65": with_item_1(
            attributes=many, hashes=replace(ITEM_1, attributes=many[:64]).attribute_hashes()
        ),
        "sealed--content-type": with_item_1(content_type=b"\xff"),
        "index--other-pair": with_item_1(hashes=other_pair.attribute_hashes()),
    }


def build_files() -> dict[str, bytes]:
    """Each file of the directory by its relative path."""
    keys = key_file([first_slot()])
    login = collection(ITEM_1, ITEM_2, ITEM_5)
    refused = refused_open_fields(login) | refused_structure() | refused_parts()

    return {
        "keys": keys,
        "login.collection": login,
        "two-slots/keys": two_slots(),
        "bad-passwords/keys": bad_passwords(),
        **{f"refused/{name}.keys": data for name, data in refused_key_files(keys).items()},
        **{f"refused/{name}.collection": data for name, data in refused.items()},
    }


def write(files: dict[str, bytes]) -> None:
    """Write each file. A file that the builder does not know stays, and `--check` names it."""
    for name, data in files.items():
        path = VECTORS / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def find_differences(files: dict[str, bytes]) -> list[str]:
    """Each committed file that differs, is missing or is extra."""
    found = {
        str(path.relative_to(VECTORS)): path.read_bytes()
        for path in VECTORS.rglob("*")
        if path.is_file()
    }

    return [
        *(f"{name}: missing" for name in sorted(files.keys() - found.keys())),
        *(f"{name}: extra" for name in sorted(found.keys() - files.keys())),
        *(
            f"{name}: differs"
            for name in sorted(files.keys() & found.keys())
            if files[name] != found[name]
        ),
    ]


def dump(data: bytes) -> str:
    """The bytes in hexadecimal, 16 in a line after their offset."""
    return "\n".join(
        f"{place:04x}  {data[place : place + 16].hex(' ')}" for place in range(0, len(data), 16)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the files in tests/vectors/v1/.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare the files, and write none")
    mode.add_argument("--dump", action="store_true", help="print the example key file")
    options = parser.parse_args()
    if options.dump:
        print(dump(key_file([first_slot()])))

        return 0

    files = build_files()
    if not options.check:
        write(files)

        return 0

    differences = find_differences(files)
    if differences:
        print("\n".join(differences))
        print("Correct the builder or run it to write the files again.", file=sys.stderr)

    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
