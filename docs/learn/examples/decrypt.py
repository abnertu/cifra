"""Decrypt the secrets in a capture of the bus with the private key of the client.

Usage: decrypt.py CAPTURE KEY_FILE
"""

import struct
import sys
from collections.abc import Iterator
from pathlib import Path

from harness import PRIME, Session, session_key
from jeepney import HeaderFields, Message, Parser

# The type of a pcapng block that holds one packet, here one D-Bus message.
PACKET = 6


def messages(capture: bytes) -> Iterator[Message]:
    """The D-Bus messages of a pcapng file."""
    while capture:
        kind, length = struct.unpack_from("<II", capture)
        if kind == PACKET:
            (captured,) = struct.unpack_from("<I", capture, 20)
            yield from Parser().feed(capture[28 : 28 + captured])

        capture = capture[length:]


capture_file, key_file = sys.argv[1:]
private = int(Path(key_file).read_text())
session = None
for message in messages(Path(capture_file).read_bytes()):
    signature = message.header.fields.get(HeaderFields.signature)
    # The answer of OpenSession: the public key of the daemon and the session.
    if signature == "vo":
        (_type, public), path = message.body
        shared = pow(int.from_bytes(public, "big"), private, PRIME)
        session = Session(path, session_key(shared))
        print(f"public key of the daemon: {public.hex()}")
        print(f"session key: {session.key.hex() if session.key else None}")

    # The answer of GetSecret: one struct with the IV and the ciphertext.
    if signature == "(oayays)" and session:
        (secret,) = message.body
        print(f"IV: {bytes(secret[1]).hex()}")
        print(f"ciphertext: {bytes(secret[2]).hex()}")
        print(f"secret: {session.open(secret).decode()}")
