"""Read a secret through a session with the Diffie-Hellman algorithm.

Usage: read_dh.py NAME VALUE KEY_FILE

This client writes its private key to KEY_FILE for the exercise. A real client
never does that.
"""

import secrets
import sys
from pathlib import Path

from harness import Client

name, value, key_file = sys.argv[1:]
private = secrets.randbits(1000) | 1
Path(key_file).write_text(str(private))
client = Client()

# The same three calls as in read_plain.py.
session, _shared = client.open_dh_session(private)
unlocked, _locked = client.service("SearchItems", "a{ss}", {name: value})
(secret,) = client.item(unlocked[0], "GetSecret", "o", session.path)

print(f"on the bus: {bytes(secret[2]).hex()}")
print(f"decrypted: {session.open(secret).decode()}")
