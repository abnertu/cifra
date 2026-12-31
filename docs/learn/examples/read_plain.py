"""Read a secret through a session with the algorithm `plain`.

Usage: read_plain.py NAME VALUE, the attribute that finds the item.
"""

import sys

from harness import Client

name, value = sys.argv[1:]
client = Client()

# Three calls on one connection. The session ends when the connection closes.
session = client.open_session()
unlocked, _locked = client.service("SearchItems", "a{ss}", {name: value})
(secret,) = client.item(unlocked[0], "GetSecret", "o", session.path)

fields = ("session", "parameters", "value", "content_type")
for field, content in zip(fields, secret, strict=True):
    print(f"{field}: {content}")
