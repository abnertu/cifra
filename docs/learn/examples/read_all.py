"""Read each secret of each collection. The program has no key and no password."""

from harness import ROOT, Client

client = Client()
session = client.open_session()
_type, collections = client.get(ROOT, "Service", "Collections")
for collection in collections:
    _type, items = client.get(collection, "Collection", "Items")
    for item in items:
        _type, label = client.get(item, "Item", "Label")
        print(f"{label}: {client.read(session, item).decode()}")
