#!/usr/bin/env python3
"""The Arch Linux image and the date of its packages, which `checks/arch.json` locks.

A result of `just arch-login` then changes only with a commit.

  arch_pin.py check-age   fail when the date is older than 60 days
  arch_pin.py update      move the date to yesterday, and take the last image before it
"""

import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import TypedDict

LOCK = Path(__file__).resolve().parent.parent / "checks" / "arch.json"
MOST_DAYS = 60
REPOSITORY = "docker.io/archlinux/archlinux"
TAGS = (
    "https://hub.docker.com/v2/repositories/archlinux/archlinux/tags"
    "?name=base-&ordering=last_updated&page_size=100"
)
# The archive of Arch Linux and its official mirror. pacman takes the next server after a failure.
ARCHIVES = (
    "https://archive.archlinux.org/repos",
    "https://umea.archive.pkgbuild.com/repos",
)


class Lock(TypedDict):
    snapshot: str
    image: str
    # It serves the files that it still has. The archive serves the others.
    mirror: str


def load() -> Lock:
    return json.loads(LOCK.read_text())


def today() -> datetime.date:
    return datetime.datetime.now(datetime.UTC).date()


def servers(lock: Lock) -> str:
    """The list of servers for pacman."""
    date = lock["snapshot"].replace("-", "/")
    lines = [f"CacheServer = {lock['mirror']}"]
    lines += [f"Server = {archive}/{date}/$repo/os/$arch" for archive in ARCHIVES]

    return "\n".join(lines) + "\n"


def check_age() -> None:
    age = (today() - datetime.date.fromisoformat(load()["snapshot"])).days
    if age > MOST_DAYS:
        raise SystemExit(f"{LOCK.name}: {age} days old. Run `python3 scripts/arch_pin.py update`.")

    print(f"{LOCK.name}: {age} days old")


def image_before(snapshot: datetime.date) -> str:
    """The last image from before the date. One of the same day can hold later packages."""
    with urllib.request.urlopen(TAGS, timeout=60) as response:
        tags = json.load(response)["results"]

    for tag in tags:
        found = re.fullmatch(r"base-(\d{8})\.\d+\.\d+", tag["name"])
        if found and datetime.datetime.strptime(found[1], "%Y%m%d").date() < snapshot:
            return f"{REPOSITORY}@{tag['digest']}"

    raise SystemExit("There is no image from before the date.")


def update() -> None:
    # Yesterday is the last full day of the archive.
    snapshot = today() - datetime.timedelta(days=1)
    lock = load()
    lock.update(snapshot=snapshot.isoformat(), image=image_before(snapshot))
    LOCK.write_text(json.dumps(lock, indent=2) + "\n")


def main() -> None:
    match sys.argv[1:]:
        case ["check-age"]:
            check_age()
        case ["update"]:
            update()
        case _:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
