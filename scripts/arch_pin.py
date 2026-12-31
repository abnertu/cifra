#!/usr/bin/env python3
"""The Arch Linux image and the date of its packages, which `checks/arch.json` locks.

A result of `just arch-login` then changes only with a commit.

  arch_pin.py check-age   fail when the date is older than 60 days
  arch_pin.py update      move the date to the last day of the archive, and take the last image
                          before it
"""

import datetime
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import TypedDict

LOCK = Path(__file__).resolve().parent.parent / "checks" / "arch.json"
MOST_DAYS = 60
# How far back `update` looks for a day.
ARCHIVE_DAYS = 7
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


def is_archived(day: datetime.date) -> bool:
    """Whether an archive has the packages of a day. Only the status 404 says that it does not."""
    problems: list[str] = []
    for archive in ARCHIVES:
        url = f"{archive}/{day:%Y/%m/%d}/core/os/x86_64/core.db"
        request = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(request, timeout=60):
                return True
        except urllib.error.HTTPError as error:
            if error.code != 404:
                problems.append(f"{url}: {error}")
        except OSError as error:
            problems.append(f"{url}: {error}")

    if problems:
        raise SystemExit("\n".join(problems))

    return False


def newest_snapshot() -> datetime.date:
    """The last day before today that an archive has. It can lack a day, such as 2026-12-30."""
    for age in range(1, ARCHIVE_DAYS + 1):
        day = today() - datetime.timedelta(days=age)
        if is_archived(day):
            return day

    raise SystemExit(f"The archive has none of the last {ARCHIVE_DAYS} days.")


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
    snapshot = newest_snapshot()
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
