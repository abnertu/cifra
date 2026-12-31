#!/usr/bin/env python3
"""Write the references in docs/reference/ from the running daemon.

The D-Bus reference comes from the introspection data, and the command line
reference from `--help`. `just docs` runs this program. `TEST_DAEMON` holds the
command of the daemon, as for the interop tests.

Exit status: 0 written or current, 1 stale.
"""

import argparse
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tests" / "interop"))

from harness import DAEMON, ROOT, SECRET, DaemonTest  # noqa: E402

OUTPUT = REPO / "docs" / "reference"
HEADER = "<!-- `just docs` generates this file. Do not edit it. -->\n\n"
CHANGED = "org.freedesktop.DBus.Property.EmitsChangedSignal"


def introspect() -> ET.Element:
    """The introspection data of the daemon, with the comments of the code."""
    daemon = DaemonTest()
    try:
        daemon.setUp()
        (xml,) = daemon.client.call(ROOT, "org.freedesktop.DBus.Introspectable", "Introspect")
    finally:
        daemon.doCleanups()

    return ET.fromstring(xml, ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))


def table(*rows: tuple[str, ...]) -> str:
    """A Markdown table. The first row is its head."""
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    head, *body = ("| " + " | ".join(map(str.ljust, row, widths)) + " |" for row in rows)
    rule = "| " + " | ".join("-" * width for width in widths) + " |"

    return "\n".join([head, rule, *body])


def describe_member(interface: str, member: ET.Element, comment: str) -> Iterator[str]:
    """The parts of the section of a method, a signal or a property."""
    yield f"### {interface}.{member.get('name')}"
    if not comment:
        raise SystemExit(f"{interface}.{member.get('name')} has no comment in the code")

    yield comment
    if member.tag == "property":
        annotation = member.find(f"annotation[@name='{CHANGED}']")
        changed = "true" if annotation is None else annotation.get("value", "")
        yield table(
            ("Type", "Access", "EmitsChangedSignal"),
            (f"`{member.get('type')}`", member.get("access", ""), f"`{changed}`"),
        )

        return

    rows = [
        (f"`{argument.get('name')}`", f"`{argument.get('type')}`", argument.get("direction", ""))
        for argument in member.iter("arg")
    ]
    if rows and member.tag == "signal":
        yield table(("Argument", "Type"), *(row[:2] for row in rows))
    elif rows:
        yield table(("Argument", "Type", "Direction"), *rows)


def unwrap(comment: str) -> str:
    """The text of a comment, with each paragraph on one line."""
    lines = (line.strip() for line in comment.strip().splitlines())
    paragraphs = "\n".join(lines).split("\n\n")

    return "\n\n".join(paragraph.replace("\n", " ") for paragraph in paragraphs)


def describe_interface(interface: ET.Element, places: list[str]) -> Iterator[str]:
    """The parts of the chapter of an interface."""
    name = interface.get("name", "")
    short = name.removeprefix(f"{SECRET}.")
    yield f"## {short}"
    yield f"Interface `{name}`, {' and '.join(places)}."
    for kind in ("method", "signal", "property"):
        comment = ""
        for element in interface:
            if element.tag is ET.Comment:
                comment = unwrap(element.text or "")
                continue

            if element.tag == kind:
                yield from describe_member(short, element, comment)

            comment = ""


def dbus() -> str:
    """The reference of the interfaces, each one time, in the order of their names."""
    root = introspect()
    interfaces: dict[str, tuple[ET.Element, list[str]]] = {}
    nodes = [(root, f"at `{ROOT}`")]
    nodes += [
        (node, f"at each object below `{ROOT}/{node.get('name')}`")
        for node in sorted(root.findall("node"), key=lambda node: node.get("name", ""))
    ]
    for node, place in nodes:
        for interface in node.findall("interface"):
            name = interface.get("name", "")
            if name.startswith(f"{SECRET}."):
                interfaces.setdefault(name, (interface, []))[1].append(place)

    parts = [
        "# D-Bus interfaces",
        "The daemon serves these interfaces of the "
        "[Secret Service API](https://specifications.freedesktop.org/secret-service/latest/) "
        "under the name `org.freedesktop.secrets`. "
        "The types are [D-Bus signatures]"
        "(https://dbus.freedesktop.org/doc/dbus-specification.html#type-system).",
    ]
    for _, (interface, places) in sorted(interfaces.items()):
        parts += describe_interface(interface, places)

    return HEADER + "\n\n".join(parts) + "\n"


def read_help(*command: str) -> str:
    """The section of a command, with what its `--help` prints."""
    program, *names = command
    result = subprocess.run([*command, "--help"], capture_output=True, text=True, check=True)
    title = " ".join([Path(program).name, *names])
    # The formatter of Markdown would remove the spaces that clap puts on empty lines.
    text = "\n".join(line.rstrip() for line in result.stdout.rstrip().splitlines())

    return f"{'#' * (len(names) + 2)} {title}\n\n```text\n{text}\n```"


def cli() -> str:
    """The reference of the command line. One build puts both programs into one directory."""
    store = str(Path(DAEMON[0]).with_name("operculum"))
    section = read_help(store)
    _, _, commands = section.partition("\nCommands:\n")
    names = re.findall(r"^  (\S+)", commands.partition("\n\n")[0], re.MULTILINE)
    if not names:
        raise SystemExit("operculum --help lists no command")

    parts = ["# Command line", section]
    parts += [read_help(store, name) for name in names if name != "help"]
    parts.append(read_help(DAEMON[0]))

    return HEADER + "\n\n".join(parts) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Write docs/reference/ from the running daemon.")
    parser.add_argument("--check", action="store_true", help="write nothing, and fail when stale")
    options = parser.parse_args()
    pages = {"cli.md": cli(), "dbus.md": dbus()}
    if not options.check:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        for name, text in pages.items():
            (OUTPUT / name).write_text(text)

        return 0

    found = {path.name: path.read_text() for path in OUTPUT.glob("*")}
    stale = sorted(name for name in pages | found if pages.get(name) != found.get(name))
    for name in stale:
        print(f"docs/reference/{name} is stale. Run `just docs`.", file=sys.stderr)

    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
