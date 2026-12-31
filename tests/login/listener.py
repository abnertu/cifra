"""Listen at the path of a control socket, and count the bytes that arrive.

It answers `hello`, because the helper sends no password before that.

The arguments are the path, the user ID that the socket belongs to, and the file
for the counts. The file gets one line for each connection. It exists when the
socket listens.
"""

import os
import socket
import sys
from pathlib import Path

HELLO, DONE = b"CFCT\x01\x07" + bytes(4), b"CFCT\x01" + bytes(5)


def main() -> None:
    path, user, counts = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
    path.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        os.chown(path, user, -1)
        path.chmod(0o666)
        # A client sees the user of this call as the owner of the other side.
        os.seteuid(user)
        listener.listen()
        os.seteuid(0)
        with counts.open("w", buffering=1) as lines:
            while True:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(3)
                    count = 0
                    try:
                        while part := connection.recv(4096):
                            count += len(part)
                            if part == HELLO:
                                connection.sendall(DONE)
                    except TimeoutError:
                        pass

                    lines.write(f"{count}\n")


if __name__ == "__main__":
    main()
