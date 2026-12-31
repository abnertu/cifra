"""Run a command on a terminal of its own, and answer its password prompts.

It runs in the machine as root. The argument is JSON in base64: `command`,
`answers`, `user` and `group` as numbers, and `environment`. The output is JSON
too: `status`, `output`, `prompts` and `seconds`. A prompt without an answer
gets the end of the input.
"""

import base64
import json
import os
import pty
import re
import sys
import time

PROMPT = re.compile(rb"password[^\n:]*: ?$", re.IGNORECASE)
# `pam_unix` empties the input of the terminal around its prompt.
PAUSE = 0.2


def main() -> None:
    request = json.loads(base64.b64decode(sys.argv[1]))
    start = time.monotonic()
    process, terminal = pty.fork()
    if process == 0:
        os.setgroups([])
        os.setgid(request["group"])
        os.setuid(request["user"])
        os.chdir("/")
        os.execvpe(request["command"][0], request["command"], request["environment"])

    answers = [answer.encode() + b"\n" for answer in request["answers"]]
    output, seen, prompts = b"", 0, 0
    ended = None
    while True:
        try:
            part = os.read(terminal, 4096)
        except OSError:
            # Nobody has the other side open. `login` closes it for a moment, and opens it again.
            if ended is not None:
                break

            time.sleep(0.01)
            number, result = os.waitpid(process, os.WNOHANG)
            ended = result if number else None

            continue

        output += part
        if PROMPT.search(output[seen:]):
            seen = len(output)
            prompts += 1
            time.sleep(PAUSE)
            os.write(terminal, answers.pop(0) if answers else b"\x04")

    result = {
        "status": os.waitstatus_to_exitcode(ended),
        "output": output.decode(errors="replace"),
        "prompts": prompts,
        "seconds": time.monotonic() - start,
    }
    print(json.dumps(result))


if __name__ == "__main__":
    main()
