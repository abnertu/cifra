"""The warning of `cifra` about swap. Only the system of the test decides whether it comes."""

import re

WARNING = re.compile(r"^cifra: warning: [^\n]* can reach swap\.[^\n]*MemorySwapMax=0`\r?\n", re.M)


def without_warning(output: str) -> str:
    """The output as on a system without swap."""
    return WARNING.sub("", output)
