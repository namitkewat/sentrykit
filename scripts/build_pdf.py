#!/usr/bin/env python3
"""Build the PDF, and stop with an error if it has not finished in time.

Backs the ``pixi run docs-pdf`` task. The PDF builder lays the document out page by page, and
a block it cannot fit on an empty page does not fail: it starts another page and tries the
same block again, for as long as it is left running. Nothing is printed while it does, so the
build looks slow rather than broken -- locally for as long as somebody waits, and on a CI
runner until the job's own limit.

The build takes a few minutes. This runs it with a limit several times that, and turns the
case above into a failed task that says what to look for.

It starts ``python -m sphinx`` rather than the ``sphinx-build`` launcher so that there is one
process to stop: on Windows the launcher is a separate executable, and stopping it would leave
the interpreter behind it running.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Final

TIMEOUT_SECONDS: Final = 900
"""Seconds the build may take. It needs three or four minutes on a laptop and on a runner."""

COMMAND: Final[tuple[str, ...]] = (
    sys.executable,
    "-m",
    "sphinx",
    "-b",
    "rinoh",
    "-d",
    "dist/docs/.doctrees/pdf",
    "docs",
    "dist/docs/pdf",
)
"""The build, with each builder's doctree cache kept outside its output directory."""

TIMED_OUT: Final = (
    "docs-pdf: no PDF after {minutes} minutes, so the build was stopped.\n"
    "  The usual cause is one block taller than a page, which the PDF builder retries on a\n"
    "  new page without end: a table, a code block, or a heading that prints a long value.\n"
    "  The last page number printed above is where it is.\n"
)


def main() -> int:
    """Run the build under the limit.

    Returns:
        The builder's own exit status, or 1 when the limit was reached.
    """
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, nothing from a caller
            COMMAND, check=False, timeout=TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write(TIMED_OUT.format(minutes=TIMEOUT_SECONDS // 60))
        return 1
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
