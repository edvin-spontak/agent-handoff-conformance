"""``ahp``: the reference receiver and sender on the command line (unofficial).

    ahp dev-ca DIR        create a local test CA
    ahp serve ...         run the reference receiver
    ahp send ...          hand a task to a partner
    ahp resume ...        resend unfinished transfers

The conformance suite has its own command, ``ahp-conformance``.
"""

from __future__ import annotations

import argparse
import sys

from .receiver import cli as receiver_cli
from .sender import cli as sender_cli


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ahp", description="Reference AHP v1 receiver and sender (unofficial)")
    sub = parser.add_subparsers(dest="command", required=True)
    receiver_cli.add_commands(sub)
    sender_cli.add_commands(sub)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
