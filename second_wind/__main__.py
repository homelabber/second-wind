"""Starts the web server. Everything else happens in the browser."""

import argparse
import logging
import sys

from .audit import Audit
from .config import Settings
from .errors import BackupError
from .server import serve
from .web import Service


class OneLine(logging.Formatter):
    """Escapes line breaks and control characters in messages.

    They contain names from VMs, disks and the storage, which could otherwise fake log lines or garble a terminal.
    """

    def formatMessage(self, record):  # noqa: N802 - the name logging uses
        text = super().formatMessage(record)
        return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def main(argv=None) -> int:
    """Read the command line and run the server. Returns the exit code."""
    p = argparse.ArgumentParser(prog="second-wind", description="Web server for Nutanix VM backups.")
    p.add_argument("--state-dir", default="/var/lib/second-wind")
    p.add_argument("--host", default="0.0.0.0")  # noqa: S104 - a server for the whole network
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--http", action="store_true", help="no encryption; only for use behind an HTTPS proxy")
    p.add_argument(
        "--reset-password",
        action="store_true",
        help="let an administrator choose a new password; the next start shows a setup code",
    )
    args = p.parse_args(argv)
    output = logging.StreamHandler()
    output.setFormatter(OneLine("%(levelname)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[output])
    for noisy in ("urllib3", "azure", "smbprotocol", "smbclient"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    try:
        if args.reset_password:
            settings = Settings(args.state_dir)
            settings.change(lambda d: d["admin"].update(reset=True))
            Audit(settings.state_dir).add("", "this server", "Asked for a new administrator password")
            print("Restart the service to get a setup code. With it, an administrator can choose a new password.")
            return 0
        serve(Service(args.state_dir), args.host, args.port, not args.http)
        return 0
    except BackupError as e:
        logging.error("%s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
