"""``ahp serve`` and ``ahp dev-ca``: run the reference receiver as its own process.

    ahp dev-ca .ahp-dev/tls
    ahp serve --config examples/receiver.example.toml --tls-dir .ahp-dev/tls

``--tls-dir`` uses a local test CA (created on first use) and issues a server
certificate for the host in ``public_origin``. Clients must trust ``ca.pem`` in
that directory. For a real certificate pass ``--cert`` and ``--key`` instead.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import uvicorn

from ..devtls import LOCAL_HOSTNAMES, DevCA
from ..wire.urls import parse_origin
from .app import create_app
from .config import ReceiverConfig


def dev_ca(args: argparse.Namespace) -> int:
    ca = DevCA(args.directory, persistent=True)
    print(f"Local test CA: {ca.ca_path.resolve()}")
    print("Only for local testing. Do not add it to a system trust store.")
    return 0


def serve(args: argparse.Namespace) -> int:
    config = ReceiverConfig.from_toml(args.config)
    origin = parse_origin(config.public_origin)
    host = origin.host.strip("[]")
    if args.tls_dir is not None:
        ca = DevCA(args.tls_dir, persistent=True)
        cert, key = ca.issue("receiver", tuple(dict.fromkeys((host, *LOCAL_HOSTNAMES))))
        print(f"Local test CA (clients must trust it): {ca.ca_path.resolve()}", file=sys.stderr)
    elif args.cert and args.key:
        cert, key = args.cert, args.key
    else:
        print("ahp serve needs --tls-dir, or --cert and --key", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    print(f"Reference receiver (unofficial) on {config.public_origin}, listening on {args.bind}:{origin.port}",
          file=sys.stderr)
    if config.inspection_endpoint:
        print("The test-only inspection endpoint is ON. Never enable it in production.", file=sys.stderr)
    uvicorn.run(
        create_app(config),
        host=args.bind,
        port=origin.port,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        log_level="warning",
        access_log=False,
    )
    return 0


def add_commands(sub: argparse._SubParsersAction) -> None:
    ca = sub.add_parser("dev-ca", help="create (or reuse) a local test CA")
    ca.add_argument("directory", type=Path)
    ca.set_defaults(handler=dev_ca)

    srv = sub.add_parser("serve", help="run the reference receiver over HTTPS")
    srv.add_argument("--config", type=Path, required=True, help="receiver TOML, see examples/receiver.example.toml")
    srv.add_argument("--tls-dir", type=Path, help="directory of a local test CA (created if missing)")
    srv.add_argument("--cert", type=Path, help="server certificate chain (PEM), instead of --tls-dir")
    srv.add_argument("--key", type=Path, help="server private key (PEM), instead of --tls-dir")
    srv.add_argument("--bind", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    srv.set_defaults(handler=serve)
