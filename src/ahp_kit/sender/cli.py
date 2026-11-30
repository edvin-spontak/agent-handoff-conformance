"""``ahp send`` and ``ahp resume``: hand a task to a configured partner from the command line.

    ahp send --config examples/sender.example.toml --to beta --objective "Review the attached note." \\
             --text notes.txt=notes.txt

The sender TOML (see examples/sender.example.toml) never contains tokens; each
partner names an environment variable. Paths in it are relative to the file.
"""

from __future__ import annotations

import argparse
import base64
import mimetypes
import os
import ssl
import sys
import tomllib
from pathlib import Path
from typing import Any

from ..receiver.store import Store
from .client import HandoffSender, Partner, SendError, SenderSettings


def load_sender(path: Path) -> HandoffSender:
    with open(path, "rb") as handle:
        raw = tomllib.load(handle)
    verify: ssl.SSLContext | bool = True
    if raw.get("ca_bundle"):
        verify = ssl.create_default_context(cafile=str(path.parent / raw["ca_bundle"]))
    partners = {}
    for name, entry in raw.get("partners", {}).items():
        token = os.environ.get(entry["token_env"])
        if not token:
            raise SystemExit(f"environment variable {entry['token_env']} is not set")
        partners[name] = Partner(
            name=name,
            discovery_origin=entry["discovery_origin"],
            token=token,
            client_id=entry["client_id"],
            client_origin=entry["client_origin"],
            trusted_redirect_origins=tuple(entry.get("trusted_redirect_origins", ())),
            trusted_endpoint_origins=tuple(entry.get("trusted_endpoint_origins", ())),
        )
    settings = SenderSettings(
        client_id=raw["client_id"], client_origin=raw["client_origin"],
        tenant=raw.get("tenant", "tenant-1"), user=raw.get("user", "user-a"), verify=verify,
    )
    return HandoffSender(settings, partners, Store(path.parent / raw.get("database", "sender.sqlite3")))


def _text_resource(spec: str) -> dict[str, Any]:
    name, _, file = spec.partition("=")
    data = Path(file).read_text(encoding="utf-8")
    return {"name": name, "text": {"type": "inline_text", "mime_type": "text/plain; charset=utf-8", "data": data}}


def _blob_resource(spec: str) -> dict[str, Any]:
    name, _, rest = spec.partition("=")
    file, _, mime = rest.partition(":")
    mime = mime or mimetypes.guess_type(file)[0] or "application/octet-stream"
    data = base64.b64encode(Path(file).read_bytes()).decode("ascii")
    return {"name": name, "blob": {"type": "inline_blob", "mime_type": mime, "data": data}}


def send(args: argparse.Namespace) -> int:
    sender = load_sender(args.config)
    if args.to not in sender.partners:
        print(f"unknown partner '{args.to}'; configured: {', '.join(sender.partners) or 'none'}", file=sys.stderr)
        return 2
    resources = [_text_resource(s) for s in args.text] + [_blob_resource(s) for s in args.blob]
    try:
        result = sender.send(args.to, objective=args.objective, resources=resources, thread_id=args.thread)
    except SendError as exc:
        print(f"handoff failed: {exc}", file=sys.stderr)
        return 1
    print(f"thread {result.thread_id}, {result.attempts} attempt(s)")
    print(f"continue at: {result.redirect_url}")
    return 0


def resume(args: argparse.Namespace) -> int:
    failed = 0
    for result in load_sender(args.config).resume_pending():
        if isinstance(result, SendError):
            failed += 1
            print(f"handoff failed: {result}", file=sys.stderr)
        else:
            print(f"delivered thread {result.thread_id}: {result.redirect_url}")
    return 1 if failed else 0


def add_commands(sub: argparse._SubParsersAction) -> None:
    snd = sub.add_parser("send", help="hand a task to a partner")
    snd.add_argument("--config", type=Path, required=True, help="sender TOML, see examples/sender.example.toml")
    snd.add_argument("--to", required=True, help="partner name from the config")
    snd.add_argument("--objective", required=True)
    snd.add_argument("--thread", help="continue an existing thread ID")
    snd.add_argument("--text", action="append", default=[], metavar="NAME=FILE", help="attach a UTF-8 text file")
    snd.add_argument("--blob", action="append", default=[], metavar="NAME=FILE[:MIME]", help="attach a binary file")
    snd.set_defaults(handler=send)

    res = sub.add_parser("resume", help="resend unfinished transfers after a restart (same bytes, same key)")
    res.add_argument("--config", type=Path, required=True)
    res.set_defaults(handler=resume)
