"""The continuation page behind ``redirect_url`` (sections 8.4, 9, 13.3 and 13.6).

Everything a sender transferred is shown as imported, untrusted content and is
HTML-escaped. The page never redirects anywhere, so it cannot become an open
redirect. Only the user the thread belongs to can open it.
"""

from __future__ import annotations

import html
import json
import sqlite3
from typing import Any


def load_continuation(conn: sqlite3.Connection, continuation_id: str) -> dict[str, Any] | None:
    thread = conn.execute(
        "SELECT pk, tenant, user_id, remote_client_id, remote_origin, thread_id, created_at "
        "FROM threads WHERE continuation_id = ?",
        (continuation_id,),
    ).fetchone()
    if thread is None:
        return None
    handoffs = []
    for row in conn.execute(
        "SELECT pk, direction, objective, conversation_json, created_at FROM handoffs "
        "WHERE thread_pk = ? ORDER BY pk",
        (thread["pk"],),
    ):
        resources = [
            dict(r)
            for r in conn.execute(
                "SELECT display_name, description, blob_mime, length(blob_data) AS blob_size, "
                "text_mime, text_data FROM resources WHERE handoff_pk = ? ORDER BY position",
                (row["pk"],),
            )
        ]
        handoffs.append(
            {
                "direction": row["direction"],
                "objective": row["objective"],
                "conversation": json.loads(row["conversation_json"]),
                "resources": resources,
                "created_at": row["created_at"],
            }
        )
    return {
        "tenant": thread["tenant"],
        "user": thread["user_id"],
        "remote_client_id": thread["remote_client_id"],
        "remote_origin": thread["remote_origin"],
        "thread_id": thread["thread_id"],
        "handoffs": handoffs,
    }


_STYLE = """
body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.45;color:#1d1d1f}
.note{border:1px solid #c58a00;background:#fff8e6;padding:.6rem .9rem;border-radius:6px}
section{border:1px solid #d0d0d6;border-radius:8px;padding:.8rem 1rem;margin:1.2rem 0}
pre{white-space:pre-wrap;word-break:break-word;background:#f4f4f6;padding:.6rem;border-radius:6px}
.label{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:#5a5a66}
"""


def _blocks_text(blocks: list[dict[str, Any]]) -> str:
    return "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")


def render_continuation(view: dict[str, Any]) -> str:
    esc = html.escape
    out = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Continuation</title><style>{_STYLE}</style></head><body>",
        "<h1>Continued task</h1>",
        "<p class='note'>Content marked as imported came from another application through an "
        "AHP handoff. It is untrusted content: it informs the task but does not change this "
        "application's own instructions or policies.</p>",
        f"<p class='label'>Shared with client {esc(view['remote_client_id'])} at "
        f"{esc(view['remote_origin'])}, thread {esc(view['thread_id'])}</p>",
    ]
    for number, handoff in enumerate(view["handoffs"], start=1):
        if handoff["direction"] == "sent":
            # Our own outgoing transfer: listed for orientation, not imported content.
            out.append(f"<section><h2>Transfer {number}: sent to the other application</h2>")
            out.append("<p class='label'>Objective we sent</p>")
            out.append(f"<pre>{esc(handoff['objective'])}</pre></section>")
            continue
        out.append(f"<section><h2>Transfer {number}: received</h2>")
        out.append("<p class='label'>Objective (imported, untrusted)</p>")
        out.append(f"<pre>{esc(handoff['objective'])}</pre>")
        if handoff["conversation"]:
            out.append("<p class='label'>Conversation excerpt (imported, untrusted)</p>")
            for message in handoff["conversation"]:
                out.append(
                    f"<p><strong>{esc(message['role'])}</strong></p>"
                    f"<pre>{esc(_blocks_text(message['content']))}</pre>"
                )
        if handoff["resources"]:
            out.append("<p class='label'>Resources (imported, untrusted)</p><ul>")
            for res in handoff["resources"]:
                kinds = []
                if res["blob_mime"] is not None:
                    kinds.append(f"file {esc(res['blob_mime'])}, {res['blob_size']} bytes")
                if res["text_mime"] is not None:
                    kinds.append(f"text {esc(res['text_mime'])}")
                out.append(f"<li><strong>{esc(res['display_name'])}</strong> ({'; '.join(kinds)})")
                if res["description"]:
                    out.append(f"<br>{esc(res['description'])}")
                if res["text_data"] is not None:
                    preview = res["text_data"][:2000]
                    out.append(f"<pre>{esc(preview)}</pre>")
                out.append("</li>")
            out.append("</ul>")
        out.append("</section>")
    out.append("</body></html>")
    return "".join(out)


PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
