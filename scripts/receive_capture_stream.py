#!/usr/bin/env python3
"""
Multi-shot local receiver for browser-captured payloads.
Writes each POST JSON body as one line in NDJSON.
Stops when {"action":"done"} is received.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


class StreamHandler(BaseHTTPRequestHandler):
    out_path: Path = Path("output/playwright/dyn_stream.ndjson")

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, {"ok": True})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        text = raw.decode("utf-8", errors="replace")

        obj: dict[str, Any]
        try:
            obj = json.loads(text)
        except Exception:
            obj = {"raw": text}

        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        with self.out_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")

        if obj.get("action") == "done":
            self._send(200, {"ok": True, "stopping": True})
            self.server.should_stop = True  # type: ignore[attr-defined]
            return

        self._send(200, {"ok": True})

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--output", default="output/playwright/dyn_stream.ndjson")
    args = parser.parse_args()

    StreamHandler.out_path = Path(args.output)
    # truncate on startup
    StreamHandler.out_path.parent.mkdir(parents=True, exist_ok=True)
    StreamHandler.out_path.write_text("", encoding="utf-8")

    server = HTTPServer((args.host, args.port), StreamHandler)
    server.timeout = 1.0
    setattr(server, "should_stop", False)
    while not getattr(server, "should_stop", False):
        server.handle_request()


if __name__ == "__main__":
    main()
