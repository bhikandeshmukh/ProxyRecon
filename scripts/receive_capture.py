#!/usr/bin/env python3
"""
Tiny one-shot HTTP server to receive POST body and persist it to disk.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


class CaptureHandler(BaseHTTPRequestHandler):
    output_path: Path = Path("output/playwright/myntra_dynamic_full_raw.json")

    def _write_ok(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            text = body.decode("utf-8", errors="replace")

            # Best-effort pretty JSON if valid.
            try:
                parsed: Any = json.loads(text)
                text = json.dumps(parsed, indent=2, ensure_ascii=False)
            except Exception:
                pass

            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.output_path.write_text(text, encoding="utf-8")
            self._write_ok()
        finally:
            # One-shot server: stop after first POST.
            self.server.should_stop = True  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--output", default="output/playwright/myntra_dynamic_full_raw.json")
    args = parser.parse_args()

    CaptureHandler.output_path = Path(args.output)
    server = HTTPServer((args.host, args.port), CaptureHandler)
    server.timeout = 1.0
    setattr(server, "should_stop", False)

    while not getattr(server, "should_stop", False):
        server.handle_request()


if __name__ == "__main__":
    main()
