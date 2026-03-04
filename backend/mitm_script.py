"""
mitm_script.py — Mitmproxy addon script
Usage: mitmdump -s mitm_script.py --set session_id=<id>
"""

import json
import socket
import threading
import os
from datetime import datetime, timezone
from mitmproxy import http, ctx


class ProxyReconMitmAddon:
    """
    Deep interception addon.
    Sends captured flow data to the FastAPI backend via a simple TCP socket.
    """

    def __init__(self):
        self.session_id = None
        self.flows = []
        self.backend_url = os.getenv("PROXYRECON_BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")

    def load(self, loader):
        loader.add_option("session_id", str, "", "ProxyRecon session ID")

    def configure(self, updates):
        if "session_id" in updates:
            self.session_id = ctx.options.session_id

    def _send_event(self, event: dict):
        """Send event to FastAPI backend via HTTP (fire and forget)."""
        import urllib.request
        event["session_id"] = self.session_id
        try:
            data = json.dumps(event).encode()
            req = urllib.request.Request(
                f"{self.backend_url}/api/mitm_event",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            urllib.request.urlopen(req, timeout=2)
        except Exception as e:
            ctx.log.warn(f"[PROXYRECON] Event delivery failed: {str(e)[:120]}")

    def request(self, flow: http.HTTPFlow) -> None:
        ctx.log.info(f"[PROXYRECON] >> {flow.request.method} {flow.request.pretty_url}")
        event = {
            "type": "mitm_request",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "http_version": flow.request.http_version,
            "headers": dict(flow.request.headers),
            "body": flow.request.content.decode("utf-8", errors="replace")[:1000] if flow.request.content else "",
        }
        threading.Thread(target=self._send_event, args=(event,), daemon=True).start()

    def response(self, flow: http.HTTPFlow) -> None:
        ctx.log.info(f"[PROXYRECON] << {flow.response.status_code} {flow.request.pretty_url}")
        event = {
            "type": "mitm_response",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "url": flow.request.pretty_url,
            "status_code": flow.response.status_code,
            "headers": dict(flow.response.headers),
            "body_preview": flow.response.content.decode("utf-8", errors="replace")[:2000] if flow.response.content else "",
            "content_length": len(flow.response.content or b""),
        }
        threading.Thread(target=self._send_event, args=(event,), daemon=True).start()

    def tls_start_client(self, tls_handshake):
        ctx.log.info(f"[PROXYRECON] TLS Handshake: {tls_handshake.context.client.address}")

    def error(self, flow: http.HTTPFlow) -> None:
        ctx.log.error(f"[PROXYRECON] ERROR: {flow.error}")


addons = [ProxyReconMitmAddon()]
