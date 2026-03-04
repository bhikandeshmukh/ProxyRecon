#!/usr/bin/env python3
"""
Generate a PDF report that maps:
1) Frontend -> backend APIs (payload/headers/response)
2) Backend runtime summary
3) Dynamic target APIs captured via Playwright
"""

from __future__ import annotations

import argparse
import json
import html
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _pretty_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def _wrap_long_lines(text: str, width: int = 120) -> str:
    out_lines: List[str] = []
    for line in str(text).splitlines() or [""]:
        if len(line) <= width:
            out_lines.append(line)
            continue
        i = 0
        while i < len(line):
            out_lines.append(line[i : i + width])
            i += width
    return "\n".join(out_lines)


def _as_text_block(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return _pretty_json(value)
    txt = str(value)
    # Pretty-format JSON-in-string when possible.
    try:
        parsed = json.loads(txt)
        return _pretty_json(parsed)
    except Exception:
        return txt


def _chunk_text(text: str, chunk_size: int = 22000) -> List[str]:
    if len(text) <= chunk_size:
        return [text]
    chunks: List[str] = []
    start = 0
    while start < len(text):
        end = min(start + chunk_size, len(text))
        if end < len(text):
            nl = text.rfind("\n", start, end)
            if nl > start:
                end = nl + 1
        chunks.append(text[start:end])
        start = end
    return chunks


def _code_blocks(text: str, style: ParagraphStyle) -> List[Paragraph]:
    wrapped = _wrap_long_lines(text, width=120)
    flow: List[Paragraph] = []
    for part in _chunk_text(wrapped, chunk_size=22000):
        escaped = html.escape(part).replace("\n", "<br/>")
        flow.append(Paragraph(f"<font name='Courier'>{escaped}</font>", style))
    return flow


def _frontend_backend_contract(target_url: str) -> Dict[str, Any]:
    return {
        "frontend_calls": [
            {
                "api": "POST /api/scan",
                "caller": "frontend/src/lib/api.ts -> startScan()",
                "purpose": "Starts async scan session and returns session_id.",
                "request_headers": {"Content-Type": "application/json"},
                "request_payload_sample": {
                    "url": target_url,
                    "follow_redirects": True,
                    "capture_js": True,
                    "capture_images": False,
                    "depth": 2,
                },
                "response_sample": {"session_id": "c82ec196-fc4", "status": "started"},
            },
            {
                "api": "WS /ws/{session_id}",
                "caller": "frontend/src/lib/useProxyWS.ts -> new WebSocket(...)",
                "purpose": "Live stream of scan events used by all frontend tabs.",
                "request_headers": {"Upgrade": "websocket", "Connection": "Upgrade"},
                "request_payload_sample": "No body (WebSocket handshake).",
                "response_sample": {
                    "stream_event_examples": [
                        {"type": "status", "status": "running", "message": "Scanning..."},
                        {"type": "request", "method": "GET", "url": "https://..."},
                        {"type": "response", "status_code": 200, "url": "https://..."},
                    ]
                },
            },
            {
                "api": "GET /api/sessions",
                "caller": "frontend/src/lib/api.ts -> getSessions()",
                "purpose": "Lists all scan sessions.",
                "request_headers": {"Accept": "application/json"},
                "request_payload_sample": {},
                "response_sample": [
                    {
                        "id": "b075de9d-ca5",
                        "url": target_url,
                        "status": "done",
                        "created_at": "2026-02-27T16:18:48.568834",
                    }
                ],
            },
            {
                "api": "GET /api/session/{session_id}",
                "caller": "Available in backend API (not directly used by current page.tsx)",
                "purpose": "Returns full session with stored events.",
                "request_headers": {"Accept": "application/json"},
                "request_payload_sample": {},
                "response_sample": {
                    "id": "b075de9d-ca5",
                    "url": target_url,
                    "status": "done",
                    "events": [{"type": "status"}, {"type": "request"}, {"type": "response"}],
                },
            },
            {
                "api": "DELETE /api/session/{session_id}",
                "caller": "frontend/src/lib/api.ts -> deleteSession()",
                "purpose": "Deletes a session from backend memory.",
                "request_headers": {"Accept": "application/json"},
                "request_payload_sample": {},
                "response_sample": {"deleted": True},
            },
            {
                "api": "GET /health",
                "caller": "Health endpoint for backend checks",
                "purpose": "Basic backend health status.",
                "request_headers": {"Accept": "application/json"},
                "request_payload_sample": {},
                "response_sample": {"status": "ok", "version": "2.0.0"},
            },
            {
                "api": "POST /api/mitm_event",
                "caller": "backend/mitm_script.py (mitmdump addon)",
                "purpose": "Receives mitmproxy intercepted request/response events.",
                "request_headers": {"Content-Type": "application/json"},
                "request_payload_sample": {
                    "type": "mitm_request",
                    "method": "GET",
                    "url": "https://target.example/path",
                    "headers": {"user-agent": "..."},
                },
                "response_sample": {"ok": True},
            },
        ],
        "ws_event_schema": [
            {"type": "status", "key_fields": ["status", "message"], "used_in_frontend": "status banner"},
            {"type": "log", "key_fields": ["message"], "used_in_frontend": "live stream log lines"},
            {
                "type": "request",
                "key_fields": ["method", "url", "headers", "timestamp"],
                "used_in_frontend": "Live Stream + summary counters",
            },
            {
                "type": "response",
                "key_fields": ["status_code", "url", "headers", "analysis"],
                "used_in_frontend": "Live Stream + Headers panel + risk cards",
            },
            {
                "type": "body_analysis",
                "key_fields": ["findings", "sources_scanned", "redirect_chain"],
                "used_in_frontend": "Body Analysis panel",
            },
            {"type": "cookies", "key_fields": ["cookies"], "used_in_frontend": "Body Analysis panel"},
            {"type": "tls", "key_fields": ["tls_version", "cipher", "cert_*"], "used_in_frontend": "Body Analysis panel"},
            {"type": "fingerprint", "key_fields": ["technologies"], "used_in_frontend": "Summary + Body Analysis"},
            {"type": "mitm_capture", "key_fields": ["status", "message"], "used_in_frontend": "Summary + Stream"},
            {"type": "error", "key_fields": ["error_type", "error", "url"], "used_in_frontend": "Stream + error counter"},
        ],
    }


def _build_pdf(report: Dict[str, Any], output_path: Path) -> None:
    styles = getSampleStyleSheet()
    h1 = styles["Heading1"]
    h2 = styles["Heading2"]
    body = styles["BodyText"]
    mono = ParagraphStyle("MonoBlock", parent=body, fontSize=7.5, leading=9.5, spaceAfter=4)

    story: List[Any] = []

    story.append(Paragraph("ProxyRecon API Data Flow Report", h1))
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"Generated at: {report.get('generated_at', '')}", body))
    story.append(Paragraph(f"Target URL: {report.get('target_url', '')}", body))
    story.append(Spacer(1, 8))

    # Section 1: high-level
    story.append(Paragraph("1) Frontend -> Backend API Mapping", h2))
    rows = [["API", "Frontend Caller", "Purpose"]]
    for item in report["frontend_backend"]["frontend_calls"]:
        rows.append([item["api"], item["caller"], item["purpose"]])
    table = Table(rows, colWidths=[52 * mm, 62 * mm, 72 * mm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF8")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F9FBFF")]),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 8))

    for item in report["frontend_backend"]["frontend_calls"]:
        story.append(Paragraph(f"<b>{item['api']}</b>", body))
        story.append(Paragraph(f"Caller: {item['caller']}", body))
        story.append(Paragraph("Request Headers:", body))
        story.extend(_code_blocks(_as_text_block(item["request_headers"]), mono))
        story.append(Paragraph("Request Payload Sample:", body))
        story.extend(_code_blocks(_as_text_block(item["request_payload_sample"]), mono))
        story.append(Paragraph("Response Sample:", body))
        story.extend(_code_blocks(_as_text_block(item["response_sample"]), mono))
        story.append(Spacer(1, 6))

    # Section 2: WS schema
    story.append(Paragraph("2) WebSocket Event Data Schema", h2))
    ws_rows = [["Event Type", "Key Fields", "Frontend Use"]]
    for evt in report["frontend_backend"]["ws_event_schema"]:
        ws_rows.append([evt["type"], ", ".join(evt["key_fields"]), evt["used_in_frontend"]])
    ws_table = Table(ws_rows, colWidths=[35 * mm, 80 * mm, 71 * mm], repeatRows=1)
    ws_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EAF8EC")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(ws_table)
    story.append(Spacer(1, 8))

    # Section 3: Runtime summary
    story.append(Paragraph("3) Backend Runtime Scan Summary", h2))
    event_counts = report.get("backend_runtime", {}).get("event_counts", {})
    if event_counts:
        erows = [["Event Type", "Count"]] + [[k, str(v)] for k, v in event_counts.items()]
        et = Table(erows, colWidths=[80 * mm, 40 * mm], repeatRows=1)
        et.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#FFF6E8")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ]
            )
        )
        story.append(et)
    else:
        story.append(Paragraph("No backend runtime event summary found.", body))
    story.append(Spacer(1, 8))

    findings = report.get("backend_runtime", {}).get("findings", {})
    if findings:
        story.append(Paragraph("Backend body-analysis findings (sample):", body))
        for k, v in findings.items():
            story.append(Paragraph(f"- {k}: count={v.get('count', 0)}", body))
            sample = v.get("sample", [])
            if sample:
                story.extend(_code_blocks(_as_text_block(sample), mono))
    else:
        story.append(Paragraph("No findings block present in runtime summary.", body))
    story.append(Spacer(1, 8))

    # Section 4: Dynamic APIs
    dynamic = report.get("playwright_dynamic", {})
    story.append(Paragraph("4) Playwright Dynamic API Capture", h2))
    story.append(
        Paragraph(
            f"Captured Count: {dynamic.get('captured_count', 0)} | Target: {dynamic.get('target', report.get('target_url', ''))}",
            body,
        )
    )
    story.append(Spacer(1, 4))

    for idx, item in enumerate(dynamic.get("captured", []), 1):
        story.append(Paragraph(f"<b>{idx}. {item.get('method', '')} {item.get('url', '')}</b>", body))
        story.append(Paragraph("Request Headers:", body))
        story.extend(_code_blocks(_as_text_block(item.get("request_headers", {})), mono))
        story.append(Paragraph("Request Payload:", body))
        story.extend(
            _code_blocks(
                _as_text_block(
                    item.get("request_payload")
                    if "request_payload" in item
                    else item.get("request_payload_preview", "")
                ),
                mono,
            )
        )
        story.append(Paragraph("Response Status:", body))
        story.extend(
            _code_blocks(
                _as_text_block(
                    {
                        "status": item.get("response_status"),
                        "status_text": item.get("response_status_text"),
                    }
                ),
                mono,
            )
        )
        story.append(Paragraph("Response Headers:", body))
        story.extend(_code_blocks(_as_text_block(item.get("response_headers", {})), mono))
        story.append(Paragraph("Response Body:", body))
        story.extend(
            _code_blocks(
                _as_text_block(
                    item.get("response_body")
                    if "response_body" in item
                    else item.get("response_body_preview", "")
                ),
                mono,
            )
        )
        story.append(Spacer(1, 6))

    if dynamic.get("error"):
        story.append(Paragraph(f"Dynamic capture error: {dynamic.get('error')}", body))

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title="ProxyRecon API Report",
        author="Codex",
    )
    doc.build(story)


def build_report_data(
    target_url: str, scan_summary: Dict[str, Any], dynamic_summary: Dict[str, Any]
) -> Dict[str, Any]:
    # Support both previous report format and raw scan-summary format.
    backend_block = scan_summary.get("backend_runtime", scan_summary)
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target_url": target_url,
        "frontend_backend": _frontend_backend_contract(target_url),
        "backend_runtime": {
            "event_counts": backend_block.get("event_counts", {}),
            "findings": backend_block.get("findings", {}),
            "scan_start_response": backend_block.get("scan_start_response", {}),
        },
        "playwright_dynamic": dynamic_summary,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ProxyRecon API PDF report.")
    parser.add_argument(
        "--target-url",
        default="https://www.myntra.com/kurtas/anouk/anouk-mandarin-collar-floral-printed-straight-kurta/30090180/buy",
    )
    parser.add_argument("--scan-json", default="ProxyRecon_API_Report.json")
    parser.add_argument("--dynamic-json", default="output/playwright/myntra_dynamic_api_manual.json")
    parser.add_argument("--pdf-out", default="ProxyRecon_API_Report.pdf")
    parser.add_argument("--json-out", default="ProxyRecon_API_Report.json")
    args = parser.parse_args()

    scan_json_path = Path(args.scan_json)
    dynamic_json_path = Path(args.dynamic_json)
    pdf_out = Path(args.pdf_out)
    json_out = Path(args.json_out)

    scan_summary = _load_json(scan_json_path)
    dynamic_summary = _load_json(dynamic_json_path)
    report_data = build_report_data(args.target_url, scan_summary, dynamic_summary)

    _build_pdf(report_data, pdf_out)
    json_out.write_text(_pretty_json(report_data), encoding="utf-8")

    print(f"PDF: {pdf_out.resolve()}")
    print(f"JSON: {json_out.resolve()}")


if __name__ == "__main__":
    main()
