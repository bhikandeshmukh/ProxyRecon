"""
ProxyRecon Backend — FastAPI + httpx + Mitmproxy (subprocess only)
Run: uvicorn main:app --reload --port 8000
"""

import asyncio
import json
import html
import uuid
import os
import re
import ssl
import socket
import sqlite3
import ipaddress
import sys
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse

import httpx
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

# mitmproxy is used ONLY as subprocess (mitmdump)
# Direct import removed — fixes passlib/bcrypt conflict on Windows

app = FastAPI(title="ProxyRecon API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Setup templates and static files
PROJECT_ROOT = Path(__file__).resolve().parents[1]
templates = Jinja2Templates(directory=str(PROJECT_ROOT / "backend" / "templates"))
app.mount("/static", StaticFiles(directory=str(PROJECT_ROOT / "backend" / "static")), name="static")

# Dashboard route
@app.get("/", response_class=HTMLResponse)
async def serve_dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

sessions: Dict[str, Dict] = {}
ws_clients: Dict[str, List[WebSocket]] = {}
STATE_DIR = PROJECT_ROOT / "output" / "state"
STATE_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR = PROJECT_ROOT / "output" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = STATE_DIR / "proxyrecon.db"
MAX_EVENTS_PER_SESSION = 5000

def _now() -> str:
    """Return current UTC timestamp as ISO string."""
    return datetime.now(timezone.utc).isoformat()

DEFAULT_BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
    "Upgrade-Insecure-Requests": "1",
}

class ScanRequest(BaseModel):
    url: str
    follow_redirects: bool = True
    capture_js: bool = True
    capture_images: bool = False
    depth: int = Field(default=2, ge=1, le=5)

class SessionResponse(BaseModel):
    session_id: str
    status: str

class ReplayFuzzOptions(BaseModel):
    mode: str = "none"  # none|header|query|body
    target: str = ""    # header name / query param / body token
    payloads: List[str] = Field(default_factory=list)

class ReplayRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = None
    use_session_auth: bool = True
    timeout_seconds: int = Field(default=20, ge=3, le=120)
    fuzz: Optional[ReplayFuzzOptions] = None

class AuthProfileUpdate(BaseModel):
    bearer_token: Optional[str] = None
    cookies: Dict[str, str] = Field(default_factory=dict)
    custom_headers: Dict[str, str] = Field(default_factory=dict)
    manual_override: bool = True

class ProjectCreate(BaseModel):
    name: str
    description: str = ""

class TeamUserCreate(BaseModel):
    name: str
    role: str = "analyst"

class WorkflowUpdate(BaseModel):
    project_id: Optional[int] = None
    assignee: str = ""
    status: str = "todo"  # todo|in_progress|blocked|review|done
    tags: List[str] = Field(default_factory=list)

class WorkflowCommentCreate(BaseModel):
    author: str = "analyst"
    comment: str

# ── Broadcaster ────────────────────────────────────────────────────────────
async def broadcast(session_id: str, data: dict):
    if session_id not in ws_clients:
        return
    dead = []
    msg = json.dumps(data)
    for ws in ws_clients[session_id]:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        ws_clients[session_id].remove(ws)
    if session_id in sessions:
        evts = sessions[session_id]["events"]
        if len(evts) < MAX_EVENTS_PER_SESSION:
            evts.append(data)
        elif len(evts) == MAX_EVENTS_PER_SESSION:
            evts.append({"type": "log", "message": f"Event cap reached ({MAX_EVENTS_PER_SESSION}). Further events are streamed but not stored."})

def _db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def _init_db() -> None:
    with _db_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_reports (
                session_id TEXT PRIMARY KEY,
                target_url TEXT,
                created_at TEXT,
                saved_at TEXT,
                risk_score INTEGER DEFAULT 0,
                report_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS team_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_workflow (
                session_id TEXT PRIMARY KEY,
                project_id INTEGER,
                assignee TEXT DEFAULT '',
                status TEXT DEFAULT 'todo',
                tags_json TEXT DEFAULT '[]',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                author TEXT NOT NULL,
                comment TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )

        existing_users = conn.execute("SELECT COUNT(1) AS c FROM team_users").fetchone()
        if not existing_users or int(existing_users["c"]) == 0:
            now = _now()
            conn.execute(
                "INSERT INTO team_users(name, role, created_at) VALUES (?, ?, ?)",
                ("lead-analyst", "lead", now),
            )
            conn.execute(
                "INSERT INTO team_users(name, role, created_at) VALUES (?, ?, ?)",
                ("security-reviewer", "reviewer", now),
            )
        conn.commit()

def _derive_risk_score(report_payload: dict) -> int:
    score = 0

    checks = ((report_payload.get("security_active_checks") or {}).get("checks") or [])
    for chk in checks:
        risk = str(chk.get("risk", "")).upper()
        status = str(chk.get("status", "")).lower()
        if status in {"fail", "warn"}:
            score += {"CRITICAL": 30, "HIGH": 25, "MEDIUM": 15, "LOW": 5}.get(risk, 5)

    findings = report_payload.get("findings", {}) or {}
    for key, bucket in findings.items():
        cnt = int((bucket or {}).get("count", 0))
        if key in {"jwt_tokens", "internal_ips", "sensitive_comments"}:
            score += min(20, cnt * 5)
        elif key in {"api_endpoints", "forms", "hidden_inputs"}:
            score += min(10, cnt)

    if (report_payload.get("mitmproxy") or {}).get("captured"):
        score += 5
    return min(100, max(0, score))

def _persist_scan_payload(session_id: str, report_payload: dict, saved_at: str) -> None:
    with _db_conn() as conn:
        conn.execute(
            """
            INSERT INTO scan_reports(session_id, target_url, created_at, saved_at, risk_score, report_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                target_url=excluded.target_url,
                created_at=excluded.created_at,
                saved_at=excluded.saved_at,
                risk_score=excluded.risk_score,
                report_json=excluded.report_json
            """,
            (
                session_id,
                str(report_payload.get("target_url", "")),
                str(report_payload.get("created_at", "")),
                saved_at,
                _derive_risk_score(report_payload),
                json.dumps(report_payload, ensure_ascii=False),
            ),
        )
        conn.commit()

def _load_saved_report(session_id: str) -> Optional[dict]:
    with _db_conn() as conn:
        row = conn.execute(
            "SELECT report_json FROM scan_reports WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["report_json"])
    except Exception:
        return None

def _load_scan_trend(target_url: str, limit: int = 8) -> List[dict]:
    if not target_url:
        return []
    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT session_id, saved_at, risk_score
            FROM scan_reports
            WHERE target_url = ?
            ORDER BY saved_at DESC
            LIMIT ?
            """,
            (target_url, limit),
        ).fetchall()
    out: List[dict] = []
    for r in rows:
        out.append(
            {
                "session_id": str(r["session_id"]),
                "saved_at": str(r["saved_at"]),
                "risk_score": int(r["risk_score"] or 0),
            }
        )
    return out

def _find_previous_session_for_url(target_url: str, exclude_session_id: str) -> Optional[str]:
    if not target_url:
        return None
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT session_id
            FROM scan_reports
            WHERE target_url = ? AND session_id != ?
            ORDER BY saved_at DESC
            LIMIT 1
            """,
            (target_url, exclude_session_id),
        ).fetchone()
    return str(row["session_id"]) if row else None

def _list_projects() -> List[dict]:
    with _db_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, description, created_at FROM projects ORDER BY id DESC"
        ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "name": str(r["name"]),
            "description": str(r["description"] or ""),
            "created_at": str(r["created_at"]),
        }
        for r in rows
    ]

def _create_project(name: str, description: str = "") -> dict:
    now = _now()
    with _db_conn() as conn:
        cur = conn.execute(
            "INSERT INTO projects(name, description, created_at) VALUES (?, ?, ?)",
            (name.strip(), description.strip(), now),
        )
        conn.commit()
        pid = int(cur.lastrowid)
    return {"id": pid, "name": name.strip(), "description": description.strip(), "created_at": now}

def _list_team_users() -> List[dict]:
    with _db_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, role, created_at FROM team_users ORDER BY id DESC"
        ).fetchall()
    return [
        {"id": int(r["id"]), "name": str(r["name"]), "role": str(r["role"]), "created_at": str(r["created_at"])}
        for r in rows
    ]

def _create_team_user(name: str, role: str) -> dict:
    now = _now()
    with _db_conn() as conn:
        cur = conn.execute(
            "INSERT INTO team_users(name, role, created_at) VALUES (?, ?, ?)",
            (name.strip(), role.strip() or "analyst", now),
        )
        conn.commit()
        uid = int(cur.lastrowid)
    return {"id": uid, "name": name.strip(), "role": role.strip() or "analyst", "created_at": now}

def _get_session_workflow(session_id: str) -> dict:
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT session_id, project_id, assignee, status, tags_json, updated_at
            FROM session_workflow
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        comments = conn.execute(
            """
            SELECT id, author, comment, created_at
            FROM session_comments
            WHERE session_id = ?
            ORDER BY id ASC
            """,
            (session_id,),
        ).fetchall()

    tags: List[str] = []
    if row:
        try:
            tags = json.loads(row["tags_json"] or "[]")
        except Exception:
            tags = []

    return {
        "session_id": session_id,
        "project_id": int(row["project_id"]) if row and row["project_id"] is not None else None,
        "assignee": str(row["assignee"]) if row else "",
        "status": str(row["status"]) if row else "todo",
        "tags": tags,
        "updated_at": str(row["updated_at"]) if row else "",
        "comments": [
            {
                "id": int(c["id"]),
                "author": str(c["author"]),
                "comment": str(c["comment"]),
                "created_at": str(c["created_at"]),
            }
            for c in comments
        ],
    }

def _upsert_session_workflow(
    session_id: str,
    project_id: Optional[int],
    assignee: str,
    status: str,
    tags: List[str],
) -> dict:
    now = _now()
    with _db_conn() as conn:
        conn.execute(
            """
            INSERT INTO session_workflow(session_id, project_id, assignee, status, tags_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                project_id=excluded.project_id,
                assignee=excluded.assignee,
                status=excluded.status,
                tags_json=excluded.tags_json,
                updated_at=excluded.updated_at
            """,
            (
                session_id,
                project_id,
                assignee.strip(),
                (status.strip() or "todo"),
                json.dumps([t.strip() for t in tags if str(t).strip()], ensure_ascii=False),
                now,
            ),
        )
        conn.commit()
    return _get_session_workflow(session_id)

def _add_workflow_comment(session_id: str, author: str, comment: str) -> dict:
    now = _now()
    with _db_conn() as conn:
        cur = conn.execute(
            "INSERT INTO session_comments(session_id, author, comment, created_at) VALUES (?, ?, ?, ?)",
            (session_id, author.strip() or "analyst", comment.strip(), now),
        )
        conn.commit()
        cid = int(cur.lastrowid)
    return {"id": cid, "session_id": session_id, "author": author.strip() or "analyst", "comment": comment.strip(), "created_at": now}

_init_db()

# ── URL Validation / SSRF Protection ──────────────────────────────────────
def _validate_scan_url(url: str) -> Tuple[bool, str]:
    """Validate URL is safe to scan — blocks SSRF to internal/reserved IPs."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Invalid URL"
    if parsed.scheme not in {"http", "https"}:
        return False, "Only http/https URLs are supported"
    host = parsed.hostname or ""
    if not host:
        return False, "No hostname in URL"
    lower_host = host.lower().strip(".")
    if lower_host in {"localhost", "0.0.0.0", "[::]"}:
        return False, f"Blocked: {host} is localhost"
    if lower_host.endswith((".internal", ".local", ".localdomain")):
        return False, f"Blocked: {host} is an internal host"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, f"Blocked: {host} is a private/reserved/loopback IP"
    except ValueError:
        pass  # hostname, not IP — OK
    if lower_host in {"169.254.169.254", "metadata.google.internal"}:
        return False, "Blocked: cloud metadata endpoint"
    return True, ""

# ── Header Analysis ────────────────────────────────────────────────────────
PROXY_HEADER_DB = {
    "x-forwarded-for":            {"category": "PROXY",    "risk": "HIGH",   "desc": "Client IP chain through proxies"},
    "x-forwarded-host":           {"category": "PROXY",    "risk": "MEDIUM", "desc": "Original host before proxy rewrite"},
    "x-forwarded-proto":          {"category": "PROXY",    "risk": "LOW",    "desc": "Original protocol http/https"},
    "x-real-ip":                  {"category": "PROXY",    "risk": "HIGH",   "desc": "Client real IP by proxy"},
    "via":                        {"category": "PROXY",    "risk": "HIGH",   "desc": "Proxy/gateway chain"},
    "forwarded":                  {"category": "PROXY",    "risk": "HIGH",   "desc": "RFC 7239 forwarded header"},
    "x-proxy-id":                 {"category": "PROXY",    "risk": "MEDIUM", "desc": "Proxy server ID leaked"},
    "x-cluster-client-ip":        {"category": "PROXY",    "risk": "MEDIUM", "desc": "Load balancer cluster IP"},
    "cf-ray":                     {"category": "CDN",      "risk": "LOW",    "desc": "Cloudflare ray ID"},
    "cf-connecting-ip":           {"category": "CDN",      "risk": "MEDIUM", "desc": "Cloudflare client IP"},
    "x-amzn-trace-id":            {"category": "CDN",      "risk": "LOW",    "desc": "AWS ALB trace ID"},
    "x-azure-ref":                {"category": "CDN",      "risk": "LOW",    "desc": "Azure CDN reference"},
    "x-cache":                    {"category": "CACHE",    "risk": "LOW",    "desc": "Cache hit/miss status"},
    "x-cache-status":             {"category": "CACHE",    "risk": "LOW",    "desc": "Detailed cache status"},
    "age":                        {"category": "CACHE",    "risk": "LOW",    "desc": "Seconds in cache"},
    "server":                     {"category": "SERVER",   "risk": "MEDIUM", "desc": "Server software disclosure"},
    "x-powered-by":               {"category": "SERVER",   "risk": "MEDIUM", "desc": "Backend tech disclosure"},
    "x-aspnet-version":           {"category": "SERVER",   "risk": "HIGH",   "desc": "ASP.NET version exposed"},
    "x-generator":                {"category": "SERVER",   "risk": "MEDIUM", "desc": "CMS/framework generator"},
    "set-cookie":                 {"category": "SESSION",  "risk": "HIGH",   "desc": "Cookie flags and session data"},
    "strict-transport-security":  {"category": "SECURITY", "risk": "LOW",    "desc": "HSTS policy"},
    "content-security-policy":    {"category": "SECURITY", "risk": "LOW",    "desc": "CSP protection"},
    "x-frame-options":            {"category": "SECURITY", "risk": "LOW",    "desc": "Clickjacking protection"},
    "x-content-type-options":     {"category": "SECURITY", "risk": "LOW",    "desc": "MIME sniffing protection"},
    "access-control-allow-origin":{"category": "CORS",     "risk": "MEDIUM", "desc": "CORS policy"},
    "www-authenticate":           {"category": "AUTH",     "risk": "MEDIUM", "desc": "Auth challenge method"},
}

def analyze_response_headers(headers: dict) -> dict:
    findings, proxy_headers, security_missing = [], [], []
    risk_score = 0
    lh = {k.lower(): v for k, v in headers.items()}

    for hk, hv in lh.items():
        if hk in PROXY_HEADER_DB:
            info = PROXY_HEADER_DB[hk]
            entry = {"header": hk, "value": hv, **info}
            findings.append(entry)
            if info["category"] == "PROXY":
                proxy_headers.append(entry)
            risk_score += {"HIGH": 30, "MEDIUM": 15, "LOW": 5}.get(info["risk"], 0)

    for sh, msg in {
        "strict-transport-security": "HSTS missing",
        "content-security-policy":   "No CSP — XSS risk",
        "x-frame-options":           "Clickjacking possible",
        "x-content-type-options":    "MIME sniffing risk",
    }.items():
        if sh not in lh:
            security_missing.append({"header": sh, "message": msg, "risk": "MEDIUM"})
            risk_score += 10

    if risk_score >= 80:   overall = "CRITICAL"
    elif risk_score >= 50: overall = "HIGH"
    elif risk_score >= 25: overall = "MEDIUM"
    else:                  overall = "LOW"

    return {
        "findings": findings,
        "proxy_headers": proxy_headers,
        "security_missing": security_missing,
        "risk_score": risk_score,
        "overall_risk": overall,
        "proxy_detected": len(proxy_headers) > 0,
        "proxy_count": len(proxy_headers),
    }

# ── Body Analysis ──────────────────────────────────────────────────────────
def _dedupe_keep_order(items: List[str], limit: Optional[int] = None) -> List[str]:
    seen = set()
    out: List[str] = []
    for raw in items:
        item = str(raw).strip() if raw is not None else ""
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if limit and len(out) >= limit:
            break
    return out

def _normalize_candidate_url(base_url: str, candidate: str) -> Optional[str]:
    if not candidate:
        return None
    c = candidate.strip().strip('"\'`')
    if not c:
        return None

    # Decode common JS-escaped path forms used in hidden endpoint strings.
    c = c.replace("\\/", "/")
    c = re.sub(r"\\u002f", "/", c, flags=re.IGNORECASE)
    c = re.sub(r"\\x2f", "/", c, flags=re.IGNORECASE)
    c = re.sub(r"\$\{[^}]+\}", "{VAR}", c)

    lc = c.lower()
    if lc.startswith(("javascript:", "mailto:", "data:", "#")):
        return None

    if c.startswith("//"):
        scheme = urlparse(base_url).scheme or "https"
        return f"{scheme}:{c}"

    if lc.startswith(("http://", "https://", "ws://", "wss://")):
        return c

    if any(ch in c for ch in [" ", "<", ">"]):
        return None

    if c.startswith(("/", "./", "../")) or "/" in c or "?" in c:
        return urljoin(base_url, c)

    return c

def extract_script_urls(body: str, base_url: str, limit: int = 20) -> List[str]:
    urls: List[str] = []

    # Classic <script src="...">
    script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.IGNORECASE)
    for src in script_srcs:
        normalized = _normalize_candidate_url(base_url, src)
        if normalized and normalized.startswith(("http://", "https://")):
            urls.append(normalized)

    # Hidden/dynamic JS asset strings in HTML/inline scripts.
    literal_js_paths = re.findall(r'["\']((?:/|\./|\.\./)[^"\']+?\.js(?:\?[^"\']*)?)["\']', body, re.IGNORECASE)
    for p in literal_js_paths:
        normalized = _normalize_candidate_url(base_url, p)
        if normalized and normalized.startswith(("http://", "https://")):
            urls.append(normalized)

    literal_js_abs = re.findall(r'["\'](https?://[^"\']+?\.js(?:\?[^"\']*)?)["\']', body, re.IGNORECASE)
    for p in literal_js_abs:
        normalized = _normalize_candidate_url(base_url, p)
        if normalized and normalized.startswith(("http://", "https://")):
            urls.append(normalized)

    return _dedupe_keep_order(urls, limit=limit)

def extract_internal_links(body: str, base_url: str, limit: int = 30) -> List[str]:
    links = re.findall(r'<a[^>]+href=["\']([^"\']+)["\']', body, re.IGNORECASE)
    base = urlparse(base_url)
    candidates = []
    for href in links:
        normalized = _normalize_candidate_url(base_url, href)
        if not normalized or not normalized.startswith(("http://", "https://")):
            continue
        parsed = urlparse(normalized)
        if parsed.netloc != base.netloc:
            continue
        clean = normalized.split("#")[0]
        if clean:
            candidates.append(clean)
    return _dedupe_keep_order(candidates, limit=limit)

def merge_findings(finding_groups: List[List[dict]], per_type_limit: int = 80) -> List[dict]:
    merged: Dict[str, dict] = {}
    for group in finding_groups:
        for finding in group or []:
            finding_type = finding.get("type")
            if not finding_type:
                continue
            if finding_type not in merged:
                merged[finding_type] = {
                    "type": finding_type,
                    "label": finding.get("label", finding_type.replace("_", " ").title()),
                    "data": [],
                }
            merged[finding_type]["data"].extend([str(v) for v in finding.get("data", []) if v is not None])

    output = []
    for entry in merged.values():
        entry_type = str(entry.get("type", ""))
        limit = per_type_limit
        if entry_type in {"api_endpoints", "api_endpoint_details"}:
            limit = max(limit, 250)
        entry["data"] = _dedupe_keep_order(entry["data"], limit=limit)
        if entry["data"]:
            output.append(entry)
    return output

def _looks_like_api_candidate(path_or_url: str) -> bool:
    lowered = str(path_or_url or "").lower().strip()
    parsed = None
    if lowered.startswith(("http://", "https://", "ws://", "wss://")):
        parsed = urlparse(lowered)
        test_path = parsed.path or ""
        test_query = parsed.query or ""
    else:
        test_path = lowered
        test_query = ""

    if not test_path or test_path in ["/", "."]:
        return False
    if test_path.endswith((
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".map", ".eot", ".ttf", ".otf", ".mp4", ".webm",
        ".pdf", ".zip", ".gz", ".tar"
    )):
        return False

    host = parsed.netloc if parsed else ""
    if host.startswith("api.") or ".api." in host:
        return True

    # Strong API indicators.
    if any(x in test_path for x in ["/api", "graphql", "/gateway/", "/rest/", "/rpc/", "/ajax/"]):
        return True

    # Versioned API patterns.
    if re.search(r"/(v|ver|version)\d+(/|$)", test_path):
        return True

    # Common auth / internal / business endpoint names.
    if re.search(r"/(auth|oauth|token|login|signin|signup|session|graphql|admin|internal|private|user|users|account|profile|order|orders|payment|billing|checkout|search|query|filter|config|settings|metric|metrics|health|status)\b", test_path):
        return True

    # OpenAPI / docs indicators often lead to hidden APIs.
    if any(x in test_path for x in ["openapi", "swagger", "api-docs"]):
        return True

    # If query has API-ish params, keep as candidate.
    if any(x in test_query for x in ["api", "token", "auth", "graphql", "endpoint"]):
        return True

    return False

def _endpoint_purpose_label(endpoint_url: str) -> str:
    parsed = urlparse(endpoint_url)
    path = (parsed.path or "").lower()
    checks = [
        (["graphql"], "GraphQL"),
        (["login", "signin", "signup", "auth", "token", "oauth"], "Authentication"),
        (["user", "users", "profile", "account", "member"], "User/Profile"),
        (["admin", "manage", "moderator"], "Admin"),
        (["search", "query", "filter"], "Search/Query"),
        (["related", "cross-sell", "recommend"], "Recommendations"),
        (["payment", "billing", "invoice", "checkout", "order"], "Payments/Orders"),
        (["upload", "file", "media", "download"], "Files/Storage"),
        (["report", "analytics", "metric", "stats"], "Analytics/Reports"),
        (["config", "setting", "feature-flag"], "Configuration"),
        (["internal", "private", "debug"], "Internal/Debug"),
    ]
    for keys, label in checks:
        if any(k in path for k in keys):
            return label
    return "General API"

def analyze_body(body: str, url: str) -> list:
    findings = []
    if not body:
        return findings

    endpoint_records: List[dict] = []
    var_endpoint_map: Dict[str, str] = {}

    def _push_endpoint(raw_candidate: str, method: str = "GET", source: str = "html"):
        normalized = _normalize_candidate_url(url, raw_candidate)
        if not normalized:
            return
        if not _looks_like_api_candidate(normalized):
            return
        endpoint_records.append({
            "url": normalized,
            "method": method.upper(),
            "purpose": _endpoint_purpose_label(normalized),
            "source": source,
        })

    # Extract endpoint-like variables (e.g. const userApi = "/v1/users").
    for vm in re.finditer(r'(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        var_name = vm.group(1)
        var_val = vm.group(2)
        normalized = _normalize_candidate_url(url, var_val)
        if normalized and _looks_like_api_candidate(normalized):
            var_endpoint_map[var_name] = normalized
            _push_endpoint(normalized, "GET", "var_assign")

    # Template variable assignments (e.g. const userApi = `${BASE}/users`).
    for vm in re.finditer(r'(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*`([^`]+)`', body, re.IGNORECASE):
        var_name = vm.group(1)
        var_tpl = re.sub(r'\$\{[^}]+\}', '{VAR}', vm.group(2))
        normalized = _normalize_candidate_url(url, var_tpl)
        if normalized and _looks_like_api_candidate(normalized):
            var_endpoint_map[var_name] = normalized
            _push_endpoint(normalized, "GET", "var_assign_tpl")

    # fetch(variable) / axios.get(variable) style calls.
    for vm in re.finditer(r'fetch\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,|\))', body, re.IGNORECASE):
        vname = vm.group(1)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], "GET", "fetch_var")

    for vm in re.finditer(r'axios\.(get|post|put|patch|delete|options|head)\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[),]', body, re.IGNORECASE):
        vname = vm.group(2)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], vm.group(1), "axios_var")

    for vm in re.finditer(r'\.open\(\s*["\'](GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)["\']\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[),]', body, re.IGNORECASE):
        vname = vm.group(2)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], vm.group(1), "xhr_var")

    for vm in re.finditer(r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)', body, re.IGNORECASE | re.DOTALL):
        vname = vm.group(1)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], "GET", "jquery_ajax_var")

    for vm in re.finditer(r'axios\s*\(\s*\{[^}]*url\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)', body, re.IGNORECASE | re.DOTALL):
        vname = vm.group(1)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], "GET", "axios_config_var")

    # Use endpoint-like object values too: { endpoint: "/v1/items" }
    for vm in re.finditer(r'["\'](?:url|uri|endpoint|path|route)["\']\s*:\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "object_url_value")

    # Assignment style: apiUrl = '/v1/users'
    for vm in re.finditer(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["\']([^"\']*(?:/api|/v\d+|graphql|/auth|/token)[^"\']*)["\']', body, re.IGNORECASE):
        var_name = vm.group(1)
        var_val = vm.group(2)
        normalized = _normalize_candidate_url(url, var_val)
        if normalized and _looks_like_api_candidate(normalized):
            var_endpoint_map[var_name] = normalized
            _push_endpoint(normalized, "GET", "assign")

    # Endpoint arrays: ["/v1/a", "/v1/b"]
    for vm in re.finditer(r'\[(.*?)\]', body, re.IGNORECASE | re.DOTALL):
        chunk = vm.group(1)
        if "/api" not in chunk and "/v" not in chunk and "graphql" not in chunk:
            continue
        for am in re.finditer(r'["\']([^"\']+)["\']', chunk):
            _push_endpoint(am.group(1), "GET", "array_literal")

    # Encoded API paths in URLSearchParams or query builders.
    for vm in re.finditer(r'URLSearchParams\s*\(\s*\{[^}]*\}\s*\)', body, re.IGNORECASE | re.DOTALL):
        _ = vm  # marker for future extension

    for vm in re.finditer(r'["\'](/[^"\']*(?:api|graphql|auth|token|v\d+)[^"\']*)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "path_literal_broad")

    for vm in re.finditer(r'["\'](https?://[^"\']*(?:api|graphql|auth|token|v\d+)[^"\']*)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "url_literal_broad")

    # Request-like helpers: request('/v1/x'), apiClient('/v1/y'), http('/v1/z')
    for vm in re.finditer(r'(?:request|apiClient|http|client)\s*\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "client_helper")

    # Request helper with method + url object.
    for vm in re.finditer(r'(?:request|apiClient|http|client)\s*\(\s*\{[^}]*method\s*:\s*["\']([A-Za-z]+)["\'][^}]*url\s*:\s*["\']([^"\']+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(vm.group(2), vm.group(1), "client_helper_obj")

    for vm in re.finditer(r'(?:request|apiClient|http|client)\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\'][^}]*method\s*:\s*["\']([A-Za-z]+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(vm.group(1), vm.group(2), "client_helper_obj")

    # WebSocket endpoint hints.
    for vm in re.finditer(r'["\'](wss?://[^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "ws_literal")

    # String-concat fetch: fetch(API_BASE + '/users')
    for vm in re.finditer(r'fetch\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\+\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        vname = vm.group(1)
        suffix = vm.group(2)
        if vname in var_endpoint_map:
            _push_endpoint(f"{var_endpoint_map[vname]}{suffix}", "GET", "fetch_concat")

    # Concat template inside strings: "/api/v1/" + id + "/detail"
    for vm in re.finditer(r'["\']((?:/[^"\']*)+/)["\']\s*\+\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\+\s*["\'](/[^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(f"{vm.group(1)}{{VAR}}{vm.group(2)}", "GET", "concat_template")

    # JSON key-based route declarations.
    for vm in re.finditer(r'["\'](?:route|path|endpoint|api)["\']\s*:\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "route_key")

    # window.__CONFIG__ or runtime config paths.
    for vm in re.finditer(r'__CONFIG__\s*=\s*\{([\s\S]*?)\}\s*;', body, re.IGNORECASE):
        cfg = vm.group(1)
        for cm in re.finditer(r'["\']([^"\']*(?:api|graphql|auth|token|v\d+)[^"\']*)["\']', cfg, re.IGNORECASE):
            _push_endpoint(cm.group(1), "GET", "runtime_config")

    # API base domain declarations.
    for vm in re.finditer(r'["\'](https?://(?:api\.|[^/]+/api)[^"\']*)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "api_domain_literal")

    # URLs encoded as escaped JSON strings.
    for vm in re.finditer(r'["\']((?:\\u002f|\\x2f|\\/).*(?:api|graphql|auth|token|v\d+).*)["\']', body, re.IGNORECASE):
        _push_endpoint(vm.group(1), "GET", "escaped_api_literal")

    # Heuristic fallback: any quoted path with >=2 segments and suspicious keywords.
    for vm in re.finditer(r'["\']((?:/|\./|\.\./)[^"\']+)["\']', body, re.IGNORECASE):
        cand = vm.group(1)
        lc = cand.lower()
        if any(k in lc for k in ["api", "graphql", "auth", "token", "login", "admin", "internal", "private", "/v1", "/v2", "/v3"]):
            _push_endpoint(cand, "GET", "heuristic_fallback")

    # Variable-based URL joins: API_BASE + '/x' stored again
    for vm in re.finditer(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\+\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        dst = vm.group(1)
        base_var = vm.group(2)
        suffix = vm.group(3)
        if base_var in var_endpoint_map:
            joined = f"{var_endpoint_map[base_var]}{suffix}"
            var_endpoint_map[dst] = joined
            _push_endpoint(joined, "GET", "var_join")

    # fetch(varWithJoinedPath)
    for vm in re.finditer(r'fetch\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[),]', body, re.IGNORECASE):
        vname = vm.group(1)
        if vname in var_endpoint_map:
            _push_endpoint(var_endpoint_map[vname], "GET", "fetch_var_resolved")

    # post/get helper wrappers with string first arg.
    for vm in re.finditer(r'(get|post|put|patch|del|delete)\s*\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        meth_raw = str(vm.group(1) or "").lower()
        meth = "DELETE" if meth_raw in {"del", "delete"} else meth_raw.upper()
        if meth in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            _push_endpoint(vm.group(2), meth, "helper_method")

    # Promise-based api maps: endpoints = { users: '/v1/users' }
    for vm in re.finditer(r'\{([\s\S]{0,5000})\}', body, re.IGNORECASE):
        block = vm.group(1)
        if "api" not in block.lower() and "graphql" not in block.lower() and "/v" not in block.lower():
            continue
        for pm in re.finditer(r'[A-Za-z0-9_$"\']+\s*:\s*["\']([^"\']+)["\']', block, re.IGNORECASE):
            _push_endpoint(pm.group(1), "GET", "object_map")

    # Last pass for missed explicit endpoints with method hints nearby.
    for vm in re.finditer(r"(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+[\"']([^\"']+)[\"']", body, re.IGNORECASE):
        _push_endpoint(vm.group(2), vm.group(1), "method_literal")

    deduped_records = []

    for m in re.finditer(r'fetch\(\s*["\']([^"\']+)["\']\s*,\s*\{[^}]*method\s*:\s*["\']([A-Za-z]+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(m.group(1), m.group(2), "fetch")

    for m in re.finditer(r'fetch\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "fetch")
    for m in re.finditer(r'fetch\(\s*`([^`]+)`', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "fetch")

    for m in re.finditer(r'axios\.(get|post|put|patch|delete|options|head)\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(2), m.group(1), "axios")
    for m in re.finditer(r'axios\.[a-z]+\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "axios")

    for m in re.finditer(r'\.open\(\s*["\'](GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)["\']\s*,\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(2), m.group(1), "xhr")

    for m in re.finditer(r'new\s+URL\(\s*["\']([^"\']+)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "url_ctor")

    for m in re.finditer(r'["\'](https?://[^"\']*(?:/api/|/v\d+/|/gateway/|graphql)[^"\']*)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "literal")
    for m in re.finditer(r'["\']((?:/|\\.{1,2}/)[^"\']*(?:/api/|/v\d+/|/gateway/|graphql)[^"\']*)["\']', body, re.IGNORECASE):
        _push_endpoint(m.group(1), "GET", "literal")

    # Generic template-style endpoint builders:
    # Matches patterns like: "/api/v2/users/" + userId + "/profile"
    generic_template_re = re.compile(
        r"""[\"']((?:/[A-Za-z0-9._-]+)+/)[\"']\s*\+\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\+\s*[\"'](/[^\"']+)[\"']""",
        re.IGNORECASE,
    )
    for m in generic_template_re.finditer(body):
        prefix = m.group(1)
        suffix = m.group(2)
        concrete = f"{prefix}{{ID}}{suffix}"
        _push_endpoint(concrete, "GET", "template")

    # ES6 template literals: `${baseUrl}/api/v2/items/${id}`
    for m in re.finditer(r'`([^`]*\$\{[^}]+\}[^`]*)`', body):
        tpl = m.group(1)
        concrete = re.sub(r'\$\{[^}]+\}', '{VAR}', tpl)
        if _looks_like_api_candidate(concrete):
            _push_endpoint(concrete, "GET", "template_literal")

    # URL-like literals with escaped slashes: "\/api\/v1\/users" or "\u002fapi\u002fv1"
    for m in re.finditer(r'["\']((?:\\/|\\u002f|\\x2f)[^"\']+)["\']', body, re.IGNORECASE):
        escaped_path = m.group(1)
        _push_endpoint(escaped_path, "GET", "escaped_literal")

    # Generic API-ish path literals even without explicit /api token.
    path_literal_re = re.compile(
        r'["\']((?:/|\.\./|\./)(?:[A-Za-z0-9._~\-]+/){1,5}(?:[A-Za-z0-9._~\-]+)?(?:\?[A-Za-z0-9_\-=&%]+)?)["\']',
        re.IGNORECASE,
    )
    for m in path_literal_re.finditer(body):
        cand = m.group(1)
        if cand and _looks_like_api_candidate(cand):
            _push_endpoint(cand, "GET", "path_literal")

    # axios config style: axios({ method: 'post', url: '/v1/auth/login' })
    for m in re.finditer(r'axios\s*\(\s*\{[^}]*method\s*:\s*["\']([A-Za-z]+)["\'][^}]*url\s*:\s*["\']([^"\']+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(m.group(2), m.group(1), "axios_config")
    for m in re.finditer(r'axios\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\'][^}]*method\s*:\s*["\']([A-Za-z]+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(m.group(1), m.group(2), "axios_config")

    # jQuery ajax style: $.ajax({ url: '/api/x', type: 'POST' })
    for m in re.finditer(r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\'][^}]*?(?:type|method)\s*:\s*["\']([A-Za-z]+)["\']', body, re.IGNORECASE | re.DOTALL):
        _push_endpoint(m.group(1), m.group(2), "jquery_ajax")

    # Common API base variables: const API_BASE = '/v1'; then `${API_BASE}/users`
    for m in re.finditer(r'(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["\']([^"\']*(?:/api|/v\d+|graphql)[^"\']*)["\']', body, re.IGNORECASE):
        base_var = m.group(1)
        base_val = m.group(2)
        _push_endpoint(base_val, "GET", "api_base_var")
        join_re = re.compile(rf'\$\{{\s*{re.escape(base_var)}\s*\}}([^`\"\']+)', re.IGNORECASE)
        for jm in join_re.finditer(body):
            _push_endpoint(f"{base_val}{jm.group(1)}", "GET", "api_base_join")

    deduped_records = []
    seen_key = set()
    for rec in endpoint_records:
        key = (rec["method"], rec["url"])
        if key in seen_key:
            continue
        seen_key.add(key)
        deduped_records.append(rec)
        if len(deduped_records) >= 180:
            break

    endpoints = _dedupe_keep_order([rec["url"] for rec in deduped_records], limit=120)
    if endpoints:
        findings.append({"type": "api_endpoints", "data": endpoints, "label": "API Endpoints Found"})

    endpoint_details = _dedupe_keep_order(
        [f'{rec["method"]} {rec["url"]} -> {rec["purpose"]} [source={rec.get("source", "unknown")}]' for rec in deduped_records],
        limit=120,
    )
    if endpoint_details:
        findings.append({"type": "api_endpoint_details", "data": endpoint_details, "label": "API Endpoint Purpose Mapping"})

    forms_raw = re.findall(r'<form[^>]*action=["\']([^"\']+)["\']', body, re.IGNORECASE)
    forms = _dedupe_keep_order(
        [(_normalize_candidate_url(url, action) or action) for action in forms_raw],
        limit=20,
    )
    if forms:
        findings.append({"type": "forms", "data": forms, "label": "Form Actions"})

    hidden_names = []
    hidden_tags = re.findall(r'<input[^>]*type\s*=\s*["\']?hidden["\']?[^>]*>', body, re.IGNORECASE)
    for tag in hidden_tags:
        name_match = re.search(r'name\s*=\s*["\']?([^"\'\s>]+)', tag, re.IGNORECASE)
        if name_match:
            hidden_names.append(name_match.group(1))
    hidden_inputs = _dedupe_keep_order(hidden_names, limit=20)
    if hidden_inputs:
        findings.append({"type": "hidden_inputs", "data": hidden_inputs, "label": "Hidden Input Fields"})

    scripts = extract_script_urls(body, url, limit=20)
    if scripts:
        findings.append({"type": "js_files", "data": scripts, "label": "JavaScript Files"})

    emails = _dedupe_keep_order(
        re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body),
        limit=20,
    )
    if emails:
        findings.append({"type": "emails", "data": emails, "label": "Email Addresses"})

    comments = re.findall(r'<!--(.*?)-->', body, re.DOTALL)
    sensitive = [c.strip() for c in comments if any(
        kw in c.lower() for kw in ["todo", "fixme", "password", "key", "secret", "debug", "admin", "hack", "temp"]
    )]
    sensitive = _dedupe_keep_order([c[:200] for c in sensitive], limit=10)
    if sensitive:
        findings.append({"type": "sensitive_comments", "data": sensitive, "label": "Sensitive Comments"})

    jwts = _dedupe_keep_order(
        [j[:80] + "..." for j in re.findall(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', body)],
        limit=10,
    )
    if jwts:
        findings.append({"type": "jwt_tokens", "data": jwts, "label": "JWT Tokens Found"})

    ip_pattern = (
        r'\b(?:'
        r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
        r'172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|'
        r'192\.168\.\d{1,3}\.\d{1,3}'
        r')\b'
    )
    ips = _dedupe_keep_order(re.findall(ip_pattern, body), limit=20)
    if ips:
        findings.append({"type": "internal_ips", "data": ips, "label": "Internal IP Addresses"})

    return findings

def _parse_endpoint_detail(line: str) -> Optional[dict]:
    raw = str(line)
    m = re.match(r"^\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(\S+)\s+->\s+(.+?)\s*(?:\[source=([A-Za-z0-9_\-]+)\])?\s*$", raw)
    if not m:
        return None
    purpose = str(m.group(3) or "").strip()
    source = str(m.group(4) or "body_static").strip() or "body_static"
    return {
        "method": m.group(1).upper(),
        "url": m.group(2),
        "purpose": purpose,
        "source": source,
    }

def _api_records_from_findings(findings: List[dict], source_url: str, source_kind: str) -> List[dict]:
    out: List[dict] = []
    for f in findings or []:
        if str(f.get("type")) != "api_endpoint_details":
            continue
        for item in (f.get("data") or []):
            parsed = _parse_endpoint_detail(str(item))
            if not parsed:
                continue
            out.append(
                {
                    "method": parsed["method"],
                    "url": parsed["url"],
                    "purpose": parsed["purpose"],
                    "source": str(parsed.get("source") or "body_static"),
                    "source_url": source_url,
                    "source_kind": source_kind,
                }
            )
    return out

def _headers_to_lower(headers: Optional[dict]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        out[str(k).lower()] = str(v)
    return out

def _infer_auth_type(headers: Optional[dict], url: str) -> str:
    h = _headers_to_lower(headers)
    auth = h.get("authorization", "")
    cookie = h.get("cookie", "")
    if auth.startswith("Bearer "):
        return "bearer"
    if auth.startswith("Basic "):
        return "basic"
    if auth:
        return "authorization-header"
    if cookie:
        return "cookie-session"
    path = urlparse(url).path.lower()
    if any(x in path for x in ["auth", "login", "signin", "token", "oauth"]):
        return "auth-endpoint"
    return "none"


def _summarize_payload_fields(text: str, max_fields: int = 12) -> List[str]:
    raw = str(text or "").strip()
    if not raw:
        return []
    fields: List[str] = []
    try:
        if (raw.startswith("{") and raw.endswith("}")) or (raw.startswith("[") and raw.endswith("]")):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                fields.extend([str(k) for k in parsed.keys()])
            elif isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                fields.extend([str(k) for k in parsed[0].keys()])
    except Exception:
        pass

    if not fields:
        for m in re.finditer(r'"([A-Za-z0-9_\-]{2,40})"\s*:', raw):
            fields.append(m.group(1))

    return _dedupe_keep_order(fields, limit=max_fields)


def _infer_data_entities(text: str, max_items: int = 10) -> List[str]:
    t = str(text or "").lower()
    if not t:
        return []
    rules = [
        ("product", "Product/Catalog"),
        ("sku", "SKU/Inventory"),
        ("price", "Pricing"),
        ("discount", "Pricing"),
        ("cart", "Cart"),
        ("order", "Order"),
        ("payment", "Payment"),
        ("address", "Address"),
        ("user", "User/Profile"),
        ("profile", "User/Profile"),
        ("auth", "Authentication"),
        ("token", "Authentication"),
        ("review", "Ratings/Reviews"),
        ("search", "Search/Discovery"),
        ("recommend", "Recommendations"),
    ]
    out: List[str] = []
    for kw, label in rules:
        if kw in t:
            out.append(label)
    return _dedupe_keep_order(out, limit=max_items)


def _infer_db_table_mapping(path: str, entities: List[str], req_fields: List[str], resp_fields: List[str], max_tables: int = 8) -> List[dict]:
    table_scores: Dict[str, int] = {}
    table_reasons: Dict[str, List[str]] = {}

    def _add(table: str, score: int, reason: str):
        t = table.strip()
        if not t:
            return
        table_scores[t] = int(table_scores.get(t, 0)) + int(score)
        if t not in table_reasons:
            table_reasons[t] = []
        if reason not in table_reasons[t]:
            table_reasons[t].append(reason)

    entity_map = {
        "Product/Catalog": ["products", "product_variants", "catalog_items"],
        "SKU/Inventory": ["inventory", "sku_stock", "warehouses"],
        "Pricing": ["prices", "discounts", "promotions"],
        "Cart": ["carts", "cart_items"],
        "Order": ["orders", "order_items", "shipments"],
        "Payment": ["payments", "transactions", "refunds"],
        "Address": ["addresses", "user_addresses"],
        "User/Profile": ["users", "user_profiles", "customer_accounts"],
        "Authentication": ["users", "sessions", "oauth_tokens", "refresh_tokens"],
        "Ratings/Reviews": ["reviews", "ratings"],
        "Search/Discovery": ["search_index", "catalog_items", "query_logs"],
        "Recommendations": ["recommendations", "user_events"],
    }

    for ent in entities or []:
        for tbl in entity_map.get(str(ent), []):
            _add(tbl, 3, f"entity={ent}")

    path_l = str(path or "").lower()
    path_rules = [
        ("/product", ["products", "product_variants"]),
        ("/catalog", ["catalog_items", "products"]),
        ("/sku", ["sku_stock", "inventory"]),
        ("/inventory", ["inventory", "warehouses"]),
        ("/price", ["prices", "discounts"]),
        ("/cart", ["carts", "cart_items"]),
        ("/order", ["orders", "order_items"]),
        ("/payment", ["payments", "transactions"]),
        ("/auth", ["sessions", "oauth_tokens", "users"]),
        ("/user", ["users", "user_profiles"]),
        ("/review", ["reviews", "ratings"]),
        ("/search", ["search_index", "query_logs"]),
    ]
    for kw, tables in path_rules:
        if kw in path_l:
            for t in tables:
                _add(t, 2, f"path~{kw}")

    field_text = " ".join([str(x) for x in (req_fields or []) + (resp_fields or [])]).lower()
    field_rules = [
        ("product", ["products", "catalog_items"]),
        ("sku", ["sku_stock", "inventory"]),
        ("price", ["prices", "discounts"]),
        ("cart", ["carts", "cart_items"]),
        ("order", ["orders", "order_items"]),
        ("payment", ["payments", "transactions"]),
        ("user", ["users", "user_profiles"]),
        ("email", ["users", "customer_accounts"]),
        ("token", ["sessions", "oauth_tokens"]),
        ("address", ["addresses", "user_addresses"]),
        ("review", ["reviews", "ratings"]),
    ]
    for kw, tables in field_rules:
        if kw in field_text:
            for t in tables:
                _add(t, 1, f"field~{kw}")

    ranked = sorted(table_scores.items(), key=lambda kv: (-int(kv[1]), kv[0]))
    out: List[dict] = []
    for table, score in ranked[:max_tables]:
        score_i = int(score)
        conf = "high" if score_i >= 6 else "medium" if score_i >= 3 else "low"
        out.append(
            {
                "table": table,
                "score": score_i,
                "confidence": conf,
                "reasons": table_reasons.get(table, [])[:4],
            }
        )
    return out


def _infer_backend_data_flow(endpoint: dict) -> dict:
    url = str(endpoint.get("url", ""))
    parsed = urlparse(url)
    host = str(parsed.netloc or "")
    path = str(parsed.path or "")
    ctype = str(endpoint.get("sample_response_content_type", "") or "")
    body_preview = str(endpoint.get("sample_response_body_preview", "") or "")
    req_payload = str(endpoint.get("sample_request_payload", "") or "")

    p = path.lower()
    h = host.lower()

    backend_hint = "Unknown backend service"
    if "graphql" in p:
        backend_hint = "GraphQL backend gateway"
    elif any(x in p for x in ["/search", "/query", "/discover", "/feed"]):
        backend_hint = "Search / discovery service"
    elif any(x in p for x in ["/product", "/catalog", "/item", "/sku"]):
        backend_hint = "Catalog service"
    elif any(x in p for x in ["/auth", "/login", "/token", "/session"]):
        backend_hint = "Authentication service"
    elif any(x in p for x in ["/cart", "/checkout", "/order", "/payment", "/billing"]):
        backend_hint = "Order / payment service"
    elif h.startswith("api.") or ".api." in h:
        backend_hint = "API service domain"

    transport = "Unknown"
    if any(x in ctype.lower() for x in ["application/json", "text/json"]):
        transport = "REST/JSON"
    elif "graphql" in p:
        transport = "GraphQL"
    elif "text/html" in ctype.lower():
        transport = "HTML endpoint"

    fields = _summarize_payload_fields(body_preview)
    req_fields = _summarize_payload_fields(req_payload)
    entities = _infer_data_entities(f"{path}\n{body_preview}\n{req_payload}")

    pii_flags: List[str] = []
    bp = body_preview.lower()
    if re.search(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body_preview):
        pii_flags.append("email")
    if re.search(r'\b\d{10}\b', body_preview):
        pii_flags.append("phone-like")
    if "address" in bp:
        pii_flags.append("address")

    db_table_mapping = _infer_db_table_mapping(path, entities, req_fields, fields)

    return {
        "backend_service_hint": backend_hint,
        "transport_type": transport,
        "host": host,
        "path": path,
        "response_content_type": ctype,
        "response_fields": fields,
        "request_fields": req_fields,
        "data_entities": entities,
        "possible_pii": _dedupe_keep_order(pii_flags, limit=6),
        "db_table_mapping": db_table_mapping,
        "note": "This is inferred from network traffic patterns (not direct database access).",
    }


def _build_api_inventory_for_session(session_id: str) -> dict:
    session = sessions.get(session_id, {})
    events = session.get("events", []) or []
    records = session.get("api_records", []) or []

    items: Dict[Tuple[str, str], dict] = {}

    def _entry(method: str, url: str) -> dict:
        method_u = (method or "GET").upper()
        url_s = str(url or "")
        key = (method_u, url_s)
        if key not in items:
            items[key] = {
                "method": method_u,
                "url": url_s,
                "purpose": "General API",
                "auth_type": "none",
                "request_count": 0,
                "response_statuses": {},
                "sources": [],
                "discovery_types": [],
                "runtime_channels": [],
                "sample_request_headers": {},
                "sample_response_headers": {},
                "sample_request_payload": "",
                "sample_response_size": 0,
                "sample_response_content_type": "",
                "sample_response_body_preview": "",
            }
        return items[key]

    for rec in records:
        e = _entry(str(rec.get("method", "GET")), str(rec.get("url", "")))
        e["purpose"] = str(rec.get("purpose") or e["purpose"])
        source_ref = f'{rec.get("source_kind", "unknown")}::{rec.get("source_url", "")}'
        if source_ref not in e["sources"]:
            e["sources"].append(source_ref)
        dtype = str(rec.get("source") or "body_static").strip()
        if dtype and dtype not in e["discovery_types"]:
            e["discovery_types"].append(dtype)

    pending_methods_by_url: Dict[str, List[str]] = {}

    for ev in events:
        et = str(ev.get("type", ""))
        if et in {"request", "mitm_request"}:
            ev_method = str(ev.get("method", "GET")).upper()
            ev_url = str(ev.get("url", ""))
            e = _entry(ev_method, ev_url)
            e["request_count"] += 1

            pending_methods_by_url.setdefault(ev_url, []).append(ev_method)

            req_channel = "mitmproxy" if et == "mitm_request" else "httpx"
            if req_channel not in e["runtime_channels"]:
                e["runtime_channels"].append(req_channel)

            req_headers = ev.get("headers") or {}
            if not e["sample_request_headers"] and isinstance(req_headers, dict):
                e["sample_request_headers"] = dict(list(req_headers.items())[:8])
            body = str(ev.get("body") or "")
            if body and not e["sample_request_payload"]:
                e["sample_request_payload"] = body[:300]
            auth_type = _infer_auth_type(req_headers, e["url"])
            if auth_type != "none":
                e["auth_type"] = auth_type

    for ev in events:
        et = str(ev.get("type", ""))
        if et not in {"response", "mitm_response"}:
            continue
        url = str(ev.get("url", ""))
        status = int(ev.get("status_code", 0) or 0)

        method_hint = None
        method_q = pending_methods_by_url.get(url) or []
        if method_q:
            method_hint = method_q.pop(0)

        if method_hint:
            linked = [v for v in items.values() if v["url"] == url and v["method"] == method_hint]
            if not linked:
                linked = [_entry(method_hint, url)]
        else:
            linked = [v for v in items.values() if v["url"] == url]
            if not linked:
                linked = [_entry("GET", url)]

        for e in linked:
            if status:
                e["response_statuses"][str(status)] = int(e["response_statuses"].get(str(status), 0)) + 1
            resp_channel = "mitmproxy" if et == "mitm_response" else "httpx"
            if resp_channel not in e["runtime_channels"]:
                e["runtime_channels"].append(resp_channel)

            resp_headers = ev.get("headers") or {}
            if not e["sample_response_headers"] and isinstance(resp_headers, dict):
                e["sample_response_headers"] = dict(list(resp_headers.items())[:12])
            e["sample_response_size"] = int(ev.get("content_length") or e["sample_response_size"] or 0)
            if not e["sample_response_content_type"]:
                e["sample_response_content_type"] = str(ev.get("content_type") or (resp_headers.get("content-type") if isinstance(resp_headers, dict) else "") or "")
            preview = str(ev.get("body_preview") or "")
            if preview and not e["sample_response_body_preview"]:
                e["sample_response_body_preview"] = preview[:1200]

    endpoints = sorted(items.values(), key=lambda x: (x["url"], x["method"]))
    purpose_counts: Dict[str, int] = {}
    for e in endpoints:
        p = str(e.get("purpose", "General API"))
        purpose_counts[p] = purpose_counts.get(p, 0) + 1
        e["data_flow"] = _infer_backend_data_flow(e)

    return {
        "endpoint_count": len(endpoints),
        "purpose_counts": purpose_counts,
        "endpoints": endpoints[:200],
    }

def _build_data_flow_for_session(session_id: str) -> dict:
    session = sessions.get(session_id, {})
    inventory = session.get("api_inventory") or _build_api_inventory_for_session(session_id)
    endpoints = inventory.get("endpoints") or []

    rows: List[dict] = []
    backend_hints: Dict[str, int] = {}
    entity_counts: Dict[str, int] = {}

    for ep in endpoints:
        df = ep.get("data_flow") or _infer_backend_data_flow(ep)
        backend_hint = str(df.get("backend_service_hint", "Unknown backend service"))
        backend_hints[backend_hint] = backend_hints.get(backend_hint, 0) + 1

        for ent in (df.get("data_entities") or []):
            key = str(ent)
            entity_counts[key] = entity_counts.get(key, 0) + 1

        rows.append(
            {
                "method": str(ep.get("method", "GET")),
                "url": str(ep.get("url", "")),
                "request_count": int(ep.get("request_count", 0) or 0),
                "discovery_types": list(ep.get("discovery_types") or []),
                "runtime_channels": list(ep.get("runtime_channels") or []),
                "response_statuses": dict(ep.get("response_statuses") or {}),
                "sample_response_size": int(ep.get("sample_response_size", 0) or 0),
                "data_flow": df,
            }
        )

    rows_sorted = sorted(
        rows,
        key=lambda x: (
            -int(x.get("request_count", 0)),
            str(((x.get("data_flow") or {}).get("backend_service_hint", ""))),
            str(x.get("url", "")),
        ),
    )

    return {
        "session_id": session_id,
        "target_url": str(session.get("url", "")),
        "endpoint_count": len(rows_sorted),
        "backend_service_hints": backend_hints,
        "data_entity_counts": entity_counts,
        "rows": rows_sorted[:250],
        "generated_at": _now(),
        "note": "Inferred flow from HTTP/API traffic. DB-level query traces are not directly available from browser/network only.",
    }


def _build_flow_graph_for_session(session_id: str) -> dict:
    session = sessions.get(session_id, {})
    inventory = session.get("api_inventory") or _build_api_inventory_for_session(session_id)
    records = session.get("api_records", []) or []
    target_url = str(session.get("url", ""))

    source_nodes: Dict[str, dict] = {}
    for ev in session.get("events", []):
        if ev.get("type") != "body_analysis":
            continue
        for src in (ev.get("sources_scanned") or []):
            u = str(src.get("url", ""))
            if not u:
                continue
            source_nodes[u] = {
                "id": f"src::{u}",
                "type": "source",
                "label": u,
                "kind": str(src.get("kind", "source")),
            }

    if target_url and target_url not in source_nodes:
        source_nodes[target_url] = {"id": f"src::{target_url}", "type": "source", "label": target_url, "kind": "target"}

    api_nodes: Dict[str, dict] = {}
    for ep in (inventory.get("endpoints") or []):
        uid = f'{ep.get("method", "GET")} {ep.get("url", "")}'
        api_nodes[uid] = {
            "id": f"api::{uid}",
            "type": "api",
            "label": uid,
            "purpose": str(ep.get("purpose", "General API")),
        }

    edges: List[dict] = []
    seen = set()
    for rec in records:
        source_url = str(rec.get("source_url", ""))
        if not source_url:
            source_url = target_url
        edge_id = (
            f"src::{source_url}",
            f'api::{str(rec.get("method", "GET")).upper()} {str(rec.get("url", ""))}',
        )
        if edge_id in seen:
            continue
        seen.add(edge_id)
        edges.append(
            {
                "from": edge_id[0],
                "to": edge_id[1],
                "label": str(rec.get("source", "discover")),
            }
        )

    if not edges and source_nodes and api_nodes:
        root = next(iter(source_nodes.values()))
        for n in list(api_nodes.values())[:100]:
            edges.append({"from": root["id"], "to": n["id"], "label": "inferred"})

    nodes = list(source_nodes.values()) + list(api_nodes.values())
    return {"nodes": nodes[:300], "edges": edges[:500], "node_count": len(nodes), "edge_count": len(edges)}

def _extract_auth_profile_for_session(session_id: str) -> dict:
    session = sessions.get(session_id, {})
    existing = session.get("auth_profile") or {}
    if existing.get("manual_override"):
        return existing

    events = session.get("events", []) or []
    bearer_candidates: List[str] = []
    custom_headers: Dict[str, str] = {}
    cookies: Dict[str, str] = {}
    jwt_candidates: List[str] = []

    for ev in events:
        et = str(ev.get("type", ""))
        if et in {"request", "mitm_request"}:
            h = _headers_to_lower(ev.get("headers") or {})
            auth_h = h.get("authorization", "")
            if auth_h.startswith("Bearer "):
                bearer_candidates.append(auth_h.split(" ", 1)[1].strip())
            for k, v in (ev.get("headers") or {}).items():
                lk = str(k).lower()
                if lk.startswith("x-") and lk not in {"x-forwarded-for", "x-real-ip"} and len(str(v)) < 300:
                    custom_headers[str(k)] = str(v)
        elif et == "cookies":
            for c in (ev.get("cookies") or []):
                name = str(c.get("name", "")).strip()
                value = str(c.get("value", "")).strip()
                if name:
                    cookies[name] = value
        elif et == "body_analysis":
            for f in (ev.get("findings") or []):
                if str(f.get("type")) == "jwt_tokens":
                    jwt_candidates.extend([str(x) for x in (f.get("data") or []) if x])

    token = ""
    if bearer_candidates:
        token = bearer_candidates[-1]
    elif jwt_candidates:
        token = jwt_candidates[-1].replace("...", "")

    profile = {
        "auth_detected": bool(token or cookies),
        "bearer_token": token,
        "token_candidates": _dedupe_keep_order(bearer_candidates + jwt_candidates, limit=8),
        "cookies": cookies,
        "custom_headers": custom_headers,
        "manual_override": False,
        "updated_at": _now(),
    }
    return profile

async def _run_active_security_checks(url: str, baseline_headers: Optional[dict] = None) -> dict:
    checks: List[dict] = []

    def _append(check_id: str, status: str, risk: str, details: str, extra: Optional[dict] = None):
        checks.append(
            {
                "id": check_id,
                "status": status,
                "risk": risk,
                "details": details,
                "extra": extra or {},
            }
        )

    try:
        async with httpx.AsyncClient(timeout=20, verify=False, follow_redirects=True, headers=DEFAULT_BROWSER_HEADERS) as client:
            baseline_resp = await client.get(url)
            baseline_body = (baseline_resp.text or "")[:50000]
            headers = _headers_to_lower(baseline_headers or dict(baseline_resp.headers))

            # ── 1. Security Headers Audit ──────────────────────────────
            missing = [h for h in [
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
            ] if h not in headers]
            if missing:
                risk = "HIGH" if len(missing) >= 4 else "MEDIUM"
                _append("security_headers", "fail", risk, f"Missing security headers: {', '.join(missing)}", {"missing": missing})
            else:
                _append("security_headers", "pass", "LOW", "All core security headers are present.")

            # ── 2. HSTS Analysis ───────────────────────────────────────
            hsts = headers.get("strict-transport-security", "")
            if hsts:
                hsts_lower = hsts.lower()
                max_age_match = re.search(r"max-age=(\d+)", hsts_lower)
                max_age = int(max_age_match.group(1)) if max_age_match else 0
                if max_age < 31536000:
                    _append("hsts_maxage", "warn", "MEDIUM", f"HSTS max-age is too short: {max_age}s (should be >= 31536000)", {"max_age": max_age})
                if "includesubdomains" not in hsts_lower:
                    _append("hsts_subdomains", "warn", "LOW", "HSTS missing includeSubDomains directive.")
            elif url.startswith("https"):
                _append("hsts_missing", "fail", "HIGH", "HTTPS site missing Strict-Transport-Security header entirely.")

            # ── 3. CSP Analysis ────────────────────────────────────────
            csp = headers.get("content-security-policy", "")
            if csp:
                csp_issues = []
                if "'unsafe-inline'" in csp:
                    csp_issues.append("allows unsafe-inline scripts")
                if "'unsafe-eval'" in csp:
                    csp_issues.append("allows unsafe-eval")
                if "*" in csp:
                    csp_issues.append("contains wildcard (*) source")
                if csp_issues:
                    _append("csp_weak", "warn", "MEDIUM", f"CSP weaknesses: {'; '.join(csp_issues)}", {"issues": csp_issues})
                else:
                    _append("csp_strong", "pass", "LOW", "CSP appears reasonably configured.")

            # ── 4. Clickjacking (X-Frame-Options) ──────────────────────
            xfo = headers.get("x-frame-options", "").upper()
            if xfo:
                if xfo not in {"DENY", "SAMEORIGIN"}:
                    _append("clickjacking", "warn", "MEDIUM", f"X-Frame-Options value is unusual: {xfo}")
                else:
                    _append("clickjacking", "pass", "LOW", f"X-Frame-Options: {xfo}")
            else:
                _append("clickjacking", "fail", "MEDIUM", "Missing X-Frame-Options header — clickjacking risk.")

            # ── 5. CORS Misconfiguration ───────────────────────────────
            cors_resp = await client.get(url, headers={**DEFAULT_BROWSER_HEADERS, "Origin": "https://evil.attacker.com"})
            acao = str(cors_resp.headers.get("access-control-allow-origin", ""))
            acac = str(cors_resp.headers.get("access-control-allow-credentials", "")).lower()
            if acao == "*":
                _append("cors_wildcard", "fail", "HIGH", "CORS allows any origin (*).", {"acao": acao})
            elif "evil.attacker.com" in acao:
                if acac == "true":
                    _append("cors_reflect_creds", "fail", "CRITICAL", "CORS reflects attacker origin WITH credentials — full account takeover risk.", {"acao": acao, "acac": acac})
                else:
                    _append("cors_reflect", "fail", "HIGH", "CORS reflects arbitrary origin.", {"acao": acao})
            elif acao:
                _append("cors_origin", "info", "LOW", f"CORS allows origin: {acao}")
            else:
                _append("cors", "pass", "LOW", "No permissive CORS origin detected.")

            # Also test preflight
            try:
                opt = await client.options(url, headers={"Origin": "https://evil.attacker.com", "Access-Control-Request-Method": "PUT"})
                acam = str(opt.headers.get("access-control-allow-methods", ""))
                if "PUT" in acam.upper() or "DELETE" in acam.upper() or "*" in acam:
                    _append("cors_methods", "warn", "MEDIUM", f"Preflight allows dangerous methods: {acam}", {"status": opt.status_code})
            except Exception:
                pass

            # ── 6. Rate Limiting ───────────────────────────────────────
            burst_statuses: List[int] = []
            for _ in range(10):
                try:
                    r = await client.get(url)
                    burst_statuses.append(int(r.status_code))
                except Exception:
                    burst_statuses.append(0)
            blocked = [s for s in burst_statuses if s == 429 or s >= 500]
            if not blocked and all(s < 400 for s in burst_statuses if s > 0):
                _append("rate_limit", "warn", "MEDIUM", "No rate limiting observed in 10-request burst.", {"statuses": burst_statuses})
            else:
                _append("rate_limit", "pass", "LOW", "Rate limiting/protection detected.", {"statuses": burst_statuses})

            # ── 7. Auth Bypass Probe ───────────────────────────────────
            invalid_auth = await client.get(url, headers={**DEFAULT_BROWSER_HEADERS, "Authorization": "Bearer AAAA.BBBB.CCCC"})
            if int(invalid_auth.status_code) < 400 and int(baseline_resp.status_code) < 400:
                _append("auth_bypass_probe", "warn", "MEDIUM", "Invalid bearer token did not trigger denial.", {"baseline": baseline_resp.status_code, "probe": invalid_auth.status_code})
            else:
                _append("auth_bypass_probe", "pass", "LOW", "Invalid bearer token probe returned expected result.", {"baseline": baseline_resp.status_code, "probe": invalid_auth.status_code})

            # ── 8. Host Header Injection ───────────────────────────────
            try:
                hhi_resp = await client.get(url, headers={**DEFAULT_BROWSER_HEADERS, "Host": "evil.attacker.com"})
                hhi_body = (hhi_resp.text or "")[:10000]
                if "evil.attacker.com" in hhi_body:
                    _append("host_header_injection", "fail", "HIGH", "Host header value reflected in response body — host header injection risk.")
                elif hhi_resp.status_code < 400:
                    _append("host_header_injection", "warn", "LOW", f"Custom Host header accepted without error (status {hhi_resp.status_code}).")
                else:
                    _append("host_header_injection", "pass", "LOW", "Host header injection not detected.")
            except Exception:
                _append("host_header_injection", "pass", "LOW", "Host header test inconclusive.")

            # ── 9. HTTP Method Tampering ───────────────────────────────
            tamper_results = {}
            for method in ["PUT", "DELETE", "PATCH", "TRACE"]:
                try:
                    m_resp = await client.request(method, url)
                    tamper_results[method] = m_resp.status_code
                except Exception:
                    tamper_results[method] = 0
            dangerous_ok = [m for m, s in tamper_results.items() if 200 <= s < 400]
            if "TRACE" in dangerous_ok:
                _append("http_trace", "fail", "HIGH", "TRACE method is enabled — cross-site tracing risk.", {"statuses": tamper_results})
            if dangerous_ok:
                _append("http_method_tamper", "warn", "MEDIUM", f"Unexpected methods accepted: {', '.join(dangerous_ok)}", {"statuses": tamper_results})
            else:
                _append("http_method_tamper", "pass", "LOW", "Dangerous HTTP methods are blocked.", {"statuses": tamper_results})

            # ── 10. Directory / Sensitive Path Enumeration ─────────────
            parsed_url = urlparse(url)
            base = f"{parsed_url.scheme}://{parsed_url.netloc}"
            sensitive_paths = [
                "/.env", "/.git/config", "/.git/HEAD", "/admin", "/admin/",
                "/wp-admin/", "/wp-login.php", "/.htaccess", "/.htpasswd",
                "/server-status", "/server-info", "/phpinfo.php", "/info.php",
                "/debug", "/console", "/actuator", "/actuator/health", "/actuator/env",
                "/api/swagger.json", "/swagger.json", "/openapi.json", "/api-docs",
                "/graphql", "/graphiql", "/_debug", "/__debug__",
                "/config.json", "/config.yml", "/config.yaml",
                "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
                "/backup.sql", "/dump.sql", "/database.sql",
                "/.well-known/security.txt", "/security.txt",
                "/trace", "/elmah.axd", "/web.config",
                "/.DS_Store", "/.svn/entries", "/.hg/",
                "/api/v1/", "/api/v2/",
                "/wp-json/", "/wp-json/wp/v2/users",
                "/cgi-bin/", "/test/", "/status", "/health",
            ]
            found_paths = []
            for path in sensitive_paths:
                try:
                    p_resp = await client.get(f"{base}{path}", follow_redirects=False)
                    if p_resp.status_code < 400 and p_resp.status_code != 301:
                        found_paths.append({"path": path, "status": p_resp.status_code, "size": len(p_resp.content)})
                except Exception:
                    continue
            if found_paths:
                critical_sigs = [".env", ".git", ".htpasswd", "phpinfo", "actuator/env", "backup", "dump", "database", "web.config"]
                high_risk_paths = [p for p in found_paths if any(x in p["path"] for x in critical_sigs)]
                if high_risk_paths:
                    _append("sensitive_paths", "fail", "CRITICAL", f"Critical sensitive files exposed: {', '.join(p['path'] for p in high_risk_paths[:8])}", {"found": found_paths[:20]})
                else:
                    _append("sensitive_paths", "warn", "MEDIUM", f"Found {len(found_paths)} accessible paths: {', '.join(p['path'] for p in found_paths[:10])}", {"found": found_paths[:20]})
            else:
                _append("sensitive_paths", "pass", "LOW", "No sensitive paths discovered.")

            # ── 11. Information Disclosure ──────────────────────────────
            server_header = headers.get("server", "")
            xpb = headers.get("x-powered-by", "")
            disclosures = []
            if server_header and re.search(r"\d+\.\d+", server_header):
                disclosures.append(f"Server: {server_header}")
            if xpb and re.search(r"\d+\.\d+", xpb):
                disclosures.append(f"X-Powered-By: {xpb}")
            if headers.get("x-aspnet-version"):
                disclosures.append(f"X-AspNet-Version: {headers['x-aspnet-version']}")
            if headers.get("x-aspnetmvc-version"):
                disclosures.append(f"X-AspNetMvc-Version: {headers['x-aspnetmvc-version']}")
            if disclosures:
                _append("info_disclosure", "warn", "MEDIUM", f"Version disclosure: {'; '.join(disclosures)}", {"disclosures": disclosures})
            else:
                _append("info_disclosure", "pass", "LOW", "No version disclosure in response headers.")

            # ── 12. Error Page Info Leak ───────────────────────────────
            try:
                err_resp = await client.get(f"{base}/{'x' * 60}_nonexistent_404_probe", follow_redirects=False)
                err_body = (err_resp.text or "")[:15000].lower()
                leaks = []
                if "stack trace" in err_body or "traceback" in err_body:
                    leaks.append("stack trace")
                if "sql" in err_body and ("syntax" in err_body or "query" in err_body):
                    leaks.append("SQL error details")
                if re.search(r"(at |in )\S+\.(py|java|rb|php|cs|js|ts)[:, ]", err_body):
                    leaks.append("source file paths")
                if any(x in err_body for x in ["debug = true", "debug mode", "development mode"]):
                    leaks.append("debug mode enabled")
                if leaks:
                    _append("error_page_leak", "fail", "HIGH", f"Error page leaks sensitive info: {', '.join(leaks)}", {"leaks": leaks, "status": err_resp.status_code})
                else:
                    _append("error_page_leak", "pass", "LOW", f"Error page (status {err_resp.status_code}) does not leak sensitive info.")
            except Exception:
                pass

            # ── 13. Open Redirect Probe ────────────────────────────────
            open_redirect_found = False
            for param in ["url", "redirect", "next", "return", "returnUrl", "redirect_uri", "continue", "dest", "destination", "rurl", "target"]:
                try:
                    redir_url = f"{url}{'&' if '?' in url else '?'}{param}=https://evil.attacker.com"
                    redir_resp = await client.get(redir_url, follow_redirects=False)
                    location = redir_resp.headers.get("location", "")
                    if "evil.attacker.com" in location:
                        _append("open_redirect", "fail", "HIGH", f"Open redirect via ?{param}= parameter", {"param": param, "location": location})
                        open_redirect_found = True
                        break
                except Exception:
                    continue
            if not open_redirect_found:
                _append("open_redirect", "pass", "LOW", "No open redirect detected via common parameters.")

            # ── 14. Cookie Security Audit ──────────────────────────────
            set_cookies = [v for k, v in baseline_resp.headers.multi_items() if k.lower() == "set-cookie"]
            cookie_issues = []
            for sc in set_cookies:
                sc_lower = sc.lower()
                name = sc.split("=", 1)[0].strip()
                issues = []
                if "httponly" not in sc_lower:
                    issues.append("missing HttpOnly")
                if "secure" not in sc_lower and url.startswith("https"):
                    issues.append("missing Secure flag")
                if "samesite" not in sc_lower:
                    issues.append("missing SameSite")
                elif "samesite=none" in sc_lower:
                    issues.append("SameSite=None")
                if issues:
                    cookie_issues.append({"name": name, "issues": issues})
            if cookie_issues:
                _append("cookie_security", "fail", "MEDIUM", f"{len(cookie_issues)} cookie(s) with security issues", {"cookies": cookie_issues[:10]})
            elif set_cookies:
                _append("cookie_security", "pass", "LOW", "All cookies have proper security flags.")

            # ── 15. WAF Detection ──────────────────────────────────────
            waf_detected = []
            waf_sigs = {
                "cloudflare": ["cf-ray", "cf-cache-status"],
                "aws_waf": ["x-amzn-requestid", "x-amz-cf-id"],
                "akamai": ["x-akamai-transformed"],
                "imperva": ["x-iinfo"],
                "sucuri": ["x-sucuri-id", "x-sucuri-cache"],
                "f5_big_ip": ["bigipserver"],
                "barracuda": ["barra_counter_session"],
            }
            all_header_keys = {k.lower() for k in baseline_resp.headers.keys()}
            all_header_vals = " ".join(str(v).lower() for v in baseline_resp.headers.values())
            for waf_name, sigs in waf_sigs.items():
                for sig in sigs:
                    if sig in all_header_keys or sig in all_header_vals:
                        waf_detected.append(waf_name)
                        break
            if waf_detected:
                _append("waf_detection", "info", "LOW", f"WAF/CDN detected: {', '.join(set(waf_detected))}", {"waf": list(set(waf_detected))})
            else:
                _append("waf_detection", "info", "LOW", "No WAF/CDN signatures detected.")

            # ── 16. HTTPS Redirect Check ───────────────────────────────
            if url.startswith("https://"):
                http_url = url.replace("https://", "http://", 1)
                try:
                    http_resp = await client.get(http_url, follow_redirects=False)
                    loc = http_resp.headers.get("location", "")
                    if http_resp.status_code in {301, 302, 307, 308} and loc.startswith("https://"):
                        _append("https_redirect", "pass", "LOW", "HTTP properly redirects to HTTPS.")
                    elif http_resp.status_code < 400:
                        _append("https_redirect", "fail", "HIGH", "HTTP version is accessible without redirect to HTTPS.", {"status": http_resp.status_code})
                except Exception:
                    _append("https_redirect", "info", "LOW", "Could not test HTTP to HTTPS redirect.")

            # ── 17. XSS Reflection Probe ───────────────────────────────
            xss_canary = f"prxrecon{uuid.uuid4().hex[:8]}"
            xss_found = False
            for param in ["q", "search", "query", "s", "keyword", "input", "name", "id"]:
                try:
                    xss_url = f"{url}{'&' if '?' in url else '?'}{param}={xss_canary}<script>"
                    xss_resp = await client.get(xss_url)
                    xss_body = (xss_resp.text or "")[:30000]
                    if f"{xss_canary}<script>" in xss_body:
                        _append("xss_reflection", "fail", "CRITICAL", f"Unescaped input reflection via ?{param}= — potential XSS.", {"param": param})
                        xss_found = True
                        break
                    elif xss_canary in xss_body:
                        _append("xss_reflection", "warn", "MEDIUM", f"Input reflected via ?{param}= (HTML-encoded), check manually.", {"param": param})
                        xss_found = True
                        break
                except Exception:
                    continue
            if not xss_found:
                _append("xss_reflection", "pass", "LOW", "No reflected input found in common parameters.")

            # ── 18. SQL Injection Error Probe ──────────────────────────
            sqli_found = False
            for param in ["id", "q", "search", "page", "cat", "category", "item"]:
                try:
                    sqli_url = f"{url}{'&' if '?' in url else '?'}{param}=1'+OR+'1'='1"
                    sqli_resp = await client.get(sqli_url)
                    sqli_body = (sqli_resp.text or "")[:20000].lower()
                    sqli_errors = ["you have an error in your sql syntax", "mysql", "sqlite3.operationalerror", "psycopg2", "pg_query", "unclosed quotation mark", "microsoft ole db", "odbc sql server driver"]
                    triggered = [e for e in sqli_errors if e in sqli_body]
                    if triggered:
                        _append("sqli_error", "fail", "CRITICAL", f"SQL error triggered via ?{param}= — possible SQL injection.", {"param": param, "errors": triggered[:3]})
                        sqli_found = True
                        break
                except Exception:
                    continue
            if not sqli_found:
                _append("sqli_error", "pass", "LOW", "No SQL error signatures detected from basic injection probes.")

            # ── 19. Path Traversal Probe ───────────────────────────────
            traversal_found = False
            traversal_payloads = ["..%2f..%2f..%2fetc%2fpasswd", "....//....//....//etc/passwd", "..\\..\\..\\windows\\win.ini"]
            for payload in traversal_payloads:
                try:
                    trav_resp = await client.get(f"{base}/{payload}")
                    trav_body = (trav_resp.text or "")[:5000]
                    if "root:" in trav_body and "/bin/" in trav_body:
                        _append("path_traversal", "fail", "CRITICAL", "Path traversal succeeded — /etc/passwd content returned.", {"payload": payload})
                        traversal_found = True
                        break
                    if "[fonts]" in trav_body or "[extensions]" in trav_body:
                        _append("path_traversal", "fail", "CRITICAL", "Path traversal succeeded — win.ini content returned.", {"payload": payload})
                        traversal_found = True
                        break
                except Exception:
                    continue
            if not traversal_found:
                _append("path_traversal", "pass", "LOW", "No path traversal vulnerability detected.")

    except Exception as e:
        _append("active_checks", "error", "MEDIUM", f"Active checks failed: {str(e)[:180]}")

    score = 0
    for c in checks:
        if c["status"] in {"fail", "warn"}:
            score += {"CRITICAL": 30, "HIGH": 25, "MEDIUM": 15, "LOW": 5}.get(str(c["risk"]).upper(), 5)

    return {
        "checked_at": _now(),
        "target_url": url,
        "checks": checks,
        "summary": {
            "total": len(checks),
            "failed": len([c for c in checks if c["status"] == "fail"]),
            "warn": len([c for c in checks if c["status"] == "warn"]),
            "pass": len([c for c in checks if c["status"] == "pass"]),
            "risk_score": min(100, score),
        },
    }

def _session_report_payload(session_id: str) -> Optional[dict]:
    if session_id in sessions:
        return _build_report_payload(session_id)
    return _load_saved_report(session_id)

def _extract_endpoint_set(report_payload: dict) -> set:
    eps = ((report_payload.get("api_inventory") or {}).get("endpoints") or [])
    out = set()
    for e in eps:
        out.add(f'{str(e.get("method", "GET")).upper()} {str(e.get("url", ""))}')
    return out

def _build_scan_diff(base_payload: dict, target_payload: dict) -> dict:
    base_endpoints = _extract_endpoint_set(base_payload)
    target_endpoints = _extract_endpoint_set(target_payload)

    new_endpoints = sorted(target_endpoints - base_endpoints)
    removed_endpoints = sorted(base_endpoints - target_endpoints)

    base_risk = int(_derive_risk_score(base_payload))
    target_risk = int(_derive_risk_score(target_payload))

    base_findings = base_payload.get("findings", {}) or {}
    target_findings = target_payload.get("findings", {}) or {}
    finding_delta: Dict[str, int] = {}
    for k in set(list(base_findings.keys()) + list(target_findings.keys())):
        b = int((base_findings.get(k) or {}).get("count", 0))
        t = int((target_findings.get(k) or {}).get("count", 0))
        if b != t:
            finding_delta[k] = t - b

    return {
        "base_session_id": str(base_payload.get("session_id", "")),
        "target_session_id": str(target_payload.get("session_id", "")),
        "risk": {
            "base": base_risk,
            "target": target_risk,
            "delta": target_risk - base_risk,
        },
        "api_diff": {
            "new_count": len(new_endpoints),
            "removed_count": len(removed_endpoints),
            "new_endpoints": new_endpoints[:200],
            "removed_endpoints": removed_endpoints[:200],
        },
        "finding_delta": finding_delta,
        "generated_at": _now(),
    }

def analyze_cookie_flags(set_cookie_header: str) -> dict:
    flags = {
        "httponly": "httponly" in set_cookie_header.lower(),
        "secure":   "secure"   in set_cookie_header.lower(),
        "samesite": "samesite" in set_cookie_header.lower(),
    }
    issues = []
    if not flags["httponly"]: issues.append("Missing HttpOnly")
    if not flags["secure"]:   issues.append("Missing Secure")
    if not flags["samesite"]: issues.append("Missing SameSite")
    flags["issues"] = issues
    return flags

async def check_tls(url: str) -> dict:
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        loop = asyncio.get_event_loop()
        def _get_tls():
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert   = ssock.getpeercert()
                    cipher = ssock.cipher()
                    return {
                        "tls_version": ssock.version(),
                        "cipher":      cipher[0] if cipher else "unknown",
                        "cert_subject": dict(x[0] for x in cert.get("subject", [])) if cert else {},
                        "cert_issuer":  dict(x[0] for x in cert.get("issuer",  [])) if cert else {},
                        "cert_expires": cert.get("notAfter", "unknown") if cert else "unknown",
                        "sans": [x[1] for x in cert.get("subjectAltName", [])] if cert else [],
                    }
        return await loop.run_in_executor(None, _get_tls)
    except Exception as e:
        return {"error": str(e)}

TECH_SIG = {
    "server":       {"nginx":"Nginx","apache":"Apache","iis":"Microsoft IIS","cloudflare":"Cloudflare","gunicorn":"Gunicorn","express":"Express.js","openresty":"OpenResty","caddy":"Caddy","litespeed":"LiteSpeed","cowboy":"Cowboy (Erlang)","werkzeug":"Werkzeug (Python)","tornado":"Tornado","uvicorn":"Uvicorn"},
    "x-powered-by": {"php":"PHP","asp.net":"ASP.NET","express":"Express.js","next.js":"Next.js","django":"Django","flask":"Flask","spring":"Spring","kestrel":"ASP.NET Kestrel","fastify":"Fastify"},
}
BODY_TECH = {
    "wp-content":"WordPress","drupal":"Drupal","joomla":"Joomla",
    "react":"React.js","angular":"Angular","vue":"Vue.js",
    "__next":"Next.js","nuxt":"Nuxt.js","gatsby":"Gatsby",
    "laravel":"Laravel","rails":"Ruby on Rails","django":"Django",
    "svelte":"Svelte","ember":"Ember.js","backbone":"Backbone.js",
    "jquery":"jQuery","bootstrap":"Bootstrap","tailwindcss":"Tailwind CSS",
    "graphql":"GraphQL","swagger-ui":"Swagger/OpenAPI",
    "shopify":"Shopify","magento":"Magento","woocommerce":"WooCommerce",
    "firebase":"Firebase","supabase":"Supabase",
    "cloudflare":"Cloudflare","akamai":"Akamai","fastly":"Fastly",
}

def fingerprint_tech(headers: dict, body: str = "") -> list:
    found = set()
    lh = {k.lower(): v.lower() for k, v in headers.items()}
    for header, sigs in TECH_SIG.items():
        val = lh.get(header, "")
        for sig, tech in sigs.items():
            if sig in val: found.add(tech)
    bl = body.lower()
    for sig, tech in BODY_TECH.items():
        if sig in bl: found.add(tech)
    return sorted(found)

def _report_paths(session_id: str) -> tuple[Path, Path]:
    return REPORTS_DIR / f"{session_id}.json", REPORTS_DIR / f"{session_id}.pdf"

def _latest_report_paths() -> tuple[Path, Path]:
    return PROJECT_ROOT / "ProxyRecon_API_Report.json", PROJECT_ROOT / "ProxyRecon_API_Report.pdf"

def _to_project_relative(path: Path) -> str:
    try:
        return path.relative_to(PROJECT_ROOT).as_posix()
    except Exception:
        return str(path)

def _safe_text(v: Any, max_len: int = 1200) -> str:
    try:
        raw = json.dumps(v, ensure_ascii=False)
    except Exception:
        raw = str(v)
    if len(raw) <= max_len:
        return raw
    return raw[: max_len - 3] + "..."

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
}

def _truncate_text(text: Any, max_len: int = 3000) -> str:
    s = str(text or "")
    if len(s) <= max_len:
        return s
    return s[: max_len - 3] + "..."

def _beautify_payload(value: Any, max_len: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return _truncate_text(json.dumps(value, ensure_ascii=False, indent=2), max_len=max_len)

    raw = str(value or "").strip()
    if not raw:
        return ""

    # Try to pretty-print JSON payloads.
    if (raw.startswith("{") and raw.endswith("}")) or (raw.startswith("[") and raw.endswith("]")):
        try:
            parsed = json.loads(raw)
            return _truncate_text(json.dumps(parsed, ensure_ascii=False, indent=2), max_len=max_len)
        except Exception:
            pass

    # Try to decode x-www-form-urlencoded shape.
    if "=" in raw and "&" in raw:
        try:
            pairs = parse_qsl(raw, keep_blank_values=True)
            if pairs:
                obj = [{"key": k, "value": v} for k, v in pairs]
                return _truncate_text(json.dumps(obj, ensure_ascii=False, indent=2), max_len=max_len)
        except Exception:
            pass

    return _truncate_text(raw, max_len=max_len)

def _sanitize_headers_for_report(headers: Optional[dict], max_items: int = 14) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for k, v in headers.items():
        key = str(k)
        lk = key.lower()
        value = str(v)
        if lk in SENSITIVE_HEADER_KEYS or "token" in lk or "secret" in lk:
            out[key] = "[redacted]"
        else:
            out[key] = _truncate_text(value, max_len=500)
        if len(out) >= max_items:
            break
    return out

def _url_without_query(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}{p.path or '/'}"
        return p.path or str(url or "")
    except Exception:
        return str(url or "")

def _endpoint_key(method: str, url: str) -> str:
    return f"{str(method or 'GET').upper()} {str(url or '')}"

def _endpoint_path_key(method: str, url: str) -> str:
    return _endpoint_key(method, _url_without_query(url))

def _payload_shape(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "empty"
    if text.startswith("{") and text.endswith("}"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return f"json-object(keys={len(parsed.keys())})"
            return "json"
        except Exception:
            return "text-object-like"
    if text.startswith("[") and text.endswith("]"):
        return "json-array-like"
    if "=" in text and "&" in text:
        return "form-urlencoded-like"
    return f"text(len={len(text)})"

def _pattern_signature(pattern: dict) -> str:
    req = pattern.get("request") or {}
    resp = pattern.get("response") or {}
    normalized = {
        "method": str(req.get("method", "GET")).upper(),
        "url_path": _url_without_query(str(req.get("url", "") or resp.get("url", ""))),
        "request_header_keys": sorted((req.get("headers") or {}).keys()),
        "request_payload_shape": _payload_shape(req.get("payload")),
        "response_status_code": int(resp.get("status_code", 0) or 0),
        "response_header_keys": sorted((resp.get("headers") or {}).keys()),
        "response_body_shape": _payload_shape(resp.get("body_preview")),
    }
    return json.dumps(normalized, ensure_ascii=False, sort_keys=True)

def _format_pdf_block(value: Any, max_len: int = 12000, line_len: int = 110) -> str:
    if isinstance(value, (dict, list)):
        raw = json.dumps(value, ensure_ascii=False, indent=2)
    else:
        raw = str(value or "")
    raw = raw.strip() or "-"
    raw = _truncate_text(raw, max_len=max_len)

    lines: List[str] = []
    for line in raw.splitlines():
        if not line:
            lines.append("")
            continue
        for i in range(0, len(line), line_len):
            lines.append(line[i : i + line_len])
    escaped = html.escape("\n".join(lines)).replace("\n", "<br/>")
    return f"<font name='Courier'>{escaped}</font>"

def _build_endpoint_pattern_indexes(events: List[dict], max_patterns_per_endpoint: int = 2) -> Tuple[Dict[str, List[dict]], Dict[str, List[dict]]]:
    pending_by_url: Dict[str, List[dict]] = {}
    pending_by_path: Dict[str, List[dict]] = {}
    all_requests: List[dict] = []

    patterns_exact: Dict[str, List[dict]] = {}
    patterns_path: Dict[str, List[dict]] = {}
    seen_exact: Dict[str, set] = {}
    seen_path: Dict[str, set] = {}

    def _queue_pop(queue: List[dict]) -> Optional[dict]:
        while queue:
            req = queue.pop(0)
            if req and not req.get("_matched"):
                req["_matched"] = True
                return req
        return None

    def _append_pattern(pattern: dict):
        req = pattern.get("request") or {}
        method = str(req.get("method", "GET")).upper()
        url = str(req.get("url", "") or (pattern.get("response") or {}).get("url", ""))
        key_exact = _endpoint_key(method, url)
        key_path = _endpoint_path_key(method, url)
        sig = _pattern_signature(pattern)

        ex_list = patterns_exact.setdefault(key_exact, [])
        ex_seen = seen_exact.setdefault(key_exact, set())
        if sig not in ex_seen and len(ex_list) < max_patterns_per_endpoint:
            ex_list.append(pattern)
            ex_seen.add(sig)

        p_list = patterns_path.setdefault(key_path, [])
        p_seen = seen_path.setdefault(key_path, set())
        if sig not in p_seen and len(p_list) < max_patterns_per_endpoint:
            p_list.append(pattern)
            p_seen.add(sig)

    for ev in events:
        et = str(ev.get("type", ""))
        if et not in {"request", "mitm_request", "response", "mitm_response"}:
            continue

        if et in {"request", "mitm_request"}:
            req_url = str(ev.get("url", ""))
            req = {
                "_matched": False,
                "observed_via": "mitmproxy" if et == "mitm_request" else "httpx",
                "method": str(ev.get("method", "GET")).upper(),
                "url": req_url,
                "headers": _sanitize_headers_for_report(ev.get("headers") or {}),
                "payload": _beautify_payload(ev.get("body") or "", max_len=7000),
                "timestamp": str(ev.get("timestamp", "")),
            }
            all_requests.append(req)
            pending_by_url.setdefault(req_url, []).append(req)
            pending_by_path.setdefault(_url_without_query(req_url), []).append(req)
            continue

        # response / mitm_response
        resp_url = str(ev.get("url", ""))
        resp = {
            "observed_via": "mitmproxy" if et == "mitm_response" else "httpx",
            "url": resp_url,
            "status_code": int(ev.get("status_code", 0) or 0),
            "headers": _sanitize_headers_for_report(ev.get("headers") or {}),
            "body_preview": _beautify_payload(ev.get("body_preview") or "", max_len=9000),
            "content_length": int(ev.get("content_length", 0) or 0),
            "timestamp": str(ev.get("timestamp", "")),
        }

        req = _queue_pop(pending_by_url.get(resp_url, []))
        if not req:
            req = _queue_pop(pending_by_path.get(_url_without_query(resp_url), []))

        if req:
            observed_via = req.get("observed_via") if req.get("observed_via") == resp.get("observed_via") else f'{req.get("observed_via")}+{resp.get("observed_via")}'
            pattern = {
                "observed_via": observed_via,
                "request": {
                    "method": req.get("method", "GET"),
                    "url": req.get("url", resp_url),
                    "headers": req.get("headers", {}),
                    "payload": req.get("payload", ""),
                },
                "response": {
                    "status_code": resp.get("status_code", 0),
                    "headers": resp.get("headers", {}),
                    "body_preview": resp.get("body_preview", ""),
                    "content_length": resp.get("content_length", 0),
                },
            }
        else:
            pattern = {
                "observed_via": resp.get("observed_via", "httpx"),
                "request": {
                    "method": "GET",
                    "url": resp_url,
                    "headers": {},
                    "payload": "",
                },
                "response": {
                    "status_code": resp.get("status_code", 0),
                    "headers": resp.get("headers", {}),
                    "body_preview": resp.get("body_preview", ""),
                    "content_length": resp.get("content_length", 0),
                },
            }
        _append_pattern(pattern)

    # Keep up to 1 request-only snapshot where a response was not captured.
    request_only_added: set = set()
    for req in all_requests:
        if req.get("_matched"):
            continue
        key_exact = _endpoint_key(str(req.get("method", "GET")), str(req.get("url", "")))
        if key_exact in request_only_added:
            continue
        request_only_added.add(key_exact)
        pattern = {
            "observed_via": req.get("observed_via", "httpx"),
            "request": {
                "method": req.get("method", "GET"),
                "url": req.get("url", ""),
                "headers": req.get("headers", {}),
                "payload": req.get("payload", ""),
            },
            "response": {
                "status_code": 0,
                "headers": {},
                "body_preview": "",
                "content_length": 0,
                "note": "Request observed but matching response was not captured.",
            },
        }
        _append_pattern(pattern)

    return patterns_exact, patterns_path

def _build_fallback_pattern_from_inventory(endpoint: dict) -> Optional[dict]:
    req_headers = _sanitize_headers_for_report(endpoint.get("sample_request_headers") or {})
    req_payload = _beautify_payload(endpoint.get("sample_request_payload") or "", max_len=7000)
    resp_headers = _sanitize_headers_for_report(endpoint.get("sample_response_headers") or {})
    resp_preview = _beautify_payload(endpoint.get("sample_response_body_preview") or "", max_len=9000)
    statuses = endpoint.get("response_statuses") or {}

    top_status = 0
    if isinstance(statuses, dict) and statuses:
        try:
            top_status = int(sorted(statuses.items(), key=lambda kv: int(kv[1]), reverse=True)[0][0])
        except Exception:
            try:
                top_status = int(next(iter(statuses.keys())))
            except Exception:
                top_status = 0

    has_sample = bool(req_headers or req_payload or resp_headers or resp_preview or statuses)
    if not has_sample:
        return None

    return {
        "observed_via": "inventory-aggregate",
        "request": {
            "method": str(endpoint.get("method", "GET")).upper(),
            "url": str(endpoint.get("url", "")),
            "headers": req_headers,
            "payload": req_payload,
        },
        "response": {
            "status_code": top_status,
            "headers": resp_headers,
            "body_preview": resp_preview,
            "content_length": int(endpoint.get("sample_response_size", 0) or 0),
            "note": "Built from aggregated inventory samples.",
        },
    }

def _build_endpoint_patterns_report(api_inventory: dict, events: List[dict], endpoint_limit: int = 120, per_endpoint_limit: int = 2) -> List[dict]:
    exact_index, path_index = _build_endpoint_pattern_indexes(events, max_patterns_per_endpoint=per_endpoint_limit)
    report_rows: List[dict] = []

    for ep in (api_inventory.get("endpoints") or [])[:endpoint_limit]:
        method = str(ep.get("method", "GET")).upper()
        url = str(ep.get("url", ""))
        exact_key = _endpoint_key(method, url)
        path_key = _endpoint_path_key(method, url)

        patterns = [dict(p) for p in (exact_index.get(exact_key) or path_index.get(path_key) or [])[:per_endpoint_limit]]
        if not patterns:
            fallback = _build_fallback_pattern_from_inventory(ep)
            if fallback:
                patterns = [fallback]

        if len(patterns) < per_endpoint_limit:
            for _ in range(per_endpoint_limit - len(patterns)):
                patterns.append(
                    {
                        "observed_via": "not-captured",
                        "request": {
                            "method": method,
                            "url": url,
                            "headers": {},
                            "payload": "",
                        },
                        "response": {
                            "status_code": 0,
                            "headers": {},
                            "body_preview": "",
                            "content_length": 0,
                            "note": "No live request/response transaction captured for this endpoint in this scan.",
                        },
                    }
                )

        for idx, p in enumerate(patterns, start=1):
            p["pattern_id"] = idx

        captured_count = len([p for p in patterns if str(p.get("observed_via", "")) != "not-captured"])

        report_rows.append(
            {
                "method": method,
                "url": url,
                "purpose": str(ep.get("purpose", "General API")),
                "auth_type": str(ep.get("auth_type", "none")),
                "observed_response_statuses": dict(ep.get("response_statuses") or {}),
                "observed_pattern_count": captured_count,
                "pattern_limit": per_endpoint_limit,
                "patterns": patterns,
                "note": "Includes placeholder patterns when live payload/header/response data is unavailable.",
            }
        )

    return report_rows

UNSAFE_PROBE_PATH_KEYWORDS = {
    "/checkout",
    "/payment",
    "/billing",
    "/invoice",
    "/order",
    "/orders",
    "/delete",
    "/remove",
    "/update",
    "/upload",
    "/purchase",
    "/transfer",
    "/unsubscribe",
    "/deactivate",
    "/terminate",
    "/destroy",
}

def _is_safe_probe_target(url: str) -> bool:
    try:
        path = (urlparse(url).path or "").lower()
    except Exception:
        path = str(url or "").lower()
    if any(k in path for k in UNSAFE_PROBE_PATH_KEYWORDS):
        return False
    return True

def _build_probe_targets(api_records: List[dict], base_url: str, limit: int = 12) -> List[dict]:
    base_host = urlparse(base_url).netloc
    candidates: Dict[Tuple[str, str], dict] = {}

    def _score(url: str, purpose: str) -> int:
        parsed = urlparse(url)
        path = (parsed.path or "").lower()
        query = (parsed.query or "").lower()
        score = 0
        # API path indicators
        if "/api/" in path or path == "/api":
            score += 30
        if re.search(r"/v\d+(/|$)", path):
            score += 25
        if "/graphql" in path:
            score += 35
        # Auth/sensitive endpoints — high priority for security testing
        if any(x in path for x in ["/auth", "/login", "/token", "/oauth", "/session", "/signin", "/signup"]):
            score += 40
        # Admin/internal/debug — high value targets
        if any(x in path for x in ["/admin", "/internal", "/debug", "/status", "/health", "/metrics", "/console"]):
            score += 35
        # Data endpoints
        if any(x in path for x in ["/user", "/account", "/profile", "/settings", "/config", "/preference"]):
            score += 20
        # CRUD endpoints
        if any(x in path for x in ["/search", "/query", "/filter", "/list", "/export", "/download"]):
            score += 15
        # Has query params = more testable
        if query:
            score += 10
        # Non-generic purpose = higher priority
        if str(purpose or "").lower() not in {"general api", ""}:
            score += 5
        return score

    def _add_candidate(method: str, url: str, purpose: str, source: str = "static"):
        m = str(method or "GET").upper()
        u = str(url or "")
        if m != "GET":
            return
        parsed = urlparse(u)
        if parsed.scheme not in {"http", "https"}:
            return
        if parsed.netloc != base_host:
            return
        if not _is_safe_probe_target(u):
            return
        key = (m, u)
        if key not in candidates:
            candidates[key] = {
                "method": m,
                "url": u,
                "purpose": str(purpose or "General API"),
                "source": source,
                "score": _score(u, purpose),
            }

    for rec in api_records or []:
        _add_candidate(
            method=str(rec.get("method", "GET")),
            url=str(rec.get("url", "")),
            purpose=str(rec.get("purpose", "General API")),
            source=str(rec.get("source", "static")),
        )

    ranked = sorted(candidates.values(), key=lambda x: (-int(x.get("score", 0)), str(x.get("url", ""))))
    return ranked[: max(1, int(limit))]

def _chunk_text(text: str, chunk_size: int = 22000) -> List[str]:
    if len(text) <= chunk_size:
        return [text]
    out: List[str] = []
    start = 0
    while start < len(text):
        end = min(start + chunk_size, len(text))
        if end < len(text):
            nl = text.rfind("\n", start, end)
            if nl > start:
                end = nl + 1
        out.append(text[start:end])
        start = end
    return out

PDF_PATTERN_SAMPLE_LIMIT = 2

def _pattern_label(item: Any) -> str:
    if isinstance(item, dict):
        keys = sorted(item.keys())
        etype = item.get("type")
        if isinstance(etype, str) and etype:
            return f"dict(type={etype}, keys={len(keys)})"
        return f"dict(keys={len(keys)})"
    if isinstance(item, list):
        return f"list(len={len(item)})"
    return type(item).__name__

def _compress_for_pdf(value: Any, sample_limit: int = PDF_PATTERN_SAMPLE_LIMIT, depth: int = 0) -> Any:
    if depth > 10:
        return "[omitted: depth limit]"

    if isinstance(value, dict):
        return {k: _compress_for_pdf(v, sample_limit=sample_limit, depth=depth + 1) for k, v in value.items()}

    if isinstance(value, list):
        if len(value) <= sample_limit * 2:
            return [_compress_for_pdf(v, sample_limit=sample_limit, depth=depth + 1) for v in value]

        scalar_only = all(not isinstance(v, (dict, list)) for v in value)
        if scalar_only:
            shown = [_compress_for_pdf(v, sample_limit=sample_limit, depth=depth + 1) for v in value[:sample_limit]]
            omitted = len(value) - len(shown)
            if omitted > 0:
                shown.append(f"... {omitted} more items omitted in PDF (full data available in JSON).")
            return shown

        pattern_total: Dict[str, int] = {}
        pattern_shown: Dict[str, int] = {}
        kept: List[Any] = []

        for item in value:
            label = _pattern_label(item)
            pattern_total[label] = pattern_total.get(label, 0) + 1
            if pattern_shown.get(label, 0) < sample_limit:
                kept.append(_compress_for_pdf(item, sample_limit=sample_limit, depth=depth + 1))
                pattern_shown[label] = pattern_shown.get(label, 0) + 1

        omitted_total = len(value) - len(kept)
        if omitted_total > 0:
            kept.append({
                "_pdf_summary": "Repeated structures collapsed for PDF output",
                "total_items": len(value),
                "shown_items": len(kept),
                "omitted_items": omitted_total,
                "sample_limit_per_pattern": sample_limit,
                "patterns": [
                    {
                        "shape": shape,
                        "total": pattern_total.get(shape, 0),
                        "shown": pattern_shown.get(shape, 0),
                    }
                    for shape in sorted(pattern_total.keys())
                ],
            })
        return kept

    return value

def _build_report_payload(session_id: str) -> dict:
    session = sessions.get(session_id, {})
    events = session.get("events", [])

    event_counts: Dict[str, int] = {}
    for e in events:
        et = e.get("type", "unknown")
        event_counts[et] = event_counts.get(et, 0) + 1

    latest_body = next((e for e in reversed(events) if e.get("type") == "body_analysis"), {})
    latest_tls = next((e for e in reversed(events) if e.get("type") == "tls"), {})
    latest_fp = next((e for e in reversed(events) if e.get("type") == "fingerprint"), {})
    latest_mitm = next((e for e in reversed(events) if e.get("type") == "mitm_capture"), {})
    mitm_requests = [e for e in events if e.get("type") == "mitm_request"]
    mitm_responses = [e for e in events if e.get("type") == "mitm_response"]

    findings = {}
    for f in latest_body.get("findings", []) or []:
        ftype = f.get("type", "unknown")
        data = f.get("data", []) or []
        findings[ftype] = {
            "label": f.get("label", ftype),
            "count": len(data),
            "sample": data[:5],
        }

    api_inventory = session.get("api_inventory") or _build_api_inventory_for_session(session_id)
    flow_graph = session.get("flow_graph") or _build_flow_graph_for_session(session_id)
    data_flow = _build_data_flow_for_session(session_id)
    security_checks = session.get("security_checks") or {}
    auth_profile = session.get("auth_profile") or _extract_auth_profile_for_session(session_id)
    team_workflow = _get_session_workflow(session_id)
    scan_trend = _load_scan_trend(str(session.get("url", "")), limit=8)
    endpoint_patterns = _build_endpoint_patterns_report(
        api_inventory=api_inventory,
        events=events,
        endpoint_limit=120,
        per_endpoint_limit=2,
    )

    payload = {
        "session_id": session_id,
        "target_url": session.get("url", ""),
        "created_at": session.get("created_at", ""),
        "status": session.get("status", ""),
        "generated_at": _now(),
        "event_counts": event_counts,
        "findings": findings,
        "fingerprint": latest_fp.get("technologies", []),
        "tls": {
            "tls_version": latest_tls.get("tls_version"),
            "cipher": latest_tls.get("cipher"),
            "cert_expires": latest_tls.get("cert_expires"),
            "error": latest_tls.get("error"),
        },
        "mitmproxy": {
            "captured": bool(latest_mitm),
            "status": latest_mitm.get("status"),
            "message": latest_mitm.get("message"),
            "proxy_port": latest_mitm.get("proxy_port"),
            "request_count": len(mitm_requests),
            "response_count": len(mitm_responses),
        },
        "mitm_flows": {
            "requests": mitm_requests,
            "responses": mitm_responses,
        },
        "api_inventory": api_inventory,
        "data_flow": data_flow,
        "flow_graph": flow_graph,
        "security_active_checks": security_checks,
        "auth_profile": auth_profile,
        "api_contract": (api_inventory.get("endpoints") or [])[:120],
        "api_endpoint_patterns": endpoint_patterns,
        "team_workflow": team_workflow,
        "scan_trend": scan_trend,
        "technical_annex": {
            "sources_scanned_count": sum(
                len((e.get("sources_scanned") or []))
                for e in events
                if e.get("type") == "body_analysis"
            ),
            "redirect_chain_count": sum(
                len((e.get("redirect_chain") or []))
                for e in events
                if e.get("type") == "body_analysis"
            ),
            "raw_event_count": len(events),
        },
        "events_all": events,
        "events_preview": events[-30:],
    }

    findings_highlights: List[str] = []
    for k in ["jwt_tokens", "sensitive_comments", "internal_ips", "api_endpoints"]:
        count = int((findings.get(k) or {}).get("count", 0))
        if count > 0:
            findings_highlights.append(f"{k.replace('_', ' ')}: {count}")
    sec_summary = (security_checks.get("summary") or {})
    risk_score = _derive_risk_score(payload)
    payload["executive_summary"] = {
        "risk_score": risk_score,
        "risk_band": "CRITICAL" if risk_score >= 80 else "HIGH" if risk_score >= 60 else "MEDIUM" if risk_score >= 30 else "LOW",
        "api_endpoint_count": int(api_inventory.get("endpoint_count", 0)),
        "api_endpoints_with_patterns": len(
            [
                x
                for x in endpoint_patterns
                if any(str((p or {}).get("observed_via", "")) != "not-captured" for p in (x.get("patterns") or []))
            ]
        ),
        "security_fail_count": int(sec_summary.get("failed", 0)),
        "security_warn_count": int(sec_summary.get("warn", 0)),
        "key_findings": findings_highlights[:12],
        "recommended_actions": [
            "Review high-risk or warning security checks first.",
            "Validate authentication and session handling for auth-related endpoints.",
            "Prioritize newly discovered APIs for schema and authorization testing.",
        ],
    }
    return payload

def _write_pdf_report(report_payload: dict, pdf_path: Path) -> tuple[bool, str]:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    except Exception as e:
        return False, f"reportlab missing: {e}"

    try:
        styles = getSampleStyleSheet()
        body = styles["BodyText"]
        heading = styles["Heading2"]

        doc = SimpleDocTemplate(
            str(pdf_path),
            pagesize=A4,
            leftMargin=14 * mm,
            rightMargin=14 * mm,
            topMargin=12 * mm,
            bottomMargin=12 * mm,
            title=f"ProxyRecon Report {report_payload.get('session_id', '')}",
        )

        story = []
        story.append(Paragraph("ProxyRecon Scan Report", styles["Title"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"Session ID: {report_payload.get('session_id', '')}", body))
        story.append(Paragraph(f"Target URL: {report_payload.get('target_url', '')}", body))
        story.append(Paragraph(f"Generated At: {report_payload.get('generated_at', '')}", body))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Event Counts", heading))
        for k, v in (report_payload.get("event_counts", {}) or {}).items():
            story.append(Paragraph(f"- {k}: {v}", body))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Findings (Sample)", heading))
        findings = report_payload.get("findings", {}) or {}
        if not findings:
            story.append(Paragraph("- No findings extracted.", body))
        else:
            for ftype, f in findings.items():
                story.append(Paragraph(f"- {f.get('label', ftype)}: {f.get('count', 0)}", body))
                for item in f.get("sample", [])[:5]:
                    story.append(Paragraph(f"&nbsp;&nbsp;• {_safe_text(item, 260)}", body))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Fingerprint", heading))
        techs = report_payload.get("fingerprint", []) or []
        story.append(Paragraph(", ".join(techs) if techs else "No technology fingerprint.", body))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Mitmproxy", heading))
        mitm = report_payload.get("mitmproxy", {}) or {}
        story.append(Paragraph(f"Captured: {mitm.get('captured', False)}", body))
        if mitm.get("message"):
            story.append(Paragraph(f"Message: {mitm.get('message')}", body))
        if mitm.get("status") is not None:
            story.append(Paragraph(f"HTTP Status: {mitm.get('status')}", body))
        story.append(Paragraph(f"Requests Captured: {mitm.get('request_count', 0)}", body))
        story.append(Paragraph(f"Responses Captured: {mitm.get('response_count', 0)}", body))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Mitmproxy Detailed Flows (Sample)", heading))
        flows = report_payload.get("mitm_flows", {}) or {}
        reqs = (flows.get("requests", []) or [])[:10]
        resps = (flows.get("responses", []) or [])[:10]
        if not reqs and not resps:
            story.append(Paragraph("- No detailed mitm flows received.", body))
        else:
            if reqs:
                story.append(Paragraph("Requests:", body))
                for r in reqs:
                    method = str(r.get("method", "GET")).upper()
                    req_url = html.escape(str(r.get("url", "")))
                    story.append(
                        Paragraph(
                            f"- {method} <b>{req_url}</b>",
                            body,
                        )
                    )
                    story.append(
                        Paragraph(
                            f"&nbsp;&nbsp;host={r.get('host', '')} headers={len((r.get('headers') or {}))} body_len={len(r.get('body', '') or '')}",
                            body,
                        )
                    )
            if resps:
                story.append(Paragraph("Responses:", body))
                for r in resps:
                    status_code = str(r.get("status_code", ""))
                    resp_url = html.escape(str(r.get("url", "")))
                    story.append(
                        Paragraph(
                            f"- {status_code} <b>{resp_url}</b>",
                            body,
                        )
                    )
                    story.append(
                        Paragraph(
                            f"&nbsp;&nbsp;content_length={r.get('content_length', 0)} headers={len((r.get('headers') or {}))}",
                            body,
                        )
                    )

        doc.build(story)
        return True, ""
    except Exception as e:
        return False, str(e)

def _write_full_payload_pdf(report_payload: dict, pdf_path: Path) -> tuple[bool, str]:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    except Exception as e:
        return False, f"reportlab missing: {e}"

    try:
        styles = getSampleStyleSheet()
        body = styles["BodyText"]
        heading = styles["Heading2"]

        doc = SimpleDocTemplate(
            str(pdf_path),
            pagesize=A4,
            leftMargin=12 * mm,
            rightMargin=12 * mm,
            topMargin=12 * mm,
            bottomMargin=12 * mm,
            title=f"ProxyRecon Full Report {report_payload.get('session_id', '')}",
        )
        story = []
        story.append(Paragraph("ProxyRecon Full Detailed Report", styles["Title"]))
        story.append(Paragraph("Developer: Bhikan Deshmukh", body))
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"Session ID: {report_payload.get('session_id', '')}", body))
        story.append(Paragraph(f"Target URL: {report_payload.get('target_url', '')}", body))
        story.append(Paragraph(f"Generated At: {report_payload.get('generated_at', '')}", body))
        story.append(Spacer(1, 6))

        # Executive summary section
        executive = report_payload.get("executive_summary", {}) or {}
        story.append(Paragraph("Executive Summary", heading))
        story.append(Paragraph(f"Risk Score: {executive.get('risk_score', 0)} ({executive.get('risk_band', 'LOW')})", body))
        story.append(Paragraph(f"API Endpoints Discovered: {executive.get('api_endpoint_count', 0)}", body))
        story.append(Paragraph(f"Security Checks: fail={executive.get('security_fail_count', 0)}, warn={executive.get('security_warn_count', 0)}", body))
        for kf in (executive.get("key_findings") or [])[:8]:
            story.append(Paragraph(f"- {kf}", body))
        story.append(Spacer(1, 6))

        story.append(Paragraph("Security Active Checks", heading))
        checks = ((report_payload.get("security_active_checks") or {}).get("checks") or [])[:20]
        if not checks:
            story.append(Paragraph("No active security checks recorded.", body))
        else:
            for chk in checks:
                story.append(
                    Paragraph(
                        f"- [{chk.get('status', 'unknown').upper()}] {chk.get('id', '')} ({chk.get('risk', 'LOW')}): {chk.get('details', '')}",
                        body,
                    )
                )
        story.append(Spacer(1, 6))

        # API contract section
        story.append(Paragraph("API Contract (Sample)", heading))
        api_contract = report_payload.get("api_contract") or []
        if not api_contract:
            story.append(Paragraph("No API contract entries available.", body))
        else:
            for ep in api_contract[:50]:
                method = str(ep.get("method", "GET")).upper()
                ep_url = html.escape(str(ep.get("url", "")))
                story.append(
                    Paragraph(
                        f"- {method} <b>{ep_url}</b> | purpose={ep.get('purpose', 'General API')} | auth={ep.get('auth_type', 'none')}",
                        body,
                    )
                )
        story.append(Spacer(1, 6))

        # Endpoint-wise request/response patterns section
        story.append(Paragraph("API Endpoint Request/Response Patterns (Up to 2 per Endpoint)", heading))
        endpoint_patterns = report_payload.get("api_endpoint_patterns") or []
        if not endpoint_patterns:
            story.append(Paragraph("No endpoint pattern data available.", body))
        else:
            for ep in endpoint_patterns[:120]:
                method = str(ep.get("method", "GET")).upper()
                url = html.escape(str(ep.get("url", "")))
                story.append(Paragraph(f"- {method} <b>{url}</b>", body))
                story.append(
                    Paragraph(
                        f"&nbsp;&nbsp;purpose={ep.get('purpose', 'General API')} | auth={ep.get('auth_type', 'none')} | observed_patterns={ep.get('observed_pattern_count', 0)}",
                        body,
                    )
                )
                statuses = ep.get("observed_response_statuses") or {}
                if statuses:
                    story.append(Paragraph(f"&nbsp;&nbsp;observed_statuses={_safe_text(statuses, 500)}", body))

                patterns = ep.get("patterns") or []
                if not patterns:
                    story.append(Paragraph(f"&nbsp;&nbsp;{ep.get('note', 'No live request/response captured.')}", body))
                    continue

                for p in patterns[:2]:
                    req = p.get("request") or {}
                    resp = p.get("response") or {}
                    story.append(
                        Paragraph(
                            f"&nbsp;&nbsp;Pattern {p.get('pattern_id', 0)} via {p.get('observed_via', 'observed')}",
                            body,
                        )
                    )
                    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;Request Headers", body))
                    story.append(Paragraph(_format_pdf_block(req.get("headers") or {}), body))

                    req_payload = req.get("payload") or ""
                    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;Request Payload", body))
                    story.append(Paragraph(_format_pdf_block(req_payload if req_payload else "-"), body))

                    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;Response", body))
                    response_meta = {
                        "status_code": int(resp.get("status_code", 0) or 0),
                        "content_length": int(resp.get("content_length", 0) or 0),
                        "note": str(resp.get("note", "") or ""),
                    }
                    story.append(Paragraph(_format_pdf_block(response_meta), body))
                    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;Response Headers", body))
                    story.append(Paragraph(_format_pdf_block(resp.get("headers") or {}), body))

                    resp_preview = resp.get("body_preview") or ""
                    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;Response Body Preview", body))
                    story.append(Paragraph(_format_pdf_block(resp_preview if resp_preview else "-"), body))
                story.append(Spacer(1, 4))
        story.append(Spacer(1, 6))

        # Team workflow section
        story.append(Paragraph("Team Workflow", heading))
        wf = report_payload.get("team_workflow") or {}
        story.append(Paragraph(f"Status: {wf.get('status', 'todo')}", body))
        story.append(Paragraph(f"Assignee: {wf.get('assignee', '') or '-'}", body))
        tags = wf.get("tags") or []
        story.append(Paragraph(f"Tags: {', '.join(tags) if tags else '-'}", body))
        for c in (wf.get("comments") or [])[:12]:
            story.append(Paragraph(f"- [{c.get('author', '')}] {c.get('comment', '')}", body))
        story.append(Spacer(1, 6))

        # Risk trend section
        story.append(Paragraph("Risk Trend (Recent Scans)", heading))
        trend = report_payload.get("scan_trend") or []
        if trend:
            try:
                from reportlab.graphics.shapes import Drawing
                from reportlab.graphics.charts.barcharts import VerticalBarChart
                from reportlab.lib import colors

                series = list(reversed(trend[:8]))
                values = [int(x.get("risk_score", 0)) for x in series]
                labels = [str(x.get("session_id", ""))[:4] for x in series]

                drawing = Drawing(430, 170)
                chart = VerticalBarChart()
                chart.x = 32
                chart.y = 28
                chart.height = 110
                chart.width = 380
                chart.data = [values]
                chart.categoryAxis.categoryNames = labels
                chart.valueAxis.valueMin = 0
                chart.valueAxis.valueMax = 100
                chart.valueAxis.valueStep = 20
                chart.bars[0].fillColor = colors.HexColor("#2ecc71")
                chart.bars[0].strokeColor = colors.HexColor("#1f8f4a")
                drawing.add(chart)
                story.append(drawing)
            except Exception:
                for p in list(reversed(trend[:8])):
                    story.append(Paragraph(f"- {p.get('saved_at', '')}: risk={p.get('risk_score', 0)} (session {str(p.get('session_id', ''))[:8]})", body))
        else:
            story.append(Paragraph("No historical trend points available yet.", body))
        story.append(Spacer(1, 6))

        story.append(
            Paragraph(
                f"PDF optimization: repeated structures are collapsed to {PDF_PATTERN_SAMPLE_LIMIT} sample(s) per pattern. Full dataset is available in JSON.",
                body,
            )
        )
        story.append(Spacer(1, 8))

        story.append(Paragraph("Technical Annex (Compressed JSON)", heading))
        story.append(Spacer(1, 4))
        pdf_payload = _compress_for_pdf(report_payload, sample_limit=PDF_PATTERN_SAMPLE_LIMIT)
        raw = json.dumps(pdf_payload, ensure_ascii=False, indent=2)
        # Keep text readable and wrap into manageable chunks.
        wrapped_lines = []
        for ln in raw.splitlines():
            if len(ln) <= 120:
                wrapped_lines.append(ln)
            else:
                for i in range(0, len(ln), 120):
                    wrapped_lines.append(ln[i:i + 120])
        wrapped = "\n".join(wrapped_lines)

        for part in _chunk_text(wrapped, chunk_size=22000):
            escaped = html.escape(part).replace("\n", "<br/>")
            story.append(Paragraph(f"<font name='Courier'>{escaped}</font>", body))
            story.append(Spacer(1, 4))

        doc.build(story)
        return True, ""
    except Exception as e:
        return False, str(e)

async def save_session_report(session_id: str) -> dict:
    session_json_path, session_pdf_path = _report_paths(session_id)
    latest_json_path, latest_pdf_path = _latest_report_paths()
    payload = _build_report_payload(session_id)

    # Write per-session report files
    session_json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    session_pdf_ok, session_pdf_err = await asyncio.to_thread(_write_full_payload_pdf, payload, session_pdf_path)

    # Also keep one canonical latest report artifact at project root
    latest_json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    await asyncio.to_thread(_write_full_payload_pdf, payload, latest_pdf_path)

    saved_at = _now()
    _persist_scan_payload(session_id, payload, saved_at)
    report_meta = {
        "session_id": session_id,
        "saved_at": saved_at,
        "json_path": _to_project_relative(session_json_path),
        "pdf_path": _to_project_relative(session_pdf_path) if session_pdf_ok else "",
        "latest_json_path": _to_project_relative(latest_json_path),
        "latest_pdf_path": _to_project_relative(latest_pdf_path),
        "pdf_saved": bool(session_pdf_ok),
        "pdf_error": session_pdf_err if not session_pdf_ok else "",
    }
    if session_id in sessions:
        sessions[session_id]["report"] = report_meta
    return report_meta

# ── Scan Engine ────────────────────────────────────────────────────────────
async def run_scan(session_id: str, request: ScanRequest):
    sessions[session_id]["status"] = "running"
    await broadcast(session_id, {"type": "status", "status": "running", "message": f"Scanning: {request.url}"})

    await broadcast(session_id, {"type": "log", "message": "Phase 1: HTTP analysis..."})
    try:
        redirect_chain = []

        async def on_request(req):
            req_body = ""
            content_length = 0
            try:
                raw = req.content or b""
                content_length = len(raw)
                if raw:
                    req_body = raw.decode("utf-8", errors="replace")[:4000]
            except Exception:
                req_body = ""
                content_length = 0
            await broadcast(session_id, {
                "type": "request",
                "id": str(uuid.uuid4())[:8],
                "timestamp": _now(),
                "method": req.method,
                "url": str(req.url),
                "host": req.url.host,
                "path": str(req.url.path),
                "headers": dict(req.headers),
                "content_length": content_length,
                "body": req_body,
            })

        async def on_response(resp):
            headers = dict(resp.headers)
            analysis = analyze_response_headers(headers)
            body_preview = ""
            try:
                ctype = str(headers.get("content-type", "")).lower()
                csize = int(headers.get("content-length", 0) or 0)
                text_like = any(x in ctype for x in ["json", "text", "javascript", "xml", "html", "x-www-form-urlencoded"])
                if text_like and (csize == 0 or csize <= 2_500_000):
                    raw = await resp.aread()
                    if raw:
                        body_preview = raw.decode("utf-8", errors="replace")[:4000]
            except Exception:
                body_preview = ""
            if resp.is_redirect:
                redirect_chain.append({
                    "from": str(resp.url),
                    "to": resp.headers.get("location", ""),
                    "status": resp.status_code,
                })
            await broadcast(session_id, {
                "type": "response",
                "id": str(uuid.uuid4())[:8],
                "timestamp": _now(),
                "url": str(resp.url),
                "status_code": resp.status_code,
                "reason": resp.reason_phrase,
                "headers": headers,
                "content_type": headers.get("content-type", "unknown"),
                "content_length": int(headers.get("content-length", 0)),
                "body_preview": body_preview,
                "analysis": analysis,
                "timing": {},
            })

        async with httpx.AsyncClient(
            follow_redirects=request.follow_redirects,
            timeout=30,
            verify=False,
            headers=DEFAULT_BROWSER_HEADERS,
            event_hooks={"request": [on_request], "response": [on_response]},
        ) as client:
            response = await client.get(request.url)
            base_url = str(response.url)
            body = response.text or ""
            body_for_analysis = body[:2_000_000]
            api_records: List[dict] = []
            first_findings = analyze_body(body_for_analysis, base_url)
            finding_groups = [first_findings]
            api_records.extend(_api_records_from_findings(first_findings, base_url, "html"))
            scanned_sources = [{
                "kind": "html",
                "url": base_url,
                "content_type": response.headers.get("content-type", "unknown"),
                "size": len(response.content),
            }]

            if request.capture_js:
                await broadcast(session_id, {"type": "log", "message": "Phase 2A: JS source analysis..."})
                js_urls = extract_script_urls(body_for_analysis, base_url, limit=120)
                for js_url in js_urls[:48]:
                    try:
                        js_resp = await client.get(js_url)
                        js_ctype = js_resp.headers.get("content-type", "").lower()
                        if "javascript" not in js_ctype and not js_url.lower().endswith(".js"):
                            continue
                        js_body = (js_resp.text or "")[:1_000_000]
                        # Use page URL context for template expansion (e.g. productId-based paths).
                        js_findings = analyze_body(js_body, base_url)
                        finding_groups.append(js_findings)
                        api_records.extend(_api_records_from_findings(js_findings, str(js_resp.url), "javascript"))
                        scanned_sources.append({
                            "kind": "javascript",
                            "url": str(js_resp.url),
                            "content_type": js_resp.headers.get("content-type", "unknown"),
                            "size": len(js_resp.content),
                        })
                    except Exception as e:
                        await broadcast(session_id, {"type": "log", "message": f"JS source skipped: {js_url} ({str(e)[:60]})"})

            if request.depth and request.depth > 1:
                await broadcast(session_id, {"type": "log", "message": f"Phase 2B: Depth crawl (depth={request.depth})..."})
                crawl_targets = extract_internal_links(body_for_analysis, base_url, limit=120)
                crawl_limit = min(max(request.depth * 10, 10), 50)
                for target in crawl_targets[:crawl_limit]:
                    try:
                        page_resp = await client.get(target)
                        page_url = str(page_resp.url)
                        page_body = (page_resp.text or "")[:800_000]
                        page_findings = analyze_body(page_body, page_url)
                        finding_groups.append(page_findings)
                        api_records.extend(_api_records_from_findings(page_findings, page_url, "page"))
                        scanned_sources.append({
                            "kind": "page",
                            "url": page_url,
                            "content_type": page_resp.headers.get("content-type", "unknown"),
                            "size": len(page_resp.content),
                        })
                    except Exception as e:
                        await broadcast(session_id, {"type": "log", "message": f"Crawl skipped: {target} ({str(e)[:60]})"})

            await broadcast(session_id, {"type": "log", "message": "Phase 2C: API endpoint verification probes..."})
            probe_limit = min(60, max(20, int(request.depth or 1) * 15))
            probe_targets = _build_probe_targets(api_records, base_url, limit=probe_limit)
            probe_variants = [
                {
                    "name": "v1",
                    "headers": {
                        **DEFAULT_BROWSER_HEADERS,
                        "Accept": "application/json, text/plain, */*",
                        "Referer": base_url,
                    },
                },
                {
                    "name": "v2",
                    "headers": {
                        **DEFAULT_BROWSER_HEADERS,
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        "Referer": base_url,
                    },
                },
            ]
            probed_ok = 0
            total_attempts = len(probe_targets) * len(probe_variants)
            for target in probe_targets:
                p_url = str(target.get("url", ""))
                if not p_url:
                    continue
                for pv in probe_variants:
                    try:
                        await client.get(
                            p_url,
                            headers=dict(pv.get("headers") or {}),
                        )
                        probed_ok += 1
                    except Exception as e:
                        await broadcast(session_id, {"type": "log", "message": f"Probe skipped ({pv.get('name','v?')}): {p_url} ({str(e)[:80]})"})
            await broadcast(session_id, {"type": "log", "message": f"API probes completed: {probed_ok}/{total_attempts}"})

        merged_findings = merge_findings(finding_groups)
        sessions[session_id]["api_records"] = api_records

        # Phase 2 - Body
        await broadcast(session_id, {"type": "log", "message": "Phase 2: Body analysis..."})
        await broadcast(session_id, {
            "type": "body_analysis",
            "timestamp": _now(),
            "url": str(response.url),
            "size": len(response.content),
            "encoding": response.encoding,
            "findings": merged_findings,
            "sources_scanned": scanned_sources,
            "redirect_chain": redirect_chain,
            "api_record_count": len(api_records),
        })

        # Phase 3 - Cookies
        await broadcast(session_id, {"type": "log", "message": "Phase 3: Cookies..."})
        # Properly match each cookie to its own Set-Cookie header
        set_cookie_headers = [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]
        cookies = []
        for name, value in response.cookies.items():
            # Find the Set-Cookie header that belongs to this cookie
            matching_header = ""
            for sc in set_cookie_headers:
                if sc.strip().startswith(f"{name}="):
                    matching_header = sc
                    break
            cookies.append({
                "name": name,
                "value": value[:100],
                "flags": analyze_cookie_flags(matching_header),
            })
        if cookies:
            await broadcast(session_id, {"type": "cookies", "cookies": cookies})

        # Phase 4 - TLS
        if str(response.url).startswith("https"):
            await broadcast(session_id, {"type": "log", "message": "Phase 4: TLS..."})
            await broadcast(session_id, {"type": "tls", **(await check_tls(str(response.url)))})

        # Phase 5 - Fingerprint
        await broadcast(session_id, {"type": "log", "message": "Phase 5: Fingerprint..."})
        await broadcast(session_id, {"type": "fingerprint", "technologies": fingerprint_tech(dict(response.headers), body_for_analysis)})

        # Phase 6 - Mitmproxy
        await broadcast(session_id, {"type": "log", "message": "Phase 6: Mitmproxy..."})
        await run_mitmproxy_scan(session_id, str(response.url))

        # Phase 7 - Inventory and flow graph
        await broadcast(session_id, {"type": "log", "message": "Phase 7: API inventory and flow graph..."})
        inventory = _build_api_inventory_for_session(session_id)
        sessions[session_id]["api_inventory"] = inventory
        flow_graph = _build_flow_graph_for_session(session_id)
        sessions[session_id]["flow_graph"] = flow_graph
        data_flow = _build_data_flow_for_session(session_id)
        sessions[session_id]["data_flow"] = data_flow
        await broadcast(
            session_id,
            {
                "type": "api_inventory",
                "endpoint_count": int(inventory.get("endpoint_count", 0)),
                "purpose_counts": inventory.get("purpose_counts", {}),
                "endpoints": (inventory.get("endpoints") or [])[:40],
            },
        )
        await broadcast(
            session_id,
            {
                "type": "data_flow",
                "endpoint_count": int(data_flow.get("endpoint_count", 0)),
                "backend_service_hints": data_flow.get("backend_service_hints", {}),
                "data_entity_counts": data_flow.get("data_entity_counts", {}),
                "rows": (data_flow.get("rows") or [])[:40],
            },
        )
        await broadcast(
            session_id,
            {
                "type": "flow_graph",
                "node_count": int(flow_graph.get("node_count", 0)),
                "edge_count": int(flow_graph.get("edge_count", 0)),
                "sample_edges": (flow_graph.get("edges") or [])[:40],
            },
        )

        # Phase 8 - Active security checks
        await broadcast(session_id, {"type": "log", "message": "Phase 8: Active security checks..."})
        security_checks = await _run_active_security_checks(str(response.url), dict(response.headers))
        sessions[session_id]["security_checks"] = security_checks
        await broadcast(session_id, {"type": "security_checks", **security_checks})

        # Phase 9 - Auth profile extraction
        await broadcast(session_id, {"type": "log", "message": "Phase 9: Auth profile extraction..."})
        auth_profile = _extract_auth_profile_for_session(session_id)
        sessions[session_id]["auth_profile"] = auth_profile
        await broadcast(
            session_id,
            {
                "type": "auth_profile",
                "auth_detected": bool(auth_profile.get("auth_detected")),
                "has_bearer": bool(auth_profile.get("bearer_token")),
                "cookie_count": len(auth_profile.get("cookies") or {}),
                "header_count": len(auth_profile.get("custom_headers") or {}),
            },
        )

    except httpx.RequestError as exc:
        error_text = str(exc).strip() or repr(exc)
        await broadcast(session_id, {
            "type": "error",
            "timestamp": _now(),
            "url": request.url,
            "error_type": type(exc).__name__,
            "error": error_text,
        })
    except Exception as exc:
        await broadcast(session_id, {
            "type": "error",
            "timestamp": _now(),
            "url": request.url,
            "error_type": type(exc).__name__,
            "error": str(exc).strip() or repr(exc),
        })

    sessions[session_id]["status"] = "done"
    await broadcast(session_id, {"type": "status", "status": "done", "message": "Scan complete."})
    try:
        report_meta = await save_session_report(session_id)
        await broadcast(session_id, {"type": "report_saved", **report_meta})
    except Exception as e:
        await broadcast(session_id, {
            "type": "log",
            "message": f"Report save failed: {(str(e).strip() or repr(e))[:180]}",
        })

async def run_mitmproxy_scan(session_id: str, url: str):
    try:
        def _pick_free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

        async def _wait_for_tcp(host: str, port: int, timeout: float = 8.0) -> bool:
            deadline = asyncio.get_event_loop().time() + timeout
            while asyncio.get_event_loop().time() < deadline:
                try:
                    reader, writer = await asyncio.open_connection(host, port)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    return True
                except Exception:
                    await asyncio.sleep(0.2)
            return False

        async def _read_pipe_preview(pipe, max_bytes: int = 2400) -> str:
            if pipe is None:
                return ""
            try:
                data = await asyncio.wait_for(pipe.read(max_bytes), timeout=0.25)
                return (data or b"").decode("utf-8", errors="replace").strip()
            except Exception:
                return ""

        def _mitmdump_command_candidates() -> List[List[str]]:
            py_cmd = str(os.getenv("PROXYRECON_PYTHON", "") or sys.executable or "python")
            candidates: List[List[str]] = []
            if shutil.which("mitmdump"):
                candidates.append(["mitmdump"])
            candidates.extend(
                [
                    [py_cmd, "-m", "mitmproxy.tools.main.mitmdump"],
                    [py_cmd, "-m", "mitmdump"],
                    [py_cmd, "-m", "mitmproxy.tools.main"],
                    [py_cmd, "-m", "mitmproxy"],
                ]
            )
            unique: List[List[str]] = []
            seen = set()
            for c in candidates:
                key = "\x00".join(c)
                if key in seen:
                    continue
                seen.add(key)
                unique.append(c)
            return unique

        mitm_base_cmd: Optional[List[str]] = None
        version = "mitmdump"
        cmd_errors: List[str] = []
        for cand in _mitmdump_command_candidates():
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cand,
                    "--version",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
                out_text = (stdout or b"").decode("utf-8", errors="replace").strip()
                err_text = (stderr or b"").decode("utf-8", errors="replace").strip()
                if proc.returncode == 0:
                    version_line = out_text.split("\n")[0] if out_text else "mitmdump"
                    version = version_line.replace("Mitmproxy:", "").strip() or version_line.strip()
                    mitm_base_cmd = cand
                    break
                detail = (err_text or out_text or "unknown error").replace("\n", " ")
                cmd_errors.append(f"{' '.join(cand)} => {detail[:140]}")
            except Exception as e:
                cmd_errors.append(f"{' '.join(cand)} => {str(e)[:140]}")

        if not mitm_base_cmd:
            detail = " | ".join(cmd_errors[:3])
            raise FileNotFoundError(f"mitmdump not available via command or python -m modules. {detail}")

        await broadcast(session_id, {"type": "log", "message": f"Mitm command: {' '.join(mitm_base_cmd)}"})


        script_path = Path(__file__).resolve().with_name("mitm_script.py")
        backend_url = os.getenv("PROXYRECON_BACKEND_URL", "http://127.0.0.1:8000")
        mitm_env = os.environ.copy()
        mitm_env["PROXYRECON_BACKEND_URL"] = backend_url

        listen_port = _pick_free_port()

        proxy_proc = await asyncio.create_subprocess_exec(
            *mitm_base_cmd,
            "-s", str(script_path),
            "--set", f"session_id={session_id}",
            "--listen-host", "127.0.0.1",
            "--listen-port", str(listen_port),
            "--ssl-insecure",
            "--flow-detail", "0",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=mitm_env,
        )

        ready = await _wait_for_tcp("127.0.0.1", listen_port, timeout=8.0)
        if not ready:
            stderr_preview = await _read_pipe_preview(proxy_proc.stderr)
            raise RuntimeError(f"mitmdump did not start on 127.0.0.1:{listen_port}. {stderr_preview[:200]}")

        try:
            async with httpx.AsyncClient(
                proxy=f"http://127.0.0.1:{listen_port}",
                timeout=15,
                verify=False,
                follow_redirects=True,
                headers=DEFAULT_BROWSER_HEADERS,
            ) as client:
                resp = await client.get(url)
                # Give addon thread a short window to POST mitm_request/mitm_response back.
                await asyncio.sleep(0.7)
                await broadcast(session_id, {
                    "type": "mitm_capture",
                    "timestamp": _now(),
                    "message": f"Mitmproxy {version} captured",
                    "status": resp.status_code,
                    "headers_count": len(resp.headers),
                    "proxy_port": listen_port,
                })
        except Exception as e:
            stderr_preview = await _read_pipe_preview(proxy_proc.stderr)
            err = (str(e).strip() or repr(e))[:140]
            extra = f" | stderr: {stderr_preview[:120]}" if stderr_preview else ""
            await broadcast(session_id, {"type": "log", "message": f"Mitmproxy note: {err}{extra}"})
        finally:
            if proxy_proc.returncode is None:
                proxy_proc.terminate()
                try:
                    await asyncio.wait_for(proxy_proc.wait(), timeout=3)
                except Exception:
                    proxy_proc.kill()

    except FileNotFoundError as e:
        detail = (str(e).strip() or repr(e))[:220]
        await broadcast(session_id, {"type": "log", "message": f"ℹ️ Mitmproxy not found. Install with: python -m pip install mitmproxy | detail: {detail}"})
    except Exception as e:
        detail = (str(e).strip() or repr(e))[:180]
        await broadcast(session_id, {"type": "log", "message": f"Mitmproxy: {detail}"})

# ── Routes ─────────────────────────────────────────────────────────────────
@app.post("/api/scan", response_model=SessionResponse)
async def start_scan(request: ScanRequest):
    # Validate URL before scanning
    valid, err_msg = _validate_scan_url(request.url)
    if not valid:
        return JSONResponse({"error": err_msg}, status_code=400)

    session_id = uuid.uuid4().hex[:16]
    sessions[session_id] = {
        "id": session_id,
        "url": request.url,
        "status": "pending",
        "created_at": _now(),
        "events": [],
        "api_records": [],
        "api_inventory": {},
        "data_flow": {},
        "flow_graph": {},
        "security_checks": {},
        "auth_profile": {},
    }
    ws_clients[session_id] = []
    asyncio.create_task(run_scan(session_id, request))
    return {"session_id": session_id, "status": "started"}

@app.post("/api/mitm_event")
async def ingest_mitm_event(payload: dict):
    session_id = payload.get("session_id")
    if not session_id:
        return JSONResponse({"error": "session_id missing"}, status_code=400)
    if session_id not in sessions:
        return JSONResponse({"error": "Unknown session"}, status_code=404)

    event = dict(payload)
    event.pop("session_id", None)
    if "timestamp" not in event:
        event["timestamp"] = _now()
    await broadcast(session_id, event)
    return {"ok": True}

@app.get("/api/session/{session_id}")
async def get_session(session_id: str):
    if session_id in sessions:
        return sessions[session_id]
    # Fallback to DB
    report = _load_saved_report(session_id)
    if report:
        return {"id": session_id, "url": report.get("target_url", ""), "status": "done", "created_at": report.get("created_at", ""), "source": "db"}
    return JSONResponse({"error": "Not found"}, status_code=404)

@app.delete("/api/session/{session_id}")
async def delete_session(session_id: str):
    sessions.pop(session_id, None)
    ws_clients.pop(session_id, None)
    return {"deleted": True}

@app.get("/api/sessions")
async def list_sessions():
    # Merge in-memory sessions with DB-persisted ones
    result = []
    seen_ids = set()
    for s in sessions.values():
        result.append({"id": s["id"], "url": s["url"], "status": s["status"], "created_at": s["created_at"]})
        seen_ids.add(s["id"])
    # Add historical sessions from DB
    with _db_conn() as conn:
        rows = conn.execute(
            "SELECT session_id, target_url, created_at, saved_at, risk_score FROM scan_reports ORDER BY saved_at DESC LIMIT 100"
        ).fetchall()
    for r in rows:
        sid = str(r["session_id"])
        if sid not in seen_ids:
            result.append({
                "id": sid,
                "url": str(r["target_url"]),
                "status": "done",
                "created_at": str(r["created_at"] or r["saved_at"]),
                "risk_score": int(r["risk_score"] or 0),
                "source": "db",
            })
            seen_ids.add(sid)
    return result

@app.get("/api/session/{session_id}/report")
async def get_session_report(session_id: str):
    if session_id in sessions:
        report_meta = sessions[session_id].get("report")
        if not report_meta and sessions[session_id].get("status") == "done":
            report_meta = await save_session_report(session_id)
        if report_meta:
            return report_meta

    # Fallback: check if per-session file exists on disk or rebuild from DB
    session_json, session_pdf = _report_paths(session_id)
    if session_json.exists():
        return {"session_id": session_id, "json_path": _to_project_relative(session_json), "pdf_path": _to_project_relative(session_pdf) if session_pdf.exists() else "", "pdf_saved": session_pdf.exists(), "source": "disk"}
    saved = _load_saved_report(session_id)
    if saved:
        return {"session_id": session_id, "report_available": True, "source": "db"}
    return JSONResponse({"error": "Report not found"}, status_code=404)

@app.get("/api/session/{session_id}/report/download")
async def download_session_report(session_id: str, fmt: str = Query(default="pdf", alias="format", pattern="^(pdf|json)$")):
    # Try in-memory session first
    report_meta = sessions.get(session_id, {}).get("report") if session_id in sessions else None
    if not report_meta:
        if session_id in sessions and sessions[session_id].get("status") == "done":
            report_meta = await save_session_report(session_id)

    # Serve per-session file (not the global latest)
    session_json_path, session_pdf_path = _report_paths(session_id)
    p = session_pdf_path if fmt == "pdf" else session_json_path

    # Fallback: if per-session file doesn't exist, try to rebuild from DB
    if not p.exists():
        saved_report = _load_saved_report(session_id)
        if saved_report:
            session_json_path.write_text(json.dumps(saved_report, ensure_ascii=False, indent=2), encoding="utf-8")
            if fmt == "pdf":
                ok, _ = _write_full_payload_pdf(saved_report, session_pdf_path)
                if not ok:
                    return JSONResponse({"error": "PDF generation failed"}, status_code=500)
        else:
            return JSONResponse({"error": "Report not found"}, status_code=404)

    if not p.exists():
        return JSONResponse({"error": f"{fmt.upper()} file not found"}, status_code=404)

    media_type = "application/pdf" if fmt == "pdf" else "application/json"
    return FileResponse(str(p), media_type=media_type, filename=p.name)

@app.get("/api/session/{session_id}/inventory")
async def get_session_inventory(session_id: str):
    if session_id in sessions:
        inventory = sessions[session_id].get("api_inventory") or _build_api_inventory_for_session(session_id)
        sessions[session_id]["api_inventory"] = inventory
        return inventory

    report = _load_saved_report(session_id)
    if report:
        return report.get("api_inventory", {})
    return JSONResponse({"error": "Not found"}, status_code=404)

@app.get("/api/session/{session_id}/data-flow")
async def get_session_data_flow(session_id: str):
    if session_id in sessions:
        data_flow = _build_data_flow_for_session(session_id)
        return data_flow

    report = _load_saved_report(session_id)
    if report:
        inv = report.get("api_inventory", {}) or {}
        rows: List[dict] = []
        backend_hints: Dict[str, int] = {}
        entity_counts: Dict[str, int] = {}
        for ep in (inv.get("endpoints") or []):
            df = ep.get("data_flow") or _infer_backend_data_flow(ep)
            bh = str(df.get("backend_service_hint", "Unknown backend service"))
            backend_hints[bh] = backend_hints.get(bh, 0) + 1
            for ent in (df.get("data_entities") or []):
                ek = str(ent)
                entity_counts[ek] = entity_counts.get(ek, 0) + 1
            rows.append(
                {
                    "method": str(ep.get("method", "GET")),
                    "url": str(ep.get("url", "")),
                    "request_count": int(ep.get("request_count", 0) or 0),
                    "discovery_types": list(ep.get("discovery_types") or []),
                    "runtime_channels": list(ep.get("runtime_channels") or []),
                    "response_statuses": dict(ep.get("response_statuses") or {}),
                    "sample_response_size": int(ep.get("sample_response_size", 0) or 0),
                    "data_flow": df,
                }
            )
        return {
            "session_id": session_id,
            "target_url": str(report.get("target_url", "")),
            "endpoint_count": len(rows),
            "backend_service_hints": backend_hints,
            "data_entity_counts": entity_counts,
            "rows": rows[:250],
            "generated_at": _now(),
            "note": "Inferred flow from HTTP/API traffic. DB-level query traces are not directly available from browser/network only.",
        }

    return JSONResponse({"error": "Not found"}, status_code=404)

@app.get("/api/session/{session_id}/flow")
async def get_session_flow(session_id: str):
    if session_id in sessions:
        flow = sessions[session_id].get("flow_graph") or _build_flow_graph_for_session(session_id)
        sessions[session_id]["flow_graph"] = flow
        return flow

    report = _load_saved_report(session_id)
    if report:
        return report.get("flow_graph", {})
    return JSONResponse({"error": "Not found"}, status_code=404)

@app.get("/api/session/{session_id}/security")
async def get_session_security(session_id: str):
    if session_id in sessions:
        return sessions[session_id].get("security_checks") or {}
    report = _load_saved_report(session_id)
    if report:
        return report.get("security_active_checks", {})
    return JSONResponse({"error": "Not found"}, status_code=404)

@app.post("/api/session/{session_id}/security/run")
async def run_session_security_checks(session_id: str):
    if session_id not in sessions:
        return JSONResponse({"error": "Session must be active to run checks"}, status_code=404)
    target_url = str(sessions[session_id].get("url", "")).strip()
    if not target_url:
        return JSONResponse({"error": "Session URL missing"}, status_code=400)
    security = await _run_active_security_checks(target_url)
    sessions[session_id]["security_checks"] = security
    await broadcast(session_id, {"type": "security_checks", **security})
    return security

@app.get("/api/session/{session_id}/auth")
async def get_session_auth_profile(session_id: str):
    if session_id in sessions:
        profile = sessions[session_id].get("auth_profile") or _extract_auth_profile_for_session(session_id)
        sessions[session_id]["auth_profile"] = profile
        return profile

    report = _load_saved_report(session_id)
    if report:
        return report.get("auth_profile", {})
    return JSONResponse({"error": "Not found"}, status_code=404)

@app.put("/api/session/{session_id}/auth")
async def update_session_auth_profile(session_id: str, body: AuthProfileUpdate):
    if session_id not in sessions:
        return JSONResponse({"error": "Active session not found"}, status_code=404)
    existing = sessions[session_id].get("auth_profile") or {}
    profile = {
        "auth_detected": bool(body.bearer_token or body.cookies or existing.get("auth_detected")),
        "bearer_token": body.bearer_token if body.bearer_token is not None else existing.get("bearer_token", ""),
        "token_candidates": existing.get("token_candidates", []),
        "cookies": body.cookies or existing.get("cookies", {}),
        "custom_headers": body.custom_headers or existing.get("custom_headers", {}),
        "manual_override": bool(body.manual_override),
        "updated_at": _now(),
    }
    sessions[session_id]["auth_profile"] = profile
    await broadcast(
        session_id,
        {
            "type": "auth_profile",
            "auth_detected": bool(profile.get("auth_detected")),
            "has_bearer": bool(profile.get("bearer_token")),
            "cookie_count": len(profile.get("cookies") or {}),
            "header_count": len(profile.get("custom_headers") or {}),
        },
    )
    return profile

@app.post("/api/session/{session_id}/replay")
async def replay_request(session_id: str, body: ReplayRequest):
    if session_id not in sessions:
        return JSONResponse({"error": "Active session not found"}, status_code=404)

    method = body.method.upper().strip() or "GET"
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
        return JSONResponse({"error": "Unsupported HTTP method"}, status_code=400)

    base_headers = dict(body.headers or {})
    base_cookies: Dict[str, str] = {}

    if body.use_session_auth:
        profile = sessions[session_id].get("auth_profile") or _extract_auth_profile_for_session(session_id)
        sessions[session_id]["auth_profile"] = profile
        token = str(profile.get("bearer_token", "")).strip()
        if token and "Authorization" not in base_headers and "authorization" not in {k.lower(): v for k, v in base_headers.items()}:
            base_headers["Authorization"] = f"Bearer {token}"
        for k, v in (profile.get("custom_headers") or {}).items():
            if k not in base_headers:
                base_headers[str(k)] = str(v)
        for k, v in (profile.get("cookies") or {}).items():
            base_cookies[str(k)] = str(v)

    variants: List[dict] = [{"label": "base", "url": str(body.url), "headers": base_headers, "payload": body.body or ""}]
    fuzz = body.fuzz or ReplayFuzzOptions()
    payloads = [p for p in (fuzz.payloads or []) if str(p).strip()]
    if fuzz.mode != "none" and fuzz.target.strip() and payloads:
        for idx, p in enumerate(payloads):
            u = str(body.url)
            h = dict(base_headers)
            req_payload = body.body or ""
            target = fuzz.target.strip()
            if fuzz.mode == "header":
                h[target] = p
            elif fuzz.mode == "query":
                parsed = urlparse(u)
                q = dict(parse_qsl(parsed.query, keep_blank_values=True))
                q[target] = p
                u = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(q), parsed.fragment))
            elif fuzz.mode == "body":
                req_payload = req_payload.replace(target, p)
            variants.append({"label": f"fuzz-{idx+1}", "url": u, "headers": h, "payload": req_payload})

    results: List[dict] = []
    async with httpx.AsyncClient(timeout=body.timeout_seconds, verify=False, follow_redirects=True) as client:
        for v in variants[:20]:
            started = datetime.now(timezone.utc)
            try:
                resp = await client.request(
                    method=method,
                    url=v["url"],
                    headers=v["headers"],
                    cookies=base_cookies,
                    content=v["payload"].encode("utf-8") if isinstance(v["payload"], str) and v["payload"] else None,
                )
                elapsed_ms = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
                result = {
                    "label": v["label"],
                    "method": method,
                    "url": v["url"],
                    "status_code": int(resp.status_code),
                    "elapsed_ms": elapsed_ms,
                    "response_headers": dict(list(resp.headers.items())[:20]),
                    "response_body_preview": (resp.text or "")[:500],
                    "request_headers": v["headers"],
                    "request_payload": v["payload"][:500] if isinstance(v["payload"], str) else "",
                }
                results.append(result)
                await broadcast(session_id, {"type": "replay_result", **result})
            except Exception as e:
                results.append(
                    {
                        "label": v["label"],
                        "method": method,
                        "url": v["url"],
                        "error": str(e)[:220],
                    }
                )

    return {
        "session_id": session_id,
        "variant_count": len(results),
        "results": results,
        "generated_at": _now(),
    }

@app.get("/api/session/{session_id}/diff")
async def get_session_diff(session_id: str, against_session_id: str = Query(default="")):
    target_payload = _session_report_payload(session_id)
    if not target_payload:
        return JSONResponse({"error": "Target session/report not found"}, status_code=404)

    base_sid = against_session_id.strip()
    if not base_sid:
        base_sid = _find_previous_session_for_url(str(target_payload.get("target_url", "")), session_id) or ""
    if not base_sid:
        return JSONResponse({"error": "No baseline session found for diff"}, status_code=404)

    base_payload = _session_report_payload(base_sid)
    if not base_payload:
        return JSONResponse({"error": f"Baseline session {base_sid} not found"}, status_code=404)

    return _build_scan_diff(base_payload, target_payload)

@app.get("/api/projects")
async def list_projects():
    return _list_projects()

@app.post("/api/projects")
async def create_project(body: ProjectCreate):
    try:
        return _create_project(body.name, body.description)
    except sqlite3.IntegrityError:
        return JSONResponse({"error": "Project already exists"}, status_code=409)

@app.get("/api/team/users")
async def list_team_users():
    return _list_team_users()

@app.post("/api/team/users")
async def create_team_user(body: TeamUserCreate):
    try:
        return _create_team_user(body.name, body.role)
    except sqlite3.IntegrityError:
        return JSONResponse({"error": "User already exists"}, status_code=409)

@app.get("/api/session/{session_id}/workflow")
async def get_session_workflow(session_id: str):
    return _get_session_workflow(session_id)

@app.put("/api/session/{session_id}/workflow")
async def update_session_workflow(session_id: str, body: WorkflowUpdate):
    return _upsert_session_workflow(session_id, body.project_id, body.assignee, body.status, body.tags)

@app.post("/api/session/{session_id}/workflow/comment")
async def add_session_workflow_comment(session_id: str, body: WorkflowCommentCreate):
    if not body.comment.strip():
        return JSONResponse({"error": "Comment is empty"}, status_code=400)
    _ = _add_workflow_comment(session_id, body.author, body.comment)
    return _get_session_workflow(session_id)

@app.websocket("/ws/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str):
    await websocket.accept()
    if session_id not in ws_clients:
        ws_clients[session_id] = []
    ws_clients[session_id].append(websocket)
    if session_id in sessions:
        for event in sessions[session_id]["events"]:
            try:
                await websocket.send_text(json.dumps(event))
            except Exception:
                break
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if session_id in ws_clients and websocket in ws_clients[session_id]:
            ws_clients[session_id].remove(websocket)

@app.get("/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}
