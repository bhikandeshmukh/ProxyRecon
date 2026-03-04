# ProxyRecon v2 - Advanced Reverse Engineering Toolkit

> Automatic deep HTTP analysis for a target URL using Mitmproxy + FastAPI.
> **Now 100% Python - No Node.js required!**
> Developer: Bhikan Deshmukh

---

## Architecture

```text
                    ProxyRecon (Single Executable)
                    ┌─────────────────────────────────┐
                    │  FastAPI Backend (Port 8000)    │
                    │  + Embedded Vanilla Frontend    │
                    │                                 │
                    │  - httpx interceptor            │
                    │    - Header analysis            │
                    │    - Cookie analysis            │
                    │    - Body parsing               │
                    │    - TLS inspection             │
                    │    - Tech fingerprinting        │
                    │    - Redirect tracking          │
                    │                                 │
                    │  - Mitmproxy deep interceptor   │
                    │    - mitmdump subprocess        │
                    │    - HTTPS interception         │
                    │    - Real-time flow capture     │
                    └─────────────────────────────────┘
                              │
                              ▼
                    Browser: http://localhost:8000
```

---

## Quick Start

### Prerequisites
- Python 3.10+

### Run Directly (Development)
```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Open: **http://localhost:8000**

### Build Single .exe (Windows)
```bash
pip install pyinstaller
python build_exe.py
```

The executable will be created at: `dist/ProxyRecon.exe`

### Run the .exe
```bash
./dist/ProxyRecon.exe
```

Then open: **http://localhost:8000** in your browser

---

## Features

### Real-time Live Stream
- Instant event streaming over WebSocket
- Live request/response visibility
- Event color-coding by type (request, response, error, TLS, fingerprint)

### Header Analysis
- 25+ proxy/CDN/security header signatures
- Risk scoring (LOW to CRITICAL)
- Missing security header detection
- Full header breakdown

### Body Analysis
- API endpoint discovery
- Hidden form field detection
- JWT token detection
- Internal IP extraction
- Sensitive HTML comment detection
- JavaScript source inventory
- Email extraction

### Technology Fingerprinting
- Server software (Nginx, Apache, IIS)
- Backend frameworks (Django, Laravel, Express, Rails)
- Frontend frameworks (React, Vue, Next.js, Angular)
- CDN detection (Cloudflare, AWS, Azure)

### TLS/SSL Inspector
- TLS protocol version
- Cipher suite
- Certificate expiry
- Subject Alternative Names
- Issuer details

### Cookie Analyzer
- HttpOnly / Secure / SameSite flag validation
- Session token extraction
- Security warning hints

### Redirect Chain Tracker
- Full redirect path mapping
- Status code tracking per hop

### Mitmproxy Deep Scan
- HTTP/HTTPS traffic interception
- Full request/response capture via mitmdump
- Custom addon support via `mitm_script.py`

---

## API Reference

```text
POST /api/scan              # Start a new scan
GET  /api/sessions          # List sessions
GET  /api/session/{id}      # Get session details
DEL  /api/session/{id}      # Delete session
GET  /api/session/{id}/report
GET  /api/session/{id}/report/download?format=pdf|json
WS   /ws/{session_id}       # Real-time events
GET  /health                # Health check
GET  /docs                  # Swagger API docs
```

### Start Scan Request Body
```json
{
  "url": "https://example.com",
  "follow_redirects": true,
  "capture_js": true,
  "capture_images": false,
  "depth": 1
}
```

---

## Project Structure

```text
proxyrecon/
|-- start.sh
|-- run.bat
|-- README.md
|-- README-WINDOWS.md
|-- backend/
|   |-- main.py
|   |-- mitm_script.py
|   `-- requirements.txt
`-- frontend/
    |-- package.json
    |-- next.config.js
    |-- tailwind.config.js
    `-- src/
        |-- app/
        |   |-- layout.tsx
        |   |-- page.tsx
        |   `-- globals.css
        |-- components/
        |   |-- EventStream.tsx
        |   |-- HeadersPanel.tsx
        |   |-- BodyAnalysisPanel.tsx
        |   `-- SummaryPanel.tsx
        `-- lib/
            |-- useProxyWS.ts
            `-- api.ts
```

---

## Mitmproxy Certificate (HTTPS)

To inspect HTTPS traffic, install the Mitmproxy CA certificate:

```bash
# Generate certificate (first run)
mitmdump --listen-port 8182

# Open in browser
http://mitm.it

# Or install manually:
# macOS:   sudo security add-trusted-cert -d -r trustRoot ~/.mitmproxy/mitmproxy-ca-cert.pem
# Linux:   sudo cp ~/.mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt && sudo update-ca-certificates
# Windows: import certificate using certmgr.msc
```

---

## Troubleshooting & Windows Tips

| Error | Fix |
|-------|-----|
| `'python' is not recognized` | Install Python and enable "Add Python to PATH" during installation |
| `'node' is not recognized` | Install Node.js |
| `pip install failed` | Run `pip install --upgrade pip` |
| `Port 8000 already in use` | `netstat -ano | findstr :8000` then `taskkill /PID <id> /F` |
| `Port 3000 already in use` | `netstat -ano | findstr :3000` then `taskkill /PID <id> /F` |
| PowerShell execution error | Run as Admin: `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` |

**Firewall / Antivirus:**
Windows Defender may ask for network permission. Click **Allow access** for both ports `8000` (Backend) and `3000` (Frontend).

---

## Legal Notice

Use this tool only on systems you own or where you have explicit permission to test.
Unauthorized use may be illegal.
