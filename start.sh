#!/bin/bash
# ProxyRecon v2 - One-click startup script (100% Python - No Node.js)
# Run: bash start.sh

set -e
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ██████╗ ██████╗  ██████╗ ██╗  ██╗██╗   ██╗"
echo "  ██╔══██╗██╔══██╗██╔═══██╗╚██╗██╔╝╚██╗ ██╔╝"
echo "  ██████╔╝██████╔╝██║   ██║ ╚███╔╝  ╚████╔╝ "
echo "  ██╔═══╝ ██╔══██╗██║   ██║ ██╔██╗   ╚██╔╝  "
echo "  ██║     ██║  ██║╚██████╔╝██╔╝ ██╗   ██║   "
echo "  ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝  "
echo -e "${GREEN}       RECON v2 - 100%% Python - No Node.js${NC}"
echo ""

# Backend Setup
echo -e "${YELLOW}[1/3] Setting up Python backend...${NC}"
cd backend

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate
PY_CMD="python"
$PY_CMD -m pip install -q -r requirements.txt

echo -e "${GREEN}✓ Backend dependencies installed${NC}"

# Kill old processes on port 8000
echo -e "${YELLOW}[2/3] Cleaning up port 8000...${NC}"
kill $(lsof -t -i:8000 2>/dev/null) 2>/dev/null || true

# Start backend
echo -e "${YELLOW}[3/3] Starting FastAPI server on port 8000...${NC}"
$PY_CMD -m uvicorn main:app --host 0.0.0.0 --port 8000 &
BACKEND_PID=$!
echo -e "${GREEN}✓ Backend started (PID: $BACKEND_PID)${NC}"

# Done
echo ""
echo -e "${GREEN}═══════════════════════════════════════════${NC}"
echo -e "${GREEN}  ✅ ProxyRecon is running!${NC}"
echo -e "${GREEN}═══════════════════════════════════════════${NC}"
echo -e "  🌐 Dashboard:  ${CYAN}http://localhost:8000${NC}"
echo -e "  ⚡ API:        ${CYAN}http://localhost:8000/api${NC}"
echo -e "  📡 WS:         ${CYAN}ws://localhost:8000/ws/{session_id}${NC}"
echo -e "  📖 API Docs:   ${CYAN}http://localhost:8000/docs${NC}"
echo ""
echo -e "  Press ${RED}Ctrl+C${NC} to stop"
echo ""

trap "echo 'Stopping...'; kill $BACKEND_PID 2>/dev/null; exit 0" INT TERM
wait
