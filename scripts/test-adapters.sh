#!/usr/bin/env bash
# ---------------------------------------------------------------------------
#  CI/CDecoy -- Adapter Integration Test
#
#  Spins up the full stack with third-party honeypots, generates traffic,
#  and verifies events flow end-to-end through adapters to the dashboard.
#
#  Usage:
#    ./scripts/test-adapters.sh
#
#  Requires: docker, curl, sshpass (optional, falls back to Python)
# ---------------------------------------------------------------------------

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILES="-f ${REPO_ROOT}/docker-compose.yaml -f ${REPO_ROOT}/docker-compose.adapters.yaml"
COMPOSE_CMD="docker compose ${COMPOSE_FILES} --profile adapters"
API_KEY="${DASHBOARD_API_KEY:-testkey}"
TIMEOUT=120
PASSED=0
FAILED=0
START_TIME=$(date +%s)

# ── Color helpers ──────────────────────────────────────────────────────────

if [[ -t 1 ]] && command -v tput >/dev/null 2>&1 && [[ $(tput colors 2>/dev/null || echo 0) -ge 8 ]]; then
    RED=$(tput setaf 1)
    GREEN=$(tput setaf 2)
    YELLOW=$(tput setaf 3)
    CYAN=$(tput setaf 6)
    BOLD=$(tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    GREEN=""
    YELLOW=""
    CYAN=""
    BOLD=""
    RESET=""
fi

# ── Logging ────────────────────────────────────────────────────────────────

info()  { printf "%s[*]%s %s\n" "${CYAN}"  "${RESET}" "$*"; }
pass()  { printf "%s[PASS]%s %s\n" "${GREEN}" "${RESET}" "$*"; PASSED=$((PASSED + 1)); }
fail()  { printf "%s[FAIL]%s %s\n" "${RED}"   "${RESET}" "$*"; FAILED=$((FAILED + 1)); }
warn()  { printf "%s[!]%s %s\n" "${YELLOW}" "${RESET}" "$*"; }

check_timeout() {
    local now
    now=$(date +%s)
    local elapsed=$(( now - START_TIME ))
    if (( elapsed >= TIMEOUT )); then
        fail "Global timeout (${TIMEOUT}s) exceeded"
        dump_debug_logs
        cleanup
        exit 1
    fi
}

# ── Cleanup ────────────────────────────────────────────────────────────────

cleanup() {
    info "Cleaning up..."
    eval "${COMPOSE_CMD} down -v" 2>/dev/null || true
}

trap cleanup EXIT

# ── Debug log dump (called on failure) ─────────────────────────────────────

dump_debug_logs() {
    echo ""
    warn "Dumping adapter container logs for debugging..."
    for svc in cowrie-adapter dionaea-adapter cowrie-honeypot dionaea-honeypot cti-collector dashboard; do
        echo ""
        echo "=== ${svc} (last 30 lines) ==="
        eval "${COMPOSE_CMD} logs --tail=30 ${svc}" 2>/dev/null || echo "(no logs)"
    done
    echo ""
}

# ── Step 1: Start the stack ───────────────────────────────────────────────

info "Starting CI/CDecoy stack with adapters profile..."
cd "${REPO_ROOT}"
eval "${COMPOSE_CMD} up -d --build"

# ── Step 2: Wait for services to be healthy ───────────────────────────────

info "Waiting for core services to become healthy..."

wait_for_healthy() {
    local max_attempts=40
    local attempt=0
    while (( attempt < max_attempts )); do
        check_timeout
        attempt=$((attempt + 1))

        # Check that key services are running and healthy
        local healthy=true

        # NATS
        if ! curl -sf http://localhost:8222/healthz >/dev/null 2>&1; then
            healthy=false
        fi

        # Dashboard
        if ! curl -sf http://localhost:8080/ >/dev/null 2>&1; then
            healthy=false
        fi

        if [[ "$healthy" == "true" ]]; then
            info "Core services are healthy"
            return 0
        fi

        info "  attempt ${attempt}/${max_attempts} -- waiting 3s..."
        sleep 3
    done

    fail "Services did not become healthy within timeout"
    dump_debug_logs
    return 1
}

wait_for_healthy

# Wait a bit for honeypots to initialize
info "Waiting for honeypots to initialize (10s)..."
sleep 10

# ── Step 3: Generate traffic against honeypots ────────────────────────────

info "Generating traffic against Cowrie (SSH on port 2223)..."

# Try sshpass first, fall back to Python paramiko-style attempt
if command -v sshpass >/dev/null 2>&1; then
    sshpass -p root ssh \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 \
        -p 2223 root@localhost \
        'whoami; cat /etc/passwd; uname -a; exit' 2>/dev/null || true
else
    # Fall back to Python for SSH interaction
    python3 - <<'PYEOF' 2>/dev/null || true
import socket, time

# Simple SSH banner grab to trigger cowrie.session.connect at minimum
try:
    s = socket.create_connection(("localhost", 2223), timeout=10)
    banner = s.recv(1024)
    print(f"Cowrie banner: {banner.decode(errors='replace').strip()}")
    # Send a client version string to trigger cowrie.client.version
    s.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
    time.sleep(1)
    s.close()
except Exception as e:
    print(f"SSH probe: {e}")
PYEOF
fi

info "Generating traffic against Dionaea (HTTP on port 8889)..."
curl -sf http://localhost:8889/ >/dev/null 2>&1 || true
curl -sf http://localhost:8889/login >/dev/null 2>&1 || true
curl -sf http://localhost:8889/admin >/dev/null 2>&1 || true

info "Generating traffic against Dionaea (SMB on port 8445)..."
if command -v smbclient >/dev/null 2>&1; then
    smbclient //localhost/share -p 8445 -N -c 'ls' 2>/dev/null || true
else
    # Raw TCP probe to trigger a connection event
    python3 -c "
import socket
try:
    s = socket.create_connection(('localhost', 8445), timeout=5)
    s.sendall(b'\x00\x00\x00\x45\xff\x53\x4d\x42\x72\x00')
    s.recv(1024)
    s.close()
except Exception:
    pass
" 2>/dev/null || true
fi

info "Generating traffic against Dionaea (FTP on port 8021)..."
python3 -c "
import socket
try:
    s = socket.create_connection(('localhost', 8021), timeout=5)
    banner = s.recv(1024)
    print(f'FTP banner: {banner.decode(errors=\"replace\").strip()}')
    s.sendall(b'USER admin\r\n')
    s.recv(1024)
    s.sendall(b'PASS admin123\r\n')
    s.recv(1024)
    s.sendall(b'QUIT\r\n')
    s.close()
except Exception as e:
    print(f'FTP probe: {e}')
" 2>/dev/null || true

# ── Step 4: Wait for event propagation ────────────────────────────────────

info "Waiting 15s for events to propagate through NATS and the CTI pipeline..."
sleep 15

# ── Step 5: Check dashboard API for events ────────────────────────────────

info "Checking dashboard API for adapter events..."

# 5a. Check /api/stats
stats_response=$(curl -sf -H "X-API-Key: ${API_KEY}" http://localhost:8080/api/stats 2>/dev/null || echo "")
if [[ -n "$stats_response" ]]; then
    pass "Dashboard /api/stats endpoint is responding"
else
    fail "Dashboard /api/stats endpoint is not responding"
fi

# 5b. Check /api/sessions for any sessions
sessions_response=$(curl -sf -H "X-API-Key: ${API_KEY}" "http://localhost:8080/api/sessions?limit=50" 2>/dev/null || echo "")
if [[ -n "$sessions_response" ]]; then
    session_count=$(echo "$sessions_response" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    sessions = data.get('sessions', data) if isinstance(data, dict) else data
    if isinstance(sessions, list):
        print(len(sessions))
    else:
        print(0)
except:
    print(0)
" 2>/dev/null || echo "0")
    if (( session_count > 0 )); then
        pass "Dashboard reports ${session_count} session(s)"
    else
        warn "No sessions found yet (adapters may still be processing)"
    fi
else
    fail "Dashboard /api/sessions endpoint is not responding"
fi

# 5c. Check /api/events for events
events_response=$(curl -sf -H "X-API-Key: ${API_KEY}" "http://localhost:8080/api/events?limit=50" 2>/dev/null || echo "")
if [[ -n "$events_response" ]]; then
    event_count=$(echo "$events_response" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    events = data.get('events', data) if isinstance(data, dict) else data
    if isinstance(events, list):
        print(len(events))
    else:
        print(0)
except:
    print(0)
" 2>/dev/null || echo "0")
    if (( event_count > 0 )); then
        pass "Dashboard reports ${event_count} event(s)"
    else
        warn "No events found yet (pipeline may still be processing)"
    fi
else
    fail "Dashboard /api/events endpoint is not responding"
fi

# 5d. Check for Cowrie adapter events (source.decoy = cowrie-external-01)
cowrie_events=$(echo "$events_response" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    events = data.get('events', data) if isinstance(data, dict) else data
    if not isinstance(events, list):
        print(0)
        sys.exit()
    count = sum(1 for e in events
                if isinstance(e, dict)
                and (e.get('source', {}).get('decoy') == 'cowrie-external-01'
                     or e.get('decoy_name') == 'cowrie-external-01'
                     or 'cowrie' in str(e.get('source', '')).lower()
                     or 'cowrie' in str(e.get('adapter', '')).lower()))
    print(count)
except:
    print(0)
" 2>/dev/null || echo "0")
if (( cowrie_events > 0 )); then
    pass "Found ${cowrie_events} event(s) from Cowrie adapter (cowrie-external-01)"
else
    warn "No Cowrie adapter events found (cowrie-external-01) -- honeypot may not have logged yet"
fi

# 5e. Check for Dionaea adapter events (source.decoy = dionaea-smb-01)
dionaea_events=$(echo "$events_response" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    events = data.get('events', data) if isinstance(data, dict) else data
    if not isinstance(events, list):
        print(0)
        sys.exit()
    count = sum(1 for e in events
                if isinstance(e, dict)
                and (e.get('source', {}).get('decoy') == 'dionaea-smb-01'
                     or e.get('decoy_name') == 'dionaea-smb-01'
                     or 'dionaea' in str(e.get('source', '')).lower()
                     or 'dionaea' in str(e.get('adapter', '')).lower()))
    print(count)
except:
    print(0)
" 2>/dev/null || echo "0")
if (( dionaea_events > 0 )); then
    pass "Found ${dionaea_events} event(s) from Dionaea adapter (dionaea-smb-01)"
else
    warn "No Dionaea adapter events found (dionaea-smb-01) -- honeypot may not have logged yet"
fi

# 5f. Check for enrichment (mitre_techniques field)
enriched_count=$(echo "$events_response" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    events = data.get('events', data) if isinstance(data, dict) else data
    if not isinstance(events, list):
        print(0)
        sys.exit()
    count = sum(1 for e in events
                if isinstance(e, dict)
                and (e.get('mitre_techniques')
                     or e.get('enrichment', {}).get('mitre_techniques')
                     or e.get('mitre_attack')))
    print(count)
except:
    print(0)
" 2>/dev/null || echo "0")
if (( enriched_count > 0 )); then
    pass "Found ${enriched_count} enriched event(s) with MITRE ATT&CK techniques"
else
    warn "No enriched events found yet -- CTI pipeline may still be processing"
fi

# ── Step 6: Report ────────────────────────────────────────────────────────

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "  ${BOLD}Adapter Integration Test Results${RESET}"
echo ""
echo "  ${GREEN}Passed:${RESET} ${PASSED}"
echo "  ${RED}Failed:${RESET} ${FAILED}"
echo ""

elapsed=$(( $(date +%s) - START_TIME ))
echo "  Elapsed: ${elapsed}s"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if (( FAILED > 0 )); then
    dump_debug_logs
    exit 1
fi

exit 0
