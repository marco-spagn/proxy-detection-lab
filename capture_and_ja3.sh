#!/usr/bin/env bash
#
# capture_and_ja3.sh — capture your OWN TLS ClientHellos to a pcap, then compute
# JA3 locally. Removes the classic "I filtered tls.handshake.type==1 and saw
# nothing" mistake by making the capture and the traffic overlap automatically,
# capturing on the REAL interface, and filtering to the target host only.
#
# Usage:  sudo ./capture_and_ja3.sh
#         sudo ./capture_and_ja3.sh tls.peet.ws en1
#
# Requires: tcpdump (root), curl. Optional: python3+requests, pyja3, tshark.
# Passes `bash -n`.
set -u

HOST="${1:-tls.peet.ws}"
IFACE="${2:-}"
OUT="${OUT:-$HOME/Desktop/proxy-detection-lab/handshake.pcap}"

if [ "$(id -u)" -ne 0 ]; then
    echo "tcpdump needs root — re-run:  sudo $0 $*"
    exit 1
fi

# Pick the default interface if not given (macOS `route get`).
if [ -z "$IFACE" ]; then
    IFACE=$(route get "$HOST" 2>/dev/null | awk '/interface:/{print $2}')
    IFACE="${IFACE:-en0}"
fi

# Resolve to an IP so the capture filter is exact (peet.ws is IPv4-only).
IP=$(dig +short "$HOST" A | head -1)
if [ -z "$IP" ]; then
    echo "could not resolve $HOST"; exit 1
fi

echo "target : $HOST ($IP)"
echo "iface  : $IFACE"
echo "pcap   : $OUT"
echo

# 1) start capture in the background, filtered to the target host on port 443.
rm -f "$OUT"
tcpdump -i "$IFACE" -w "$OUT" "host $IP and tcp port 443" &
TCPDUMP_PID=$!
sleep 1                      # let tcpdump attach BEFORE we make traffic

# 2) generate fresh handshakes with two different clients (same IP).
echo "[*] system curl ..."
curl -s --max-time 20 "https://$HOST/api/all" >/dev/null && echo "    ok" || echo "    failed"

if command -v python3 >/dev/null 2>&1; then
    echo "[*] python3 + requests ..."
    python3 - "$HOST" <<'PY'
import sys
try:
    import requests
    requests.get(f"https://{sys.argv[1]}/api/all", timeout=20)
    print("    ok")
except ImportError:
    print("    requests not installed — skipping")
except Exception as e:
    print(f"    failed ({e.__class__.__name__})")
PY
fi

# 3) stop the capture.
sleep 1
kill "$TCPDUMP_PID" 2>/dev/null
wait "$TCPDUMP_PID" 2>/dev/null

# make the pcap readable without sudo afterwards
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER" "$OUT" 2>/dev/null

echo
COUNT=$(tcpdump -r "$OUT" 2>/dev/null | wc -l | tr -d ' ')
echo "captured $COUNT packets to $OUT"
CH=$(tcpdump -r "$OUT" 2>/dev/null | wc -l)
echo

# 4) explain the fingerprints.
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$HERE/ja3_explain.py" ] && { command -v tshark >/dev/null 2>&1 || \
     [ -x /Applications/Wireshark.app/Contents/MacOS/tshark ]; }; then
    # Richest output: cleartext JA3 + which fields differ + GREASE flag.
    python3 "$HERE/ja3_explain.py" "$OUT"
elif python3 -c "import ja3" 2>/dev/null; then
    echo "=== JA3 (pyja3) — expect DIFFERENT hashes per client, same IP ==="
    python3 -m ja3 "$OUT"
else
    echo "For the JA3 breakdown install either Wireshark (for ja3_explain.py):"
    echo "    brew install --cask wireshark   &&   python3 ja3_explain.py $OUT"
    echo "or pyja3:"
    echo "    python3 -m pip install --user pyja3   &&   python3 -m ja3 $OUT"
fi

echo
echo "Open in Wireshark and filter:  tls.handshake.type == 1"
echo "  open -a Wireshark $OUT"
