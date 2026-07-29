#!/usr/bin/env bash
#
# fingerprint_compare.sh — show that the SAME source IP produces DIFFERENT TLS
# fingerprints depending on which client speaks TLS.
#
# It queries a public TLS-echo service (tls.peet.ws) with several clients and
# extracts each client's JA3 / JA4 hash. Residential-proxy / anti-bot vendors
# lean heavily on this: your exit IP may look "residential", but if your TLS
# fingerprint screams "python-requests" or "Go-http-client" you are still
# trivially flagged. curl-impersonate exists precisely to mimic a real browser
# ClientHello.
#
# Clients tried (each optional — skipped cleanly if absent):
#   * system curl            -> its own JA3/JA4
#   * python3 + requests     -> the OpenSSL/urllib3 fingerprint
#   * curl-impersonate       -> a Chrome/Firefox-shaped fingerprint
#
# Requires: bash, curl. Optional: python3 (+requests), a curl-impersonate binary
# such as curl_chrome116 / curl-impersonate-chrome on your PATH.
#
# Passes `bash -n`.

set -u

ENDPOINT="https://tls.peet.ws/api/all"

# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------

have() { command -v "$1" >/dev/null 2>&1; }

# Extract "ja3_hash" and "ja4" from a JSON blob without needing jq.
# Uses python3 if available for robust parsing, else a grep/sed fallback.
extract_fp() {
    local json="$1"
    if have python3; then
        printf '%s' "$json" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("JA3=? JA4=?"); sys.exit(0)
tls = d.get("tls", d)
ja3  = tls.get("ja3_hash") or tls.get("ja3") or "?"
ja4  = tls.get("ja4")      or "?"
ua   = d.get("http_version","")
print(f"JA3={ja3} JA4={ja4}")
'
    else
        local ja3 ja4
        ja3=$(printf '%s' "$json" | grep -o '"ja3_hash":"[^"]*"' | head -1 | sed 's/.*:"//;s/"//')
        ja4=$(printf '%s' "$json" | grep -o '"ja4":"[^"]*"'      | head -1 | sed 's/.*:"//;s/"//')
        printf 'JA3=%s JA4=%s\n' "${ja3:-?}" "${ja4:-?}"
    fi
}

banner() {
    printf '\n=== %s ===\n' "$1"
}

# ----------------------------------------------------------------------------
# 1) system curl
# ----------------------------------------------------------------------------
probe_system_curl() {
    banner "system curl ($(curl --version 2>/dev/null | head -1))"
    if ! have curl; then
        echo "curl not found — skipping."
        return
    fi
    local out
    out=$(curl -s --max-time 20 "$ENDPOINT" 2>/dev/null)
    if [ -z "$out" ]; then
        echo "no response (offline?) — skipping."
        return
    fi
    extract_fp "$out"
}

# ----------------------------------------------------------------------------
# 2) python-requests
# ----------------------------------------------------------------------------
probe_python_requests() {
    banner "python3 + requests"
    if ! have python3; then
        echo "python3 not found — skipping."
        return
    fi
    python3 - "$ENDPOINT" <<'PY'
import sys
url = sys.argv[1]
try:
    import requests
except ImportError:
    print("requests not installed (pip install requests) — skipping.")
    sys.exit(0)
try:
    r = requests.get(url, timeout=20)
    d = r.json()
    tls = d.get("tls", d)
    print(f"JA3={tls.get('ja3_hash','?')} JA4={tls.get('ja4','?')}")
except Exception as e:
    print(f"request failed ({e.__class__.__name__}) — skipping.")
PY
}

# ----------------------------------------------------------------------------
# 3) curl-impersonate (mimics a real browser ClientHello)
# ----------------------------------------------------------------------------
probe_curl_impersonate() {
    banner "curl-impersonate"
    local bin=""
    for cand in curl-impersonate-chrome curl_chrome116 curl_chrome110 \
                curl_chrome104 curl-impersonate curl_ff117 curl_ff109; do
        if have "$cand"; then
            bin="$cand"
            break
        fi
    done
    if [ -z "$bin" ]; then
        echo "curl-impersonate not installed — skipping."
        echo "  (see https://github.com/lwthiker/curl-impersonate)"
        return
    fi
    echo "using: $bin"
    local out
    out=$("$bin" -s --max-time 20 "$ENDPOINT" 2>/dev/null)
    if [ -z "$out" ]; then
        echo "no response (offline?) — skipping."
        return
    fi
    extract_fp "$out"
}

# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
main() {
    echo "TLS fingerprint comparison against: $ENDPOINT"
    echo "Same machine, same source IP — watch the JA3/JA4 hashes diverge."

    probe_system_curl
    probe_python_requests
    probe_curl_impersonate

    cat <<'EOF'

--- What to look for ---
* Each client should print a DIFFERENT JA3 hash even though the source IP,
  network and TLS version are identical. That difference is the fingerprint.
* python-requests / stock curl produce well-known, easily-blocklisted JA3/JA4
  values. Anti-bot systems keep databases of these.
* curl-impersonate should match a real Chrome/Firefox JA3 — that is the whole
  point of it, and why "residential IP + browser-shaped TLS" is the combo that
  actually evades naive detection.
* JA4 (the newer scheme) also encodes ALPN and extension ordering, so it is
  more robust than JA3 to trivial cipher reshuffling.

Takeaway for detection: never trust the IP alone. Correlate IP reputation
(see ip_classifier.py) WITH the TLS fingerprint. A "residential" IP presenting
a datacenter tool's JA3 is a strong proxy signal.
EOF
}

main "$@"
