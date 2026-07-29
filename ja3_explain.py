#!/usr/bin/env python3
"""
ja3_explain.py — show *why* two TLS clients get different JA3 hashes.

Reads a pcap of TLS ClientHellos (see capture_and_ja3.sh), and for each one
prints the cleartext JA3 string, its MD5 digest, whether GREASE is present,
and the SNI. Then it diffs the clients so you can see exactly which field
diverged. This is the text-mode companion to reading the ClientHello by hand
in Wireshark.

It shells out to `tshark` (installed with Wireshark) to parse the packets, so
it handles pcap/pcapng, IPv4/IPv6 with no extra Python deps.

JA3 recap (https://github.com/salesforce/ja3): the fingerprint is the MD5 of
    SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
with GREASE values removed. GREASE (RFC 8701) values are reported SEPARATELY
here, because their *presence* is itself the "is this a real browser?" tell.

Usage:
    python3 ja3_explain.py [pcap] [label1 label2 ...]
    python3 ja3_explain.py ~/Desktop/proxy-detection-lab/handshake.pcap curl python
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys

# GREASE reserved values (RFC 8701): 0x0a0a, 0x1a1a, ... 0xfafa.
GREASE = {(i << 8) | i for i in range(0x0a, 0x100, 0x10)}  # 0x0a0a,0x1a1a,...

FIELDS = [
    "frame.number",
    "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport",
    "tls.handshake.version",
    "tls.handshake.ciphersuite",
    "tls.handshake.extension.type",
    "tls.handshake.extensions_supported_group",
    "tls.handshake.extensions_ec_point_format",
    "tls.handshake.extensions_server_name",
]


def find_tshark() -> str | None:
    t = shutil.which("tshark")
    if t:
        return t
    mac = "/Applications/Wireshark.app/Contents/MacOS/tshark"
    return mac if os.path.exists(mac) else None


def to_ints(raw: str) -> list[int]:
    """Parse a comma-joined list of numbers (decimal or 0x-hex) from tshark."""
    out = []
    for tok in (raw or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            out.append(int(tok, 0) if tok.lower().startswith("0x") else int(tok))
        except ValueError:
            pass
    return out


def strip_grease(vals: list[int]) -> list[int]:
    return [v for v in vals if v not in GREASE]


def ja3_of(version: int, ciphers: list[int], exts: list[int],
           groups: list[int], formats: list[int]) -> tuple[str, str]:
    """Return (ja3_string, md5_hex) per the JA3 spec (GREASE removed)."""
    parts = [
        str(version),
        "-".join(str(c) for c in strip_grease(ciphers)),
        "-".join(str(e) for e in strip_grease(exts)),
        "-".join(str(g) for g in strip_grease(groups)),
        "-".join(str(f) for f in formats),
    ]
    s = ",".join(parts)
    return s, hashlib.md5(s.encode()).hexdigest()


def run_tshark(tshark: str, pcap: str) -> list[dict]:
    cmd = [tshark, "-r", pcap, "-Y", "tls.handshake.type == 1", "-T", "fields"]
    for f in FIELDS:
        cmd += ["-e", f]
    cmd += ["-E", "occurrence=a", "-E", "aggregator=,", "-E", "separator=\t"]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        cols += [""] * (len(FIELDS) - len(cols))
        rows.append(dict(zip(FIELDS, cols)))
    return rows


def main(argv: list[str]) -> int:
    tshark = find_tshark()
    if not tshark:
        print("tshark not found. Install Wireshark:  brew install --cask wireshark")
        return 1

    args = argv[1:]
    default_pcap = os.path.expanduser("~/Desktop/proxy-detection-lab/handshake.pcap")
    pcap = default_pcap
    labels: list[str] = []
    if args and (args[0].endswith((".pcap", ".pcapng")) or os.path.exists(args[0])):
        pcap = args[0]
        labels = args[1:]
    else:
        labels = args

    if not os.path.exists(pcap):
        print(f"pcap not found: {pcap}")
        print("Generate one first:  sudo ./capture_and_ja3.sh")
        return 1

    rows = run_tshark(tshark, pcap)
    if not rows:
        print(f"No TLS ClientHello found in {pcap}.")
        print("The capture didn't contain a fresh handshake — see the README")
        print("troubleshooting note, or just run:  sudo ./capture_and_ja3.sh")
        return 1

    default_labels = ["curl", "python-requests", "client-3", "client-4"]
    results = []
    for i, r in enumerate(rows):
        label = labels[i] if i < len(labels) else (
            default_labels[i] if i < len(default_labels) else f"client-{i+1}")
        version = (to_ints(r["tls.handshake.version"]) or [0])[0]
        ciphers = to_ints(r["tls.handshake.ciphersuite"])
        exts = to_ints(r["tls.handshake.extension.type"])
        groups = to_ints(r["tls.handshake.extensions_supported_group"])
        formats = to_ints(r["tls.handshake.extensions_ec_point_format"])
        grease_found = sorted(set(ciphers + exts + groups) & GREASE)
        s, digest = ja3_of(version, ciphers, exts, groups, formats)
        src = r["ip.src"] or r["ipv6.src"]
        dst = r["ip.dst"] or r["ipv6.dst"]
        results.append({
            "label": label, "src": src, "dst": dst,
            "srcport": r["tcp.srcport"], "sni": r["tls.handshake.extensions_server_name"],
            "n_ciphers": len(strip_grease(ciphers)), "n_exts": len(strip_grease(exts)),
            "grease": grease_found, "ja3": s, "digest": digest,
        })

    for r in results:
        print("=" * 72)
        print(f"CLIENT: {r['label']}")
        print(f"  {r['src']}:{r['srcport']}  ->  {r['dst']}   SNI={r['sni'] or '?'}")
        print(f"  cipher suites (GREASE-stripped): {r['n_ciphers']}   "
              f"extensions: {r['n_exts']}")
        if r["grease"]:
            hexvals = ", ".join(f"0x{v:04x}" for v in r["grease"])
            print(f"  GREASE: PRESENT ({hexvals})  -> browser-like")
        else:
            print(f"  GREASE: absent               -> tool/script-like (curl, requests, ...)")
        print(f"  JA3 : {r['ja3']}")
        print(f"  MD5 : {r['digest']}")
        print()

    # --- comparison ---
    print("=" * 72)
    print("COMPARISON")
    digests = {r["digest"] for r in results}
    if len(results) >= 2:
        same_ip = len({r["src"] for r in results}) == 1
        print(f"  same source IP : {'YES' if same_ip else 'no'} "
              f"({', '.join(sorted({r['src'] for r in results}))})")
        print(f"  JA3 digests    : {'ALL DIFFERENT' if len(digests) == len(results) else 'some match'}")
        if len(digests) > 1 and same_ip:
            print("  => Same IP, DIFFERENT fingerprints. The IP tells you nothing here;")
            print("     the TLS ClientHello identifies the *client software*. That is the")
            print("     second detection dimension the lab is about.")
        # which field diverged, using the first two clients
        a, b = results[0], results[1]
        fa, fb = a["ja3"].split(","), b["ja3"].split(",")
        names = ["SSLVersion", "Ciphers", "Extensions", "EllipticCurves", "ECPointFormats"]
        diffs = [names[i] for i in range(5) if fa[i] != fb[i]]
        print(f"  fields differing between '{a['label']}' and '{b['label']}': "
              f"{', '.join(diffs) if diffs else 'none'}")
    else:
        print("  only one ClientHello captured — run more clients to compare.")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
