#!/usr/bin/env python3
"""
ip_classifier.py — classify IPs as DATACENTER vs RESIDENTIAL/ISP.

Part of the "proxy-detection-lab". Given one or more IPv4/IPv6 addresses it
resolves the owning ASN + organisation name and applies a transparent keyword
heuristic to guess whether the address belongs to a hosting / datacenter
network (a classic residential-proxy exit is *not* supposed to look like this)
or to a consumer ISP / residential range.

Resolution sources, tried in order until one answers:
  1. Team Cymru IP-to-ASN over DNS TXT (via `dig`, falling back to `nslookup`)
  2. BGPView HTTPS JSON API           (https://api.bgpview.io/ip/<ip>)
  3. RDAP                             (https://rdap.org/ip/<ip>)

Design note: the *pure parsers* (parse_cymru_*, parse_bgpview_json,
parse_rdap_json, classify) never touch the network, so they can be unit-tested
offline. The *fetchers* wrap them with dig/HTTPS calls. `--selftest` exercises
the parsers + classifier against canned payloads with zero network access.

Stdlib only. `certifi` is used automatically if present (fixes the classic
macOS CERTIFICATE_VERIFY_FAILED), otherwise the system trust store is used.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

# --------------------------------------------------------------------------- #
# Keyword heuristics
# --------------------------------------------------------------------------- #
# These lists are intentionally transparent and easy to audit/extend. Order
# does not matter; matching is substring-based on a lower-cased org+asn string.

DATACENTER_HINTS = [
    "amazon", "aws", "google", "gcp", "microsoft", "azure", "oracle cloud",
    "ovh", "hetzner", "digitalocean", "digital ocean", "linode", "vultr",
    "leaseweb", "m247", "cloudflare", "akamai", "fastly", "choopa",
    "contabo", "scaleway", "online s.a.s", "gcore", "g-core", "cogent",
    "hosting", "hosted", "cloud", "server", "vps", "dedicated", "colo",
    "colocation", "datacenter", "data center", "data-center", "hostroyale",
    "quadranet", "psychz", "constant", "packet", "equinix", "digital realty",
    "tencent", "alibaba", "aliyun", "flokinet", "servers", "netcup",
    "hostwinds", "ionos", "1&1", "kamatera", "upcloud", "vpsville",
]

ISP_HINTS = [
    "comcast", "xfinity", "verizon", "at&t", "att ", "spectrum", "charter",
    "cox", "centurylink", "lumen", "frontier", "vodafone", "telecom",
    "telefonica", "movistar", "deutsche telekom", "t-mobile", "orange",
    "telstra", "bt group", "british telecom", "sky broadband", "virgin media",
    "fastweb", "wind", "windtre", "tim ", "telecom italia", "iliad", "vodafone italia",
    "kpn", "ziggo", "proximus", "swisscom", "telia", "telenor", "jio",
    "airtel", "bharti", "sfr", "free sas", "bouygues", "rogers", "bell canada",
    "shaw", "telus", "broadband", "cable", "dsl", "adsl", "fiber", "fibre",
    "ftth", "wireless", "cellular", "mobile", "residential", "communications",
    "internet services", "isp", "net s.p.a", "telecomunicazioni",
]


def classify(org: str, asn: str | None = None) -> tuple[str, str]:
    """Pure classifier. Returns (verdict, reason).

    verdict is one of: "DATACENTER", "RESIDENTIAL/ISP", "UNKNOWN".
    The reason names the keyword that triggered the match so a human can audit
    the call. ISP hints are checked first only to resolve the rare overlap
    (e.g. an ISP that also says "communications"); a clear datacenter keyword
    still wins if no ISP keyword is present.
    """
    haystack = f"{org or ''} {asn or ''}".lower()
    if not haystack.strip():
        return ("UNKNOWN", "no org/asn information")

    dc_hit = next((k for k in DATACENTER_HINTS if k in haystack), None)
    isp_hit = next((k for k in ISP_HINTS if k in haystack), None)

    # A hosting-specific keyword is a strong signal; prefer it when both match,
    # because ISPs rarely say "hosting/vps/datacenter" but hosters often carry
    # generic words like "communications".
    strong_dc = {"hosting", "vps", "datacenter", "data center", "colo",
                 "colocation", "dedicated", "cloud", "server", "servers"}
    if dc_hit and isp_hit:
        if dc_hit in strong_dc:
            return ("DATACENTER", f"datacenter keyword '{dc_hit}' (over ISP '{isp_hit}')")
        return ("RESIDENTIAL/ISP", f"ISP keyword '{isp_hit}' (over datacenter '{dc_hit}')")
    if dc_hit:
        return ("DATACENTER", f"datacenter keyword '{dc_hit}'")
    if isp_hit:
        return ("RESIDENTIAL/ISP", f"ISP keyword '{isp_hit}'")
    return ("UNKNOWN", f"no keyword matched in '{org}'")


# --------------------------------------------------------------------------- #
# Pure parsers  (no network)
# --------------------------------------------------------------------------- #

def reverse_ipv4_for_cymru(ip: str) -> str:
    """1.2.3.4 -> 4.3.2.1.origin.asn.cymru.com"""
    octets = ipaddress.IPv4Address(ip).exploded.split(".")
    return ".".join(reversed(octets)) + ".origin.asn.cymru.com"


def reverse_ipv6_for_cymru(ip: str) -> str:
    """IPv6 -> reversed-nibble.origin6.asn.cymru.com"""
    exploded = ipaddress.IPv6Address(ip).exploded  # 32 hex chars w/ colons
    nibbles = exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def cymru_name_query(asn: str) -> str:
    """ASN string/number -> AS<n>.asn.cymru.com"""
    n = str(asn).upper().replace("AS", "").strip()
    return f"AS{n}.asn.cymru.com"


def parse_cymru_origin_txt(txt: str) -> dict | None:
    """Parse a Team Cymru origin TXT record.

    The DNS TXT form (quotes stripped by caller) is:
        "AS | BGP-Prefix | CC | Registry | Allocated"
    e.g. "15169 | 8.8.8.0/24 | US | arin | 1992-12-01".
    A record may list several origin ASNs in the first field ("174 3356").
    Returns {"asn": "...", "prefix": "...", "cc": "...", "registry": "..."}.
    """
    txt = txt.strip().strip('"').strip()
    if not txt:
        return None
    parts = [p.strip() for p in txt.split("|")]
    if len(parts) < 2:
        return None
    asn = parts[0].split()[0] if parts[0] else ""
    if not asn.isdigit():
        return None
    out = {"asn": asn}
    if len(parts) >= 2:
        out["prefix"] = parts[1]
    if len(parts) >= 3:
        out["cc"] = parts[2]
    if len(parts) >= 4:
        out["registry"] = parts[3]
    return out


def parse_cymru_name_txt(txt: str) -> str | None:
    """Parse a Team Cymru AS-name TXT record.

    Example:
        "23028 | US | arin | 1998-09-25 | TEAM-CYMRU, US"
    Returns the org name (last field), or None.
    """
    txt = txt.strip().strip('"').strip()
    if not txt:
        return None
    parts = [p.strip() for p in txt.split("|")]
    if len(parts) < 5:
        # Some responses only have the name after the ASN; be lenient.
        return parts[-1] if len(parts) >= 2 and parts[-1] else None
    return parts[4] or None


def parse_bgpview_json(payload: str | dict) -> dict | None:
    """Parse a BGPView /ip/<ip> JSON response.

    Returns {"asn": "...", "org": "..."} using the first prefix's ASN, or None.
    """
    data = payload if isinstance(payload, dict) else json.loads(payload)
    if data.get("status") != "ok":
        # BGPView still often includes data; only bail if there is nothing.
        if "data" not in data:
            return None
    d = data.get("data") or {}
    prefixes = d.get("prefixes") or []
    if prefixes:
        asn = prefixes[0].get("asn") or {}
        name = asn.get("name") or asn.get("description") or ""
        num = asn.get("asn")
        if num is not None:
            return {"asn": str(num), "org": name}
    # Fallback: some payloads expose rir_allocation / no prefixes.
    rir = d.get("rir_allocation") or {}
    if rir.get("rir_name"):
        return {"asn": None, "org": rir.get("rir_name")}
    return None


def _vcard_org(vcard: list) -> str | None:
    """Extract an 'org' or 'fn' value from an RDAP jCard (vcardArray)."""
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    fn = None
    for entry in vcard[1]:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        key = entry[0]
        val = entry[3]
        if key == "org" and val:
            return val if isinstance(val, str) else " ".join(map(str, val))
        if key == "fn" and val and fn is None:
            fn = val if isinstance(val, str) else " ".join(map(str, val))
    return fn


def parse_rdap_json(payload: str | dict) -> dict | None:
    """Parse an RDAP /ip/<ip> JSON response.

    Skips entities whose role is 'abuse' (they yield useless "Abuse-C" names)
    and prefers a registrant/administrative/technical org name. Falls back to
    the top-level network "name". Returns {"asn": ..., "org": ...} or None.
    """
    data = payload if isinstance(payload, dict) else json.loads(payload)

    # ASN, if present (RDAP for IP networks does not always include it).
    asn = None
    for key in ("arin_originas0_originautnums", "originAutnums"):
        v = data.get(key)
        if isinstance(v, list) and v:
            asn = str(v[0])
            break

    preferred_roles = ("registrant", "administrative", "technical")

    def scan(entities) -> str | None:
        # First pass: preferred, non-abuse roles.
        for want in preferred_roles:
            for ent in entities or []:
                roles = [r.lower() for r in ent.get("roles", [])]
                if "abuse" in roles:
                    continue
                if want in roles:
                    name = _vcard_org(ent.get("vcardArray"))
                    if name:
                        return name
        # Second pass: any non-abuse entity with a usable name.
        for ent in entities or []:
            roles = [r.lower() for r in ent.get("roles", [])]
            if "abuse" in roles:
                continue
            name = _vcard_org(ent.get("vcardArray"))
            if name:
                return name
        # Recurse into nested entities.
        for ent in entities or []:
            nested = scan(ent.get("entities"))
            if nested:
                return nested
        return None

    org = scan(data.get("entities"))
    if not org:
        org = data.get("name")  # top-level network name, last resort
    if not org:
        return None
    return {"asn": asn, "org": org}


# --------------------------------------------------------------------------- #
# SSL context
# --------------------------------------------------------------------------- #

def build_ssl_context() -> ssl.SSLContext:
    """Build an SSL context, using certifi's CA bundle if available.

    On macOS the system Python often cannot verify certs against the system
    keychain, producing CERTIFICATE_VERIFY_FAILED. certifi fixes that.
    """
    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


# --------------------------------------------------------------------------- #
# Network fetchers  (wrap the pure parsers)
# --------------------------------------------------------------------------- #

def _dig_txt(name: str, timeout: int = 5) -> list[str]:
    """Return TXT records for `name` using dig, falling back to nslookup."""
    records: list[str] = []
    try:
        out = subprocess.run(
            ["dig", "+short", "+time=3", "+tries=1", "TXT", name],
            capture_output=True, text=True, timeout=timeout,
        ).stdout
        for line in out.splitlines():
            line = line.strip()
            if line:
                records.append(line.strip('"'))
        if records:
            return records
    except (OSError, subprocess.SubprocessError):
        pass
    # Fallback: nslookup
    try:
        out = subprocess.run(
            ["nslookup", "-type=TXT", name],
            capture_output=True, text=True, timeout=timeout,
        ).stdout
        for line in out.splitlines():
            if "text =" in line or "\ttext =" in line:
                val = line.split("text =", 1)[1].strip()
                records.append(val.strip().strip('"'))
    except (OSError, subprocess.SubprocessError):
        pass
    return records


def fetch_cymru(ip: str) -> dict | None:
    """Resolve ASN + org via Team Cymru DNS. Returns dict or None."""
    ipobj = ipaddress.ip_address(ip)
    query = (reverse_ipv6_for_cymru(ip) if ipobj.version == 6
             else reverse_ipv4_for_cymru(ip))
    txts = _dig_txt(query)
    origin = None
    for t in txts:
        origin = parse_cymru_origin_txt(t)
        if origin:
            break
    if not origin:
        return None
    org = None
    name_txts = _dig_txt(cymru_name_query(origin["asn"]))
    for t in name_txts:
        org = parse_cymru_name_txt(t)
        if org:
            break
    return {"asn": origin["asn"], "org": org or "", "source": "cymru"}


def _https_json(url: str, timeout: int = 8) -> dict | None:
    ctx = build_ssl_context()
    req = urllib.request.Request(
        url, headers={"User-Agent": "proxy-detection-lab/1.0", "Accept": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def fetch_bgpview(ip: str, retries: int = 2) -> dict | None:
    url = f"https://api.bgpview.io/ip/{ip}"
    last_exc = None
    for _ in range(retries + 1):
        try:
            data = _https_json(url)
            parsed = parse_bgpview_json(data)
            if parsed:
                parsed["source"] = "bgpview"
                return parsed
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_exc = exc
    if last_exc:
        return None
    return None


def fetch_rdap(ip: str) -> dict | None:
    url = f"https://rdap.org/ip/{ip}"
    try:
        data = _https_json(url)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    parsed = parse_rdap_json(data)
    if parsed:
        parsed["source"] = "rdap"
    return parsed


def resolve(ip: str) -> dict:
    """Resolve an IP through all sources in order. Always returns a dict."""
    for fetcher in (fetch_cymru, fetch_bgpview, fetch_rdap):
        try:
            result = fetcher(ip)
        except Exception:
            result = None
        if result and (result.get("org") or result.get("asn")):
            return result
    return {"asn": None, "org": "", "source": "none"}


# --------------------------------------------------------------------------- #
# Top-level per-IP classification
# --------------------------------------------------------------------------- #

def classify_ip(ip: str) -> dict:
    """Validate, resolve and classify a single IP. Never raises."""
    try:
        ipobj = ipaddress.ip_address(ip.strip())
    except ValueError:
        return {"ip": ip, "valid": False, "verdict": "INVALID",
                "reason": "not a valid IP address"}

    if ipobj.is_private or ipobj.is_loopback or ipobj.is_link_local:
        return {"ip": ip, "valid": True, "asn": None, "org": "(private/bogon)",
                "source": "local", "verdict": "PRIVATE",
                "reason": "RFC1918 / loopback / link-local address"}

    info = resolve(ip)
    verdict, reason = classify(info.get("org", ""), info.get("asn"))
    return {
        "ip": ip, "valid": True, "asn": info.get("asn"),
        "org": info.get("org", ""), "source": info.get("source", "none"),
        "verdict": verdict, "reason": reason,
    }


def format_row(r: dict) -> str:
    if not r.get("valid"):
        return f"{r['ip']:<39}  {r['verdict']:<16}  {r['reason']}"
    asn = f"AS{r['asn']}" if r.get("asn") else "AS?"
    org = (r.get("org") or "?")[:38]
    return (f"{r['ip']:<39}  {r['verdict']:<16}  {asn:<9}  "
            f"{org:<38}  [{r.get('source','?')}] {r['reason']}")


# --------------------------------------------------------------------------- #
# Self-test  (fully offline)
# --------------------------------------------------------------------------- #

def selftest() -> int:
    passed = 0
    failed = 0

    def check(name: str, cond: bool):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  FAIL: {name}")

    # --- reversing helpers ---
    check("ipv4 reverse",
          reverse_ipv4_for_cymru("1.2.3.4") == "4.3.2.1.origin.asn.cymru.com")
    check("ipv6 reverse suffix",
          reverse_ipv6_for_cymru("2001:db8::1").endswith(".origin6.asn.cymru.com"))
    # 32 reversed nibbles + the 4-label ".origin6.asn.cymru.com" suffix.
    check("ipv6 reverse length",
          len(reverse_ipv6_for_cymru("2001:db8::1").split(".")) == 32 + 4)
    check("cymru name query",
          cymru_name_query("AS13335") == "AS13335.asn.cymru.com")
    check("cymru name query from int",
          cymru_name_query(15169) == "AS15169.asn.cymru.com")

    # --- Cymru origin parsing ---
    o = parse_cymru_origin_txt('"13335 | 1.1.1.0/24 | US | arin | 2010-07-14"')
    check("cymru origin asn", o and o["asn"] == "13335")
    check("cymru origin prefix", o and o["prefix"] == "1.1.1.0/24")
    check("cymru origin cc", o and o["cc"] == "US")
    o2 = parse_cymru_origin_txt("174 3356 | 216.90.108.0/24 | US | arin | x")
    check("cymru origin multi-asn takes first", o2 and o2["asn"] == "174")
    check("cymru origin junk -> None", parse_cymru_origin_txt("not a record") is None)
    check("cymru origin empty -> None", parse_cymru_origin_txt("") is None)

    # --- Cymru name parsing ---
    n = parse_cymru_name_txt('"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"')
    check("cymru name", n == "CLOUDFLARENET, US")
    check("cymru name empty -> None", parse_cymru_name_txt("") is None)

    # --- BGPView parsing ---
    bgp = {
        "status": "ok",
        "data": {"prefixes": [
            {"prefix": "8.8.8.0/24",
             "asn": {"asn": 15169, "name": "GOOGLE", "description": "Google LLC"}},
        ]},
    }
    pb = parse_bgpview_json(bgp)
    check("bgpview asn", pb and pb["asn"] == "15169")
    check("bgpview org", pb and pb["org"] == "GOOGLE")
    check("bgpview from string", parse_bgpview_json(json.dumps(bgp))["asn"] == "15169")
    check("bgpview empty -> None",
          parse_bgpview_json({"status": "ok", "data": {"prefixes": []}}) is None)

    # --- RDAP parsing: must skip abuse role ---
    rdap = {
        "name": "COMCAST-BALTIMORE",
        "entities": [
            {"roles": ["abuse"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Abuse-CRole"]]]},
            {"roles": ["registrant", "technical"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Comcast Cable Communications, LLC"]]]},
        ],
    }
    pr = parse_rdap_json(rdap)
    check("rdap skips abuse role", pr and pr["org"] != "Abuse-CRole")
    check("rdap prefers registrant", pr and pr["org"] == "Comcast Cable Communications, LLC")

    rdap_abuse_only = {
        "name": "NET-TOPLEVEL",
        "entities": [
            {"roles": ["abuse"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Abuse-CRole"]]]},
        ],
    }
    pr2 = parse_rdap_json(rdap_abuse_only)
    check("rdap falls back to network name", pr2 and pr2["org"] == "NET-TOPLEVEL")

    rdap_org = {
        "name": "HETZNER-NET",
        "entities": [
            {"roles": ["registrant"],
             "vcardArray": ["vcard", [["org", {}, "text", "Hetzner Online GmbH"]]]},
        ],
    }
    check("rdap uses org over fn",
          parse_rdap_json(rdap_org)["org"] == "Hetzner Online GmbH")

    rdap_nested = {
        "name": "X",
        "entities": [
            {"roles": ["registrant"], "entities": [
                {"roles": ["technical"],
                 "vcardArray": ["vcard", [["fn", {}, "text", "OVH SAS"]]]},
            ]},
        ],
    }
    check("rdap recurses into nested entities",
          parse_rdap_json(rdap_nested)["org"] == "OVH SAS")

    # --- classification cases ---
    cases = [
        ("Amazon.com, Inc.", "AS16509", "DATACENTER"),
        ("GOOGLE", "AS15169", "DATACENTER"),
        ("Hetzner Online GmbH", "AS24940", "DATACENTER"),
        ("DigitalOcean, LLC", "AS14061", "DATACENTER"),
        ("OVH SAS", "AS16276", "DATACENTER"),
        ("M247 Europe SRL", "AS9009", "DATACENTER"),
        ("Comcast Cable Communications, LLC", "AS7922", "RESIDENTIAL/ISP"),
        ("Verizon Business", "AS701", "RESIDENTIAL/ISP"),
        ("Vodafone Italia S.p.A.", "AS30722", "RESIDENTIAL/ISP"),
        ("Fastweb SpA", "AS12874", "RESIDENTIAL/ISP"),
        ("Deutsche Telekom AG", "AS3320", "RESIDENTIAL/ISP"),
        ("Telefonica de Espana", "AS3352", "RESIDENTIAL/ISP"),
        ("", None, "UNKNOWN"),
        ("Some Random Entity Ltd", "AS64500", "UNKNOWN"),
    ]
    for org, asn, expected in cases:
        v, _ = classify(org, asn)
        check(f"classify {org!r} -> {expected}", v == expected)

    # --- classify_ip robustness (no network for these) ---
    check("classify_ip invalid",
          classify_ip("999.999.1.1")["verdict"] == "INVALID")
    check("classify_ip private",
          classify_ip("192.168.1.1")["verdict"] == "PRIVATE")
    check("classify_ip loopback",
          classify_ip("127.0.0.1")["verdict"] == "PRIVATE")
    check("classify_ip ipv6 private",
          classify_ip("fe80::1")["verdict"] == "PRIVATE")

    total = passed + failed
    print(f"\nselftest: {passed} passed, {failed} failed  (of {total})")
    return 0 if failed == 0 else 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

DEMO_IPS = [
    "8.8.8.8",          # Google (datacenter)
    "1.1.1.1",          # Cloudflare (datacenter)
    "5.9.1.1",          # Hetzner (datacenter)
    "2606:4700:4700::1111",  # Cloudflare IPv6 (datacenter)
    "192.168.1.10",     # private
]


def read_stdin_ips() -> list[str]:
    ips = []
    for line in sys.stdin:
        for tok in line.replace(",", " ").split():
            tok = tok.strip()
            if tok:
                ips.append(tok)
    return ips


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Classify IPs as DATACENTER vs RESIDENTIAL/ISP by ASN/org.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  ip_classifier.py 8.8.8.8 1.1.1.1\n"
               "  ip_classifier.py --demo\n"
               "  ip_classifier.py $(curl -s ifconfig.me)\n"
               "  echo 9.9.9.9 | ip_classifier.py -\n"
               "  ip_classifier.py --selftest\n",
    )
    p.add_argument("ips", nargs="*", help="IP addresses (use '-' to read stdin)")
    p.add_argument("--demo", action="store_true", help="classify a sample set of IPs")
    p.add_argument("--selftest", action="store_true",
                   help="run offline assertions and exit")
    p.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = p.parse_args(argv)

    if args.selftest:
        return selftest()

    ips: list[str] = []
    if args.demo:
        ips = list(DEMO_IPS)
    elif "-" in args.ips:
        ips = [x for x in args.ips if x != "-"] + read_stdin_ips()
    else:
        ips = list(args.ips)

    if not ips:
        p.print_help()
        return 2

    results = [classify_ip(ip) for ip in ips]

    if args.json:
        print(json.dumps(results, indent=2))
        return 0

    header = (f"{'IP':<39}  {'VERDICT':<16}  {'ASN':<9}  {'ORG':<38}  DETAIL")
    print(header)
    print("-" * len(header))
    for r in results:
        print(format_row(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
