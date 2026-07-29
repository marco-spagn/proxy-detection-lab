# proxy-detection-lab

A small, self-contained home lab about **residential-proxy / IP-fingerprint
detection** — the two signals most often used (on both sides) to decide whether
traffic is coming from a real home connection or from an automated client
hiding behind a proxy.

It has two independent parts:

1. **IP → ASN classification** — is this address a datacenter/hosting range or a
   consumer ISP / residential range? (`ip_classifier.py`)
2. **TLS JA3/JA4 fingerprinting** — does the client's TLS handshake betray it,
   even when the IP looks fine? (`fingerprint_compare.sh`)

The whole point of the lab is the punchline that ties them together: **neither
signal is sufficient alone.** Residential proxies fix signal #1; TLS
impersonation tools fix signal #2; a good detector correlates both.

---

## Part 1 — IP → ASN classification

`ip_classifier.py` takes one or more IPs (IPv4 **or** IPv6), resolves the owning
ASN + organisation name, and applies a transparent keyword heuristic to label
each as `DATACENTER`, `RESIDENTIAL/ISP`, `UNKNOWN`, `PRIVATE`, or `INVALID`.

It resolves through three sources, in order, until one answers:

| Order | Source | Transport |
|------:|--------|-----------|
| 1 | **Team Cymru** IP-to-ASN | DNS `TXT` via `dig` (→ `nslookup` fallback) |
| 2 | **BGPView** | HTTPS JSON, with retries |
| 3 | **RDAP** (`rdap.org`) | HTTPS JSON, last resort |

Design choices worth calling out in an interview:

- **Pure parsers are separated from network fetchers.** `parse_cymru_origin_txt`,
  `parse_cymru_name_txt`, `parse_bgpview_json`, `parse_rdap_json`, and `classify`
  never touch the network, so they are unit-tested offline by `--selftest`.
- **RDAP parsing skips `abuse`-role entities** and prefers a
  registrant/administrative/technical org, falling back to the top-level network
  `name`. This avoids the common bug of returning a useless `Abuse-C` role name.
- **Heuristics are auditable.** The datacenter/ISP keyword lists are right at the
  top of the file and the verdict `reason` names the keyword that fired.

### Run it

Stdlib only — nothing to install.

```bash
# a couple of addresses
python3 ip_classifier.py 8.8.8.8 1.1.1.1

# curated sample set (Google, Cloudflare, Hetzner, an IPv6, a private IP)
python3 ip_classifier.py --demo

# classify YOUR current public IP
python3 ip_classifier.py "$(curl -s ifconfig.me)"

# read IPs from stdin
printf '9.9.9.9\n208.67.222.222\n' | python3 ip_classifier.py -

# machine-readable
python3 ip_classifier.py --demo --json

# OFFLINE test suite — must print "N passed, 0 failed"
python3 ip_classifier.py --selftest
```

### IPv6 example

```bash
python3 ip_classifier.py 2606:4700:4700::1111 2001:4860:4860::8888
```

Both are anycast resolver addresses (Cloudflare / Google) and should classify as
`DATACENTER`. IPv6 uses the reversed-nibble `origin6.asn.cymru.com` zone.

### certifi note (macOS)

The system Python on macOS frequently can't verify TLS certificates against the
Keychain, so the HTTPS sources (BGPView / RDAP) fail with
`CERTIFICATE_VERIFY_FAILED`. `ip_classifier.py` builds its SSL context from
`certifi.where()` **if certifi is importable**, which fixes this:

```bash
python3 -m pip install --user certifi
```

If certifi isn't installed the tool still works (Cymru is DNS-only), it just
falls back to the system trust store for the HTTPS sources.

---

## Part 2 — TLS JA3 / JA4 fingerprinting

`fingerprint_compare.sh` hits a TLS-echo service (`https://tls.peet.ws/api/all`)
with several clients **from the same machine and same IP**, and prints each
client's JA3 / JA4 hash:

- system `curl`
- `python3` + `requests`
- `curl-impersonate` (if installed) — mimics a real Chrome/Firefox ClientHello

```bash
bash fingerprint_compare.sh
# syntax-only check:
bash -n fingerprint_compare.sh
```

You should see the **same IP produce different JA3 hashes per client**. That
divergence is the fingerprint: stock `curl` and `python-requests` emit
well-known, bl&#8203;ocklistable values, while `curl-impersonate` reproduces a
browser's. Optional install:

```bash
# curl-impersonate: https://github.com/lwthiker/curl-impersonate
```

---

## Going deeper — capture your *own* packets (tcpdump + Wireshark + pyja3)

The echo service computes the fingerprint for you. To really understand it,
capture the ClientHello yourself and compute JA3 locally.

### One-shot (recommended): `capture_and_ja3.sh`

```bash
sudo ./capture_and_ja3.sh                 # defaults to tls.peet.ws on your real iface
sudo ./capture_and_ja3.sh tls.peet.ws en0 # or name host + interface
```

The script starts the capture, generates fresh handshakes with `curl` and
`python-requests` **while it is running**, stops it, and then runs
`ja3_explain.py` to break the fingerprints down. It avoids the three classic
mistakes:

- capturing on `-i any` (unreliable on macOS) instead of the real interface,
- capturing *unfiltered* so the pcap is drowned in background OS HTTPS noise,
- generating the traffic when the capture isn't actually running yet
  (→ the pcap has **no ClientHello** and `tls.handshake.type == 1` shows nothing).

### Explain the fingerprints in text: `ja3_explain.py`

Reading a ClientHello by hand in Wireshark is instructive once; after that, let
`ja3_explain.py` compute the JA3 for each client from the pcap and show you
*why* they differ. It shells out to `tshark` (installed with Wireshark), so no
extra Python deps:

```bash
python3 ja3_explain.py handshake.pcap             # labels: curl, python-requests
python3 ja3_explain.py handshake.pcap curl python # custom labels, in capture order
```

Example output (same machine, same IP, two clients):

```
CLIENT: curl
  192.168.0.133:61668  ->  205.185.123.167   SNI=tls.peet.ws
  cipher suites (GREASE-stripped): 49   extensions: 7
  GREASE: absent               -> tool/script-like (curl, requests, ...)
  JA3 : 771,4866-4867-4865-49200-...-10-255,43-51-0-11-10-13-16,29-23-24-25,0
  MD5 : 2bab0327a296230f9f6427341e716ea0

CLIENT: python-requests
  192.168.0.133:61670  ->  205.185.123.167   SNI=tls.peet.ws
  cipher suites (GREASE-stripped): 18   extensions: 12
  GREASE: absent               -> tool/script-like (curl, requests, ...)
  JA3 : 771,4866-4867-4865-49196-...-103-255,0-11-10-16-22-23-49-13-43-45-51-21,29-23-...,0-1-2
  MD5 : a48c0d5f95b1ef98f560f324fd275da1

COMPARISON
  same source IP : YES (192.168.0.133)
  JA3 digests    : ALL DIFFERENT
  fields differing between 'curl' and 'python-requests': Ciphers, Extensions, EllipticCurves, ECPointFormats
```

How to read it: **same source IP, two different MD5s.** curl offers 49 cipher
suites, requests only 18, in a different order, with a different extension set —
so every JA3 field but the TLS version differs. Neither shows GREASE, which is
exactly why both read as "not a browser". Swap in `curl-impersonate` and you'd
see GREASE appear and the JA3 line up with a real Chrome/Firefox.

### Manual version (understand each step)

```bash
# 1) capture ONLY the target host on your real interface (find it: route get <host>)
sudo tcpdump -i en0 -w handshake.pcap 'host tls.peet.ws and tcp port 443'

# 2) in another terminal — WHILE tcpdump is running — generate traffic
curl -s https://tls.peet.ws/api/all >/dev/null
python3 -c "import requests; requests.get('https://tls.peet.ws/api/all')"

# 3) stop tcpdump (Ctrl-C), then compute JA3 from the capture
pip install pyja3
python3 -m ja3 handshake.pcap        # or: ja3 -a handshake.pcap
```

> Troubleshooting: if Wireshark's `tls.handshake.type == 1` filter shows
> nothing, your capture didn't contain a fresh handshake to the target. Check
> with `tcpdump -r handshake.pcap 'host <ip> and tcp[tcpflags] & tcp-syn != 0'` —
> zero SYNs means the traffic and the capture didn't overlap. Use the one-shot
> script above, which makes them overlap by construction.

Open `handshake.pcap` in **Wireshark** and filter on `tls.handshake.type == 1`
(ClientHello). Things to look for:

- The **cipher suites**, **extensions**, **supported groups** and **EC point
  formats** — these five fields are exactly what JA3 hashes.
- **GREASE** values (RFC 8701): random reserved values like `0x0a0a`, `0x1a1a`,
  `0x2a2a` … browsers deliberately inject GREASE into cipher/extension lists.
  Stock `curl`/`requests` usually do **not**. Spotting GREASE in the
  ClientHello is a quick "is this a real browser?" tell — and JA3 normalises
  GREASE out, which is one reason **JA4** (which is more structured about
  ALPN/extension ordering) is becoming the preferred scheme.

`*.pcap` is git-ignored so you never accidentally commit a capture.

---

## Files

| File | Purpose |
|------|---------|
| `ip_classifier.py` | IP → ASN/org resolver + datacenter/ISP classifier (stdlib) |
| `fingerprint_compare.sh` | Per-client JA3/JA4 comparison from one IP |
| `capture_and_ja3.sh` | Capture your own ClientHellos + compute JA3 (one-shot) |
| `ja3_explain.py` | Break down each client's JA3 from a pcap (via tshark) + GREASE |
| `requirements.txt` | Nothing for Part 1; `requests`/`pyja3` for the deep TLS part |
| `LICENSE` | MIT |
| `PUSH_TO_GITHUB.md` | How to publish this repo |

---

## Interview paragraph (ready to say out loud)

> "Detecting residential proxies is really about fusing two weak signals. First,
> IP reputation: I resolve the owning ASN via Team Cymru over DNS, with BGPView
> and RDAP as HTTPS fallbacks, and classify the org string — a hosting ASN like
> M247, OVH or Hetzner is a red flag, a consumer ISP like Comcast or Vodafone is
> not. But attackers defeat that with residential proxies, so the IP alone
> isn't enough. The second signal is the TLS handshake: JA3/JA4 fingerprints the
> client's ClientHello — its cipher suites, extensions and supported groups. A
> real browser injects GREASE and has a distinctive fingerprint; `python-requests`
> or stock `curl` have well-known ones that are trivial to block. So to *detect*
> a proxy I'd correlate the two: a 'residential' IP presenting a datacenter
> tool's JA3 is highly suspicious. And to *get around* detection you'd need both
> a residential exit **and** a browser-shaped TLS stack — which is exactly what
> tools like curl-impersonate do, and why JA4 and higher-layer behavioural
> signals are the next line of defense."
