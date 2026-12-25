#!/usr/bin/env python3
# Irancell DNS Tester - built from DNS-Tester-main project data
# Python 3 / Termux - standard library only

import argparse
import base64
import concurrent.futures
import json
import os
import random
import shutil
import statistics
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SERVERS = [
    {
        "name": "Shecan (شکن)",
        "url": "https://free.shecan.ir/dns-query",
        "ipv4": "178.22.122.100, 185.51.200.2",
        "ipv6": "N/A"
    },
    {
        "name": "Begzar (بگذر)",
        "url": "https://dns.begzar.ir/dns-query",
        "ipv4": "N/A",
        "ipv6": "N/A"
    },
    {
        "name": "403.online",
        "url": "https://dns.403.online/dns-query",
        "ipv4": "10.202.10.10, 10.202.10.11",
        "ipv6": "N/A"
    },
    {
        "name": "Radar Game",
        "url": "https://dns.radar.game/dns-query",
        "ipv4": "10.202.10.10, 10.202.10.11",
        "ipv6": "N/A"
    },
    {
        "name": "Electro",
        "url": "https://dns.electrotm.org/dns-query",
        "ipv4": "78.157.42.100, 78.157.42.101",
        "ipv6": "N/A"
    },
    {
        "name": "xStack",
        "url": "https://rustdns.devefun.org/dns-query",
        "ipv4": "N/A",
        "ipv6": "N/A"
    },
    {
        "name": "Cloudflare (1.1.1.1)",
        "url": "https://cloudflare-dns.com/dns-query",
        "ipv4": "1.1.1.1, 1.0.0.1",
        "ipv6": "2606:4700:4700::1111, 2606:4700:4700::1001"
    },
    {
        "name": "Cloudflare (Security)",
        "url": "https://security.cloudflare-dns.com/dns-query",
        "ipv4": "1.1.1.2, 1.0.0.2",
        "ipv6": "2606:4700:4700::1112, 2606:4700:4700::1002"
    },
    {
        "name": "Cloudflare (Family)",
        "url": "https://family.cloudflare-dns.com/dns-query",
        "ipv4": "1.1.1.3, 1.0.0.3",
        "ipv6": "2606:4700:4700::1113, 2606:4700:4700::1003"
    },
    {
        "name": "Google (8.8.8.8)",
        "url": "https://dns.google/dns-query",
        "ipv4": "8.8.8.8, 8.8.4.4",
        "ipv6": "2001:4860:4860::8888, 2001:4860:4860::8844"
    },
    {
        "name": "Quad9 (Security)",
        "url": "https://dns.quad9.net/dns-query",
        "ipv4": "9.9.9.9, 149.112.112.112",
        "ipv6": "2620:fe::fe, 2620:fe::9"
    },
    {
        "name": "OpenDNS (Home)",
        "url": "https://doh.opendns.com/dns-query",
        "ipv4": "208.67.222.222, 208.67.220.220",
        "ipv6": "2620:119:35::35, 2620:119:53::53"
    },
    {
        "name": "OpenDNS (Family)",
        "url": "https://doh.familyshield.opendns.com/dns-query",
        "ipv4": "208.67.222.123, 208.67.220.123",
        "ipv6": "2620:119:35::123, 2620:119:53::123"
    },
    {
        "name": "Cisco Umbrella",
        "url": "https://doh.umbrella.com/dns-query",
        "ipv4": "208.67.222.222, 208.67.220.220",
        "ipv6": "N/A"
    },
    {
        "name": "Mozilla DNS",
        "url": "https://mozilla.cloudflare-dns.com/dns-query",
        "ipv4": "104.16.248.249, 104.16.248.249",
        "ipv6": "N/A"
    },
    {
        "name": "Mullvad DNS",
        "url": "https://doh.mullvad.net/dns-query",
        "ipv4": "194.242.2.2, 194.242.2.3",
        "ipv6": "2a07:e340::2, 2a07:e340::3"
    },
    {
        "name": "Bitdefender DNS",
        "url": "https://dns.bitdefender.net/dns-query",
        "ipv4": "N/A",
        "ipv6": "N/A"
    },
    {
        "name": "Yandex (Safe)",
        "url": "https://safe.dot.dns.yandex.net/dns-query",
        "ipv4": "77.88.8.7, 77.88.8.3",
        "ipv6": "2a02:6b8::feed:a11, 2a02:6b8:0:1::feed:a11"
    },
    {
        "name": "AliDNS",
        "url": "https://dns.alidns.com/dns-query",
        "ipv4": "223.5.5.5, 223.6.6.6",
        "ipv6": "2400:3200::1, 2400:3200:baba::1"
    },
    {
        "name": "DNS.SB",
        "url": "https://doh.dns.sb/dns-query",
        "ipv4": "185.222.222.222, 45.11.45.11",
        "ipv6": "2a09:8840:cf20:9::1, 2a09:8840:cf20:9::2"
    },
    {
        "name": "Wikimedia",
        "url": "https://wikimedia-dns.org/dns-query",
        "ipv4": "185.71.138.138",
        "ipv6": "2001:470:1f0b:45c::2"
    },
    {
        "name": "SurfShark",
        "url": "https://dns.surfsharkdns.com/dns-query",
        "ipv4": "162.252.172.57, 149.154.159.61",
        "ipv6": "N/A"
    },
    {
        "name": "DNS4EU Unfiltered",
        "url": "https://unfiltered.joindns4.eu/dns-query",
        "ipv4": "86.54.11.100, 86.54.11.200",
        "ipv6": "2a13:1001::86:54:11:100, 2a13:1001::86:54:11:200"
    },
    {
        "name": "DNS4EU Protective",
        "url": "https://protective.joindns4.eu/dns-query",
        "ipv4": "86.54.11.1, 86.54.11.201",
        "ipv6": "2a13:1001::86:54:11:1, 2a13:1001::86:54:11:201"
    },
    {
        "name": "OpenBLD (Adaptive)",
        "url": "https://ada.openbld.net/dns-query",
        "ipv4": "45.91.92.121",
        "ipv6": "2a0e:b107:1730::1"
    },
    {
        "name": "AdGuard (Default)",
        "url": "https://dns.adguard-dns.com/dns-query",
        "ipv4": "94.140.14.14, 94.140.15.15",
        "ipv6": "2a10:50c0::ad1:ff, 2a10:50c0::ad2:ff"
    },
    {
        "name": "AdGuard (Unfiltered)",
        "url": "https://unfiltered.adguard-dns.com/dns-query",
        "ipv4": "94.140.14.140, 94.140.14.141",
        "ipv6": "2a10:50c0::1:ff, 2a10:50c0::2:ff"
    },
    {
        "name": "NextDNS (Public)",
        "url": "https://dns.nextdns.io",
        "ipv4": "45.90.28.236, 45.90.30.236",
        "ipv6": "2a07:a8c0::, 2a07:a8c1::"
    },
    {
        "name": "Control D (Free)",
        "url": "https://freedns.controld.com/p0",
        "ipv4": "76.76.2.0, 76.76.10.0",
        "ipv6": "2606:1a40::, 2606:1a40:1::"
    },
    {
        "name": "RethinkDNS (Sky)",
        "url": "https://sky.rethinkdns.com/",
        "ipv4": "N/A",
        "ipv6": "N/A"
    },
    {
        "name": "Alternate DNS",
        "url": "https://dns.alternate-dns.com/dns-query",
        "ipv4": "76.76.19.19, 76.223.122.150",
        "ipv6": "N/A"
    },
    {
        "name": "DNS-Low",
        "url": "https://dnslow.me/dns-query",
        "ipv4": "194.36.144.87",
        "ipv6": "2a00:f70:4190:35::87"
    },
    {
        "name": "Avast (Default)",
        "url": "https://secure.avastdns.com/dns-query",
        "ipv4": "8.26.56.26, 8.20.247.20",
        "ipv6": "N/A"
    },
    {
        "name": "ComSS",
        "url": "https://dns.comss.one/dns-query",
        "ipv4": "95.217.205.213",
        "ipv6": "2a01:4f9:c010:3f02::1"
    },
    {
        "name": "Nord DNS",
        "url": "https://dns1.nordvpn.com/dns-query",
        "ipv4": "103.86.96.100, 103.86.99.100",
        "ipv6": "N/A"
    },
    {
        "name": "Kernel Error",
        "url": "https://dns.kernel-error.de/dns-query",
        "ipv4": "5.45.109.212",
        "ipv6": "2a02:e00:ff:64:0:1"
    },
    {
        "name": "DNS-53",
        "url": "https://dns.dns-53.us/dns-query",
        "ipv4": "5.161.64.12",
        "ipv6": "2a01:4f9:3b:4922::2"
    },
    {
        "name": "Smart Guard",
        "url": "https://dns.smartguard.io/dns-query",
        "ipv4": "51.159.2.202",
        "ipv6": "N/A"
    },
    {
        "name": "Uncensored DNS",
        "url": "https://anycast.uncensoreddns.org/dns-query",
        "ipv4": "91.239.100.100",
        "ipv6": "2001:67c:28a4::"
    },
    {
        "name": "OpenNIC",
        "url": "https://doh.opennic.org/dns-query",
        "ipv4": "N/A",
        "ipv6": "N/A"
    }
]
TEST_DOMAINS = ("example.com", "cloudflare.com", "wikipedia.org")
USER_AGENT = "Irancell-DNS-Tester/1.0"

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
WHITE = "\033[97m"

def color(text, tone):
    if not sys.stdout.isatty():
        return str(text)
    return f"{tone}{text}{RESET}"

def banner():
    print()
    print(color("  ╔══════════════════════════════════════════════════════╗", CYAN))
    print(color("  ║             IRANCELL DNS SCANNER  1.0                ║", CYAN + BOLD))
    print(color("  ║          REAL DoH TEST  •  TOP 10 RESULTS            ║", CYAN))
    print(color("  ╚══════════════════════════════════════════════════════╝", CYAN))
    print(color("  Network profile: IRANCELL  |  Mode: HTTPS DNS query", DIM))
    print()

def encode_dns_name(name):
    parts = name.rstrip(".").split(".")
    out = bytearray()
    for part in parts:
        raw = part.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError("Invalid DNS label")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)

def make_dns_query(name):
    query_id = random.randrange(0, 65536)
    # Standard recursive A query
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(name) + struct.pack("!HH", 1, 1)
    return query_id, header + question

def valid_dns_response(payload, query_id):
    if len(payload) < 12:
        return False
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", payload[:12])
    if rid != query_id or not (flags & 0x8000):  # QR must be set
        return False
    if flags & 0x000F:  # non-zero RCODE
        return False
    return an > 0

def doh_request(endpoint, domain, timeout):
    query_id, wire = make_dns_query(domain)
    encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")
    separator = "&" if "?" in endpoint else "?"
    url = endpoint + separator + urllib.parse.urlencode({"dns": encoded})
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-message",
            "User-Agent": USER_AGENT,
            "Cache-Control": "no-cache",
        },
        method="GET",
    )
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError("HTTP status")
        content_type = response.headers.get("Content-Type", "").lower()
        if "application/dns-message" not in content_type:
            raise RuntimeError("Not a DNS wire response")
        payload = response.read(4096)
    elapsed = (time.perf_counter() - started) * 1000
    if not valid_dns_response(payload, query_id):
        raise RuntimeError("Invalid/empty DNS answer")
    return elapsed

def test_server(server, rounds, timeout):
    times = []
    for i in range(rounds):
        domain = TEST_DOMAINS[i % len(TEST_DOMAINS)]
        try:
            times.append(doh_request(server["url"], domain, timeout))
        except Exception:
            pass
    if not times:
        return None
    return {
        "server": server,
        "success": len(times),
        "rounds": rounds,
        "rate": len(times) / rounds * 100.0,
        "median": statistics.median(times),
        "best": min(times),
        "worst": max(times),
    }

def clipboard(text):
    command = shutil.which("termux-clipboard-set")
    if not command:
        print(color("  Clipboard unavailable. Install Termux:API and run: pkg install termux-api", YELLOW))
        return False
    try:
        proc = subprocess.run(
            [command], input=text, text=True, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=8
        )
        if proc.returncode == 0:
            print(color("  ✓ Copied to Android clipboard.", GREEN))
            return True
    except Exception:
        pass
    print(color("  Clipboard copy failed.", RED))
    return False

def display_results(results, total, rounds):
    print()
    print(color("  ━━━━━━━━━━━━━━━━━━━ TOP 3 DNS ━━━━━━━━━━━━━━━━━━━", YELLOW + BOLD))
    for rank, item in enumerate(results[:3], 1):
        s = item["server"]
        medal = ("🥇", "🥈", "🥉")[rank - 1]
        print(f"  {medal} {color(s['name'], GREEN + BOLD)}")
        print(f"     {color(s['ipv4'], WHITE)}")
        stats = f"{item['median']:.1f} ms  |  {item['rate']:.0f}% success"
        print(f"     {color(stats, CYAN)}")
    print()
    print(color("  ━━━━━━━━━━━━━━━━ TOP VERIFIED DNS ━━━━━━━━━━━━━━━━", CYAN + BOLD))
    print(color("  #   DNS PROVIDER                 MEDIAN     SUCCESS", DIM))
    print(color("  ───────────────────────────────────────────────────", DIM))
    for rank, item in enumerate(results[:10], 1):
        s = item["server"]
        name = s["name"][:26]
        latency = f"{item['median']:.1f} ms"
        success = f"{item['success']}/{item['rounds']} ({item['rate']:.0f}%)"
        tone = GREEN if rank <= 3 else WHITE
        print(f"  {rank:02d}  {color(name, tone):<39} {latency:>8}  {success:>10}")
        print(f"      {color('IPv4: ' + s['ipv4'], DIM)}")
        print(f"      {color('DoH : ' + s['url'], DIM)}")
    print()
    print(color(f"  Tested: {total} endpoints | Rounds per endpoint: {rounds} | Successful: {len(results)}", DIM))
    print(color("  Ranking: success rate first, then median response time.", DIM))
    print(color("  Note: results describe this current connection only.", YELLOW))
    print()

def choose_copy(results):
    if not results:
        print(color("  No successful DNS results to copy.", YELLOW))
        return
    while True:
        print(color("  ┌────────────── COPY CENTER ──────────────┐", MAGENTA))
        print(color("  │ Select result number (1-10), A=Top 3,   │", MAGENTA))
        print(color("  │ T=Top 10, Q=Back                        │", MAGENTA))
        print(color("  └────────────────────────────────────────┘", MAGENTA))
        choice = input(color("  Copy > ", CYAN)).strip().lower()
        if choice in ("q", "0", ""):
            return
        if choice == "a":
            text = "\n".join(x["server"]["ipv4"] for x in results[:3] if x["server"]["ipv4"] != "N/A")
            clipboard(text)
            continue
        if choice == "t":
            text = "\n".join(x["server"]["ipv4"] for x in results[:10] if x["server"]["ipv4"] != "N/A")
            clipboard(text)
            continue
        if not choice.isdigit() or not (1 <= int(choice) <= min(10, len(results))):
            print(color("  Invalid selection.", RED))
            continue
        item = results[int(choice) - 1]
        server = item["server"]
        while True:
            print()
            print(color(f"  {int(choice):02d}. {server['name']}", GREEN + BOLD))
            print("  1) DoH URL")
            print("  2) IPv4 DNS")
            print("  3) IPv6 DNS")
            print("  4) All details")
            print("  Q) Back")
            field = input(color("  Field > ", CYAN)).strip().lower()
            if field == "1":
                clipboard(server["url"])
            elif field == "2":
                if server["ipv4"] == "N/A":
                    print(color("  No IPv4 address listed for this provider.", YELLOW))
                else:
                    clipboard(server["ipv4"].replace(", ", "\n"))
            elif field == "3":
                if server["ipv6"] == "N/A":
                    print(color("  No IPv6 address listed for this provider.", YELLOW))
                else:
                    clipboard(server["ipv6"].replace(", ", "\n"))
            elif field == "4":
                clipboard(
                    f"{server['name']}\nDoH: {server['url']}\n"
                    f"IPv4: {server['ipv4']}\nIPv6: {server['ipv6']}\n"
                    f"Median: {item['median']:.1f} ms\nSuccess: {item['rate']:.0f}%"
                )
            elif field == "q":
                break
            else:
                print(color("  Invalid selection.", RED))

def main():
    parser = argparse.ArgumentParser(description="Real DNS-over-HTTPS tester for an Irancell connection.")
    parser.add_argument("--rounds", type=int, default=3, help="queries per endpoint (default: 3)")
    parser.add_argument("--timeout", type=float, default=4.5, help="timeout per query in seconds")
    parser.add_argument("--workers", type=int, default=8, help="parallel workers (default: 8)")
    args = parser.parse_args()
    args.rounds = max(1, min(args.rounds, 10))
    args.timeout = max(1.0, min(args.timeout, 20.0))
    args.workers = max(1, min(args.workers, 24))

    banner()
    print(color("  IMPORTANT: Use Irancell mobile data, turn Wi-Fi OFF and disconnect VPN.", YELLOW))
    print(color("  Press Enter to start the live scan, or Ctrl+C to exit.", DIM))
    input(color("  Ready > ", CYAN))
    print()
    print(color(f"  Scanning {len(SERVERS)} DoH endpoints • {args.rounds} rounds each ...", CYAN + BOLD))
    print(color("  Failed endpoints are hidden; only verified DNS answers are shown.", DIM))
    started = time.time()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(test_server, server, args.rounds, args.timeout) for server in SERVERS]
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                results.append(result)
            if sys.stdout.isatty():
                print(f"\r  Progress: {done}/{len(SERVERS)} | verified: {len(results)}", end="", flush=True)
    if sys.stdout.isatty():
        print()
    results.sort(key=lambda x: (-x["rate"], x["median"], x["worst"]))
    elapsed = time.time() - started
    display_results(results, len(SERVERS), args.rounds)
    print(color(f"  Scan time: {elapsed:.1f}s", DIM))
    if not results:
        print(color("  No DoH endpoint returned a valid DNS answer on this connection.", RED + BOLD))
        print(color("  This does not prove all DNS is blocked; retry with VPN OFF and mobile data.", YELLOW))
        return
    choose_copy(results)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n" + color("  Scan cancelled.", YELLOW))
        sys.exit(130)
