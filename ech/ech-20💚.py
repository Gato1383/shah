#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ECH VERIFIED BUILDER PRO | Termux

Menu:
  1. AUTO BULK TEST      - test the built-in candidate domain list
  2. MANUAL DOMAIN TEST  - edit any-size domain list in nano, then test it
  3. CONFIG INJECTOR     - edit input configs in nano and inject saved verified combos

Only verified (domain, resolver, method) tuples are used. Only ech/fp/fm are
changed in TLS VLESS/VMess inputs. Output order is input-config first, then
all verified combinations. No generated-config deduplication is performed.
"""

import base64
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import signal
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, quote

try:
    import dns.message
    import dns.query
    import dns.rdatatype
    import requests
except ImportError:
    print("Missing dependencies. Install with: pip install dnspython requests")
    raise SystemExit(1)

# Optional color support; ANSI fallback keeps the interface colored without colorama.
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    C = {"cyan": Fore.CYAN, "green": Fore.GREEN, "yellow": Fore.YELLOW,
         "red": Fore.RED, "white": Fore.WHITE, "magenta": Fore.MAGENTA,
         "reset": Style.RESET_ALL, "bright": Style.BRIGHT}
except Exception:
    C = {"cyan": "\033[96m", "green": "\033[92m", "yellow": "\033[93m",
         "red": "\033[91m", "white": "\033[97m", "magenta": "\033[95m",
         "reset": "\033[0m", "bright": "\033[1m"}

THREADS = 25
TIMEOUT = 5
# All persistent outputs go to Android shared Downloads, never Termux home.
OUT_DIR = Path("/sdcard/Download/ECH_OUTPUT")
STATE_FILE = OUT_DIR / "ech_verified_combinations.json"
VERIFIED_TEXT_FILE = OUT_DIR / "ech_verified_combinations.txt"

# These are candidates only. Every run tests them; none is assumed successful.
AUTO_DOMAINS = [
    "obeidarash.ir", "trustedstack.com", "iranva.ir", "miraheze.org",
    "cdnjs.cloudflare.com", "dolts.ir", "workers.dev", "amarfa.ir",
    "osmium.chat", "ifconfig.io",
]

DNS_SERVERS = [
    "9.9.9.9", "94.140.14.14", "64.6.65.6", "146.112.41.2",
    "1.0.0.1", "119.29.29.29", "76.76.2.0", "64.6.64.6",
    "76.76.10.0", "45.90.28.0", "84.200.70.40", "76.76.19.19",
    "8.26.56.26", "94.140.15.15", "45.90.30.0", "114.114.114.114",
    "8.20.247.20", "223.5.5.5", "223.6.6.6", "149.112.112.112",
    "77.88.8.1", "180.76.76.76", "84.200.69.80", "185.228.168.9",
    "77.88.8.8", "8.8.4.4", "1.1.1.1", "8.8.8.8",
    "208.67.222.222", "185.228.169.9",
]
METHODS = ("udp", "tcp", "doh")
FP_VALUE = "firefox"
FM_VALUE = (
    '{"tcp":[{"type":"fragment","settings":{"packets":"tlshello",'
    '"lengths":["6","98","1"],"delays":["0"],"maxSplit":"0"}},'
    '{"type":"fragment","settings":{"packets":"1-1",'
    '"lengths":["114","1"],"delays":["1"],"maxSplit":"11"}}]}'
)


def paint(text, color="white", bright=False):
    prefix = C.get(color, "") + (C["bright"] if bright else "")
    return f"{prefix}{text}{C['reset']}"


def banner():
    os.system("clear" if os.name == "posix" else "cls")
    print(paint("╔══════════════════════════════════════════════════════════════╗", "cyan", True))
    print(paint("║             ECH VERIFIED BUILDER PRO  |  TERMUX             ║", "cyan", True))
    print(paint("╚══════════════════════════════════════════════════════════════╝", "cyan", True))
    print(paint(f" DNS RESOLVERS: {len(DNS_SERVERS)}   METHODS: UDP / TCP / DOH", "magenta", True))
    print(paint(f" THREADS: {THREADS}   TIMEOUT: {TIMEOUT}s   OUTPUT: /sdcard/Download/ECH_OUTPUT", "magenta"))
    print(paint("─" * 64, "cyan"))


def pause():
    input(paint("\nPress ENTER to return to menu...", "yellow"))


def copy_clipboard(text):
    cmd = shutil.which("termux-clipboard-set")
    if not cmd:
        print(paint("[!] Clipboard unavailable. Install Termux:API and grant its permission.", "yellow"))
        return False
    try:
        subprocess.run([cmd], input=text.encode("utf-8"), check=True, timeout=30)
        print(paint("[+] Clipboard: copied successfully.", "green", True))
        return True
    except Exception as exc:
        print(paint(f"[!] Clipboard copy failed: {exc}", "red"))
        return False


def open_nano(title, starter_text=""):
    """Open Nano on a brand-new empty temp file and always remove it afterwards.

    No fixed input file is reused, so saved or cancelled text cannot leak into
    the next run. The temporary file is deleted on normal exit, Ctrl+C and
    catchable termination signals.
    """
    nano = shutil.which("nano")
    if not nano:
        print(paint("[!] nano is missing. Install it: pkg install nano", "red"))
        return None

    fd, temp_name = tempfile.mkstemp(prefix="ech_input_", suffix=".txt")
    temp_path = Path(temp_name)
    try:
        # Explicitly truncate to guarantee an empty editor on every invocation.
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(starter_text)
        print(paint(f"\n[NANO] {title} | Save and exit to continue; Ctrl+X to cancel.", "yellow"))
        try:
            subprocess.run([nano, str(temp_path)], check=False)
        except KeyboardInterrupt:
            print(paint("\n[!] Nano input cancelled.", "yellow"))
            return None
        return temp_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except Exception as exc:
            print(paint(f"[!] Could not remove temporary Nano file: {exc}", "red"))


def ensure_output_dir():
    try:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        probe = OUT_DIR / ".ech_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as exc:
        raise RuntimeError(
            "Cannot write to /sdcard/Download. Run 'termux-setup-storage' "
            "and grant Termux storage permission, then retry. " + str(exc)
        ) from exc


def unique_stamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S_%f")


def normalize_domains(lines):
    result = []
    for line in lines:
        item = line.strip().lower().rstrip(".")
        if not item or item.startswith("#"):
            continue
        item = re.sub(r"^https?://", "", item).split("/", 1)[0].split(":", 1)[0]
        if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", item):
            result.append(item)
    return list(dict.fromkeys(result))


def has_ech(response):
    """True only for HTTPS RR (65) containing non-empty SvcParam ECH (key 5)."""
    for rrset in response.answer:
        if rrset.rdtype != dns.rdatatype.HTTPS:
            continue
        for record in rrset:
            params = getattr(record, "params", {})
            for key, value in params.items():
                try:
                    is_ech_key = int(key) == 5
                except (TypeError, ValueError):
                    is_ech_key = str(key).lower() in ("ech", "5")
                if not is_ech_key:
                    continue
                raw = getattr(value, "ech", None)
                if raw:
                    return True
                try:
                    if len(bytes(value)) > 0:
                        return True
                except Exception:
                    pass
    return False


def check_dns(domain, server, method):
    """Query one exact resolver/method; never infer success from an open port."""
    try:
        query = dns.message.make_query(domain, dns.rdatatype.HTTPS)
        if method == "udp":
            response = dns.query.udp(query, server, timeout=TIMEOUT)
        elif method == "tcp":
            response = dns.query.tcp(query, server, timeout=TIMEOUT)
        elif method == "doh":
            # User-requested IP endpoint. TLS certificate validation stays enabled.
            # Many public resolvers require a hostname-specific DoH endpoint, so
            # an IP URL may correctly fail certificate/endpoint validation.
            reply = requests.post(
                f"https://{server}/dns-query", data=query.to_wire(),
                headers={"Content-Type": "application/dns-message",
                         "Accept": "application/dns-message"},
                timeout=TIMEOUT,
            )
            reply.raise_for_status()
            if "application/dns-message" not in reply.headers.get("Content-Type", "").lower():
                return None
            response = dns.message.from_wire(reply.content)
        else:
            return None
        if response.rcode() != 0 or not has_ech(response):
            return None
        return {"domain": domain, "dns": server, "method": method}
    except Exception:
        return None


def save_verified(results):
    ensure_output_dir()
    STATE_FILE.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [combo_string(x) for x in results]
    text_path = OUT_DIR / f"ech_verified_combinations_{unique_stamp()}.txt"
    text_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return text_path


def combo_string(item):
    domain, server, method = item["domain"], item["dns"], item["method"]
    if method == "doh":
        return f"{domain}+https://{server}/dns-query"
    return f"{domain}+{method}://{server}"


def test_domains(domains, label):
    banner()
    print(paint(f"[{label}] Candidate domains: {len(domains)}", "yellow", True))
    if not domains:
        print(paint("[!] No valid domains to test.", "red"))
        return
    tasks = [(domain, server, method)
             for domain in domains for server in DNS_SERVERS for method in METHODS]
    print(paint(f"[*] Starting {len(tasks)} DNS checks (25 workers, 5s timeout)...", "cyan"))
    successes = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = [executor.submit(check_dns, d, s, m) for d, s, m in tasks]
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                successes.append(result)
            if done % 20 == 0 or done == len(tasks):
                print(f"\r{paint('Progress', 'cyan')}: {done}/{len(tasks)} | "
                      f"{paint('Verified', 'green')}: {len(successes)}", end="", flush=True)
    successes.sort(key=lambda x: (x["domain"], DNS_SERVERS.index(x["dns"]), METHODS.index(x["method"])))
    # Persist exactly this run's result, including empty results, so stale successes cannot leak in.
    verified_text_path = save_verified(successes)
    verified_domains = sorted({x["domain"] for x in successes})
    print("\n\n" + paint("========== TEST RESULT ==========", "cyan", True))
    print(paint(f"Domains checked:       {len(domains)}", "white"))
    print(paint(f"Domains with ECH:      {len(verified_domains)}", "green"))
    print(paint(f"Successful combinations: {len(successes)}", "green", True))
    if verified_domains:
        print(paint("\nVerified domains:", "green", True))
        for domain in verified_domains:
            print("  " + paint("✓ ", "green") + domain)
    else:
        print(paint("[!] No valid ECH combinations were found.", "red", True))
    print(paint(f"Saved: {verified_text_path}", "cyan"))
    if successes:
        # Copy the successful ECH domain+DNS+method combinations after testing.
        copy_clipboard("\n".join(combo_string(x) for x in successes))
    else:
        print(paint("[i] Clipboard unchanged because there are no successful combinations.", "yellow"))


def read_saved_combinations():
    if not STATE_FILE.exists():
        return []
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        clean = []
        for x in data:
            if (isinstance(x, dict) and x.get("method") in METHODS
                    and x.get("dns") in DNS_SERVERS
                    and isinstance(x.get("domain"), str)):
                clean.append(x)
        return clean
    except Exception:
        return []


def raw_query_update(query, ech_value):
    """Replace ech/fp/fm exactly once; URL-encode values for VLESS query syntax."""
    wanted = {
        "ech": quote(ech_value, safe=""),
        "fp": quote(FP_VALUE, safe=""),
        "fm": quote(FM_VALUE, safe=""),
    }
    output, seen = [], set()
    for segment in query.split("&") if query else []:
        key = segment.split("=", 1)[0].lower()
        if key in wanted:
            if key not in seen:
                output.append(key + "=" + wanted[key])
                seen.add(key)
        else:
            output.append(segment)
    for key in ("ech", "fp", "fm"):
        if key not in seen:
            output.append(key + "=" + wanted[key])
    return "&".join(output)


def vless_is_tls(query):
    values = {}
    for segment in query.split("&") if query else []:
        if "=" in segment:
            key, value = segment.split("=", 1)
            values[key.lower()] = value.lower()
    return values.get("security") == "tls" or values.get("tls") in ("1", "true", "tls")


def inject_vless(config, ech_value):
    try:
        parts = urlsplit(config)
        if parts.scheme.lower() != "vless" or not vless_is_tls(parts.query):
            return None
        query = raw_query_update(parts.query, ech_value)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
    except Exception:
        return None


def inject_vmess(config, ech_value):
    """Decode VMess JSON, change only ech/fp/fm values, then re-encode JSON."""
    if not config.lower().startswith("vmess://"):
        return None
    payload = config[8:].strip()
    payload += "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
        obj = json.loads(raw)
        if not isinstance(obj, dict) or str(obj.get("tls", "")).lower() not in ("tls", "true", "1"):
            return None
        obj["ech"] = ech_value
        obj["fp"] = FP_VALUE
        obj["fm"] = json.loads(FM_VALUE)
        encoded = base64.urlsafe_b64encode(
            json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii").rstrip("=")
        return "vmess://" + encoded
    except Exception:
        return None


def inject(config, ech_value):
    if config.lower().startswith("vless://"):
        return inject_vless(config, ech_value)
    if config.lower().startswith("vmess://"):
        return inject_vmess(config, ech_value)
    return None


def config_injector():
    banner()
    combinations = read_saved_combinations()
    if not combinations:
        print(paint("[!] No saved successful combinations found.", "red", True))
        print(paint("Run option 1 or 2 first. No unverified ECH values will be used.", "yellow"))
        return
    starter = ""
    nano_lines = open_nano("PASTE VLESS / VMESS TLS CONFIGS", starter)
    if nano_lines is None:
        return
    configs = [line.strip() for line in nano_lines
               if line.strip() and not line.lstrip().startswith("#")]
    if not configs:
        print(paint("[!] No input configs found.", "red"))
        return

    generated = []
    accepted = 0
    rejected = 0
    for config in configs:
        copies = []
        for combo in combinations:
            new_config = inject(config, combo_string(combo))
            if new_config is not None:
                copies.append(new_config)
        if copies:
            accepted += 1
            generated.extend(copies)
        else:
            rejected += 1

    ensure_output_dir()
    stamp = unique_stamp()
    out_file = OUT_DIR / f"ech_verified_configs_{stamp}.txt"
    output_text = "\n".join(generated) + ("\n" if generated else "")
    out_file.write_text(output_text, encoding="utf-8")

    print("\n" + paint("════════════ INJECTION COMPLETE ════════════", "cyan", True))
    print(paint(f"Input lines:             {len(configs)}", "white"))
    print(paint(f"Accepted TLS configs:    {accepted}", "green"))
    print(paint(f"Verified combinations:   {len(combinations)}", "green"))
    print(paint(f"Expected copies:         {accepted * len(combinations)}", "yellow", True))
    print(paint(f"Generated configs:       {len(generated)}", "green", True))
    print(paint(f"Rejected / unsupported:  {rejected}", "yellow"))
    print(paint(f"Output file: {out_file}", "cyan"))
    if generated:
        copy_clipboard(output_text)
    else:
        print(paint("[!] No valid TLS VLESS/VMess config was generated.", "red"))


def manual_domain_test():
    banner()
    nano_lines = open_nano("PASTE DOMAINS TO TEST", "")
    if nano_lines is None:
        return
    domains = normalize_domains(nano_lines)
    test_domains(domains, "MANUAL DOMAIN TEST")


def auto_domain_test():
    test_domains(AUTO_DOMAINS, "AUTO BULK TEST")


def main():
    ensure_output_dir()
    while True:
        banner()
        print(paint(" [1] AUTO BULK TEST       ", "green", True) + "Test built-in candidate domains")
        print(paint(" [2] MANUAL DOMAIN TEST   ", "yellow", True) + "Enter any number of domains in Nano")
        print(paint(" [3] CONFIG INJECTOR      ", "cyan", True) + "Load configs in Nano + generate copies")
        print(paint(" [0] EXIT                 ", "red", True))
        choice = input(paint("\nECH-PRO > ", "magenta", True)).strip()
        if choice == "1":
            auto_domain_test()
            pause()
        elif choice == "2":
            manual_domain_test()
            pause()
        elif choice == "3":
            config_injector()
            pause()
        elif choice == "0":
            print(paint("Goodbye.", "cyan", True))
            break
        else:
            print(paint("Invalid option. Choose 0, 1, 2 or 3.", "red"))
            pause()


if __name__ == "__main__":
    def _handle_termination(signum, frame):
        raise SystemExit(128 + signum)

    for _sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGHUP", None)):
        if _sig is not None:
            try:
                signal.signal(_sig, _handle_termination)
            except Exception:
                pass
    try:
        main()
    except KeyboardInterrupt:
        print("\n" + paint("Stopped by user.", "yellow"))
