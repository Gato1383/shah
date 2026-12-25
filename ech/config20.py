#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import random
import subprocess
import ipaddress
import glob
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

try:
    from colorama import Fore, init
    init(autoreset=True)
except ImportError:
    class Fore:
        CYAN = GREEN = YELLOW = RED = WHITE = RESET = ""
        LIGHTYELLOW_EX = LIGHTMAGENTA_EX = LIGHTRED_EX = LIGHTGREEN_EX = ""
        LIGHTBLACK_EX = ""

    def init(*args, **kwargs):
        pass


# ============================================================
# COLORS / GENERAL
# ============================================================

BRICK = Fore.LIGHTYELLOW_EX
LILAC = Fore.LIGHTMAGENTA_EX
ORANGE = Fore.LIGHTRED_EX
GREEN = Fore.LIGHTGREEN_EX
WHITE = Fore.WHITE
RESET = Fore.RESET
TITLE_COLOR = Fore.CYAN

VERSION = "2.5 PRO"

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

INPUT = "input.txt"
OUTPUT = "output_ips.txt"

BANNER = f"""
{Fore.CYAN}╔════════════════════════════════════════════════════╗
{Fore.CYAN}║ {Fore.GREEN} EXACT CONFIG COPY & IP REPLACER PRO {Fore.CYAN}       ║
{Fore.CYAN}║ {Fore.YELLOW} Version {VERSION}                              ║
{Fore.CYAN}╚════════════════════════════════════════════════════╝
"""


def clear_screen():
    os.system("clear")


def pause():
    input(f"\n{Fore.GREEN}Press Enter to return to Main Menu...{Fore.RESET}")


def copy_to_clipboard(text):
    """Copy text to Android clipboard through Termux:API."""
    try:
        subprocess.run(
            ["termux-clipboard-set"],
            input=text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return True
    except (FileNotFoundError, subprocess.CalledProcessError, OSError):
        return False


# ============================================================
# IP / DOMAIN VALIDATION
# ============================================================

def is_valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(host):
    """Validate a DNS hostname, not a URL, IP, port, or arbitrary word."""
    host = host.strip().rstrip(".")

    if not host or len(host) > 253 or "." not in host:
        return False

    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        return False

    labels = host.split(".")
    tld = labels[-1]

    if not (
        re.fullmatch(r"[A-Za-z]{2,63}", tld)
        or re.fullmatch(r"xn--[A-Za-z0-9-]{2,59}", tld, re.I)
    ):
        return False

    for label in labels:
        if not 1 <= len(label) <= 63:
            return False

        if not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
            label
        ):
            return False

    return True


def normalize_endpoint(value):
    """
    Normalize a replacement address.

    Accepted:
        IPv4
        IPv6
        DNS domain

    Not accepted:
        URL
        host:port
        arbitrary text
    """
    value = value.strip().strip("[](){}<>\\\"'`.,;")

    if not value:
        return None

    if any(ch in value for ch in "/?#@"):
        return None

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    if is_valid_domain(value):
        return value.lower().rstrip(".")

    return None


# ============================================================
# ADDRESS EXTRACTION
# ============================================================

def extract_ips(text):
    """
    Extract IPv4, IPv6 and DNS domains from pasted text.
    Duplicate addresses are removed.
    """

    found = []
    seen = set()

    def add(candidate):
        normalized = normalize_endpoint(candidate)

        if not normalized:
            return

        key = normalized.lower()

        if key not in seen:
            seen.add(key)
            found.append(normalized)

    # DNS domains
    domain_pattern = (
        r"(?<![A-Za-z0-9_-])"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})"
        r"(?![A-Za-z0-9_-])"
    )

    for match in re.finditer(domain_pattern, text, re.I):
        add(match.group(0))

    # IPv4
    ipv4_pattern = (
        r"(?<![0-9.])"
        r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
        r"(?![0-9.])"
    )

    for match in re.finditer(ipv4_pattern, text):
        add(match.group(0))

    # IPv6
    for match in re.finditer(r"[0-9A-Fa-f:]{2,}", text):
        token = match.group(0).strip(":")

        if token.count(":") < 2:
            continue

        try:
            add(str(ipaddress.ip_address(token)))
            continue
        except ValueError:
            pass

        # Recover a valid IPv6 prefix if accidental characters
        # have been appended to the final group.
        parts = token.split(":")

        for cut in range(len(parts) - 1, 1, -1):
            candidate = ":".join(parts[:cut]).strip(":")

            try:
                add(str(ipaddress.ip_address(candidate)))
                break
            except ValueError:
                continue

    return found


# ============================================================
# CONFIG FUNCTIONS
# ============================================================

def detect_protocol(config):
    config_lower = config.lower().strip()

    if config_lower.startswith("vless://"):
        return "VLESS"

    if config_lower.startswith("vmess://"):
        return "VMESS"

    if config_lower.startswith("trojan://"):
        return "TROJAN"

    if config_lower.startswith("ss://"):
        return "SHADOWSOCKS"

    if config_lower.startswith("hysteria"):
        return "HYSTERIA"

    return "UNKNOWN"


def extract_host(config):
    """
    Extract the current Host/Server from a URI authority.

    Examples:
        vless://UUID@server.example.com:443
        trojan://PASSWORD@192.0.2.1:443
        vless://UUID@[2606:4700::1]:443

    The old host may be a domain, IPv4 or IPv6.
    """

    config = config.strip()

    # Find the authority after the last @.
    # This avoids accidentally matching an @ in an earlier section.
    at_position = config.rfind("@")

    if at_position == -1:
        return None

    authority_start = at_position + 1

    # Authority ends before path, query or fragment.
    authority_end = len(config)

    for separator in ("/", "?", "#"):
        position = config.find(separator, authority_start)

        if position != -1:
            authority_end = min(authority_end, position)

    authority = config[authority_start:authority_end]

    if not authority:
        return None

    # Bracketed IPv6
    if authority.startswith("["):
        closing = authority.find("]")

        if closing == -1:
            return None

        host = authority[:closing + 1]
        inner = host[1:-1]

        try:
            parsed = ipaddress.ip_address(inner)

            if parsed.version == 6:
                return host

        except ValueError:
            return None

        return None

    # Unbracketed authority:
    # Split the port only when there is exactly one colon.
    # Multiple colons indicate an IPv6 literal.
    if authority.count(":") == 1:
        host, port = authority.rsplit(":", 1)

        if not port.isdigit():
            return None

    elif authority.count(":") > 1:
        # URI IPv6 should normally use brackets.
        # Accept an unbracketed IPv6 only if it is valid.
        try:
            parsed = ipaddress.ip_address(authority)

            if parsed.version == 6:
                return authority

        except ValueError:
            return None

        return None

    else:
        host = authority

    if is_valid_ip(host) or is_valid_domain(host):
        return host

    return None


def replace_host(config, old_host, new_address):
    """
    Replace ONLY the Host/Server portion.

    Preserved:
        UUID / password
        Port
        Query parameters
        Path
        TLS settings
        SNI
        Fragment / config name
        Other URI parameters

    IPv6 replacement is automatically bracketed.
    """

    if not old_host:
        return config

    endpoint = normalize_endpoint(new_address)

    if not endpoint:
        return config

    # URI IPv6 literals must be bracketed.
    try:
        parsed_ip = ipaddress.ip_address(endpoint)

        if parsed_ip.version == 6:
            replacement = f"[{parsed_ip.compressed}]"
        else:
            replacement = str(parsed_ip)

    except ValueError:
        replacement = endpoint

    # Match the exact old host immediately after @.
    # The next character must be a port separator or URI boundary.
    pattern = (
        r"@"
        + re.escape(old_host)
        + r"(?=:\d|[/?#]|$)"
    )

    updated, count = re.subn(
        pattern,
        "@" + replacement,
        config,
        count=1
    )

    if count == 0:
        return config

    return updated


def remove_duplicates(items):
    seen = set()
    result = []

    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)

    return result


def load_configs_from_text(text):
    configs = []

    for line in text.splitlines():
        line = line.strip()

        if "://" in line:
            configs.append(line)

    return configs


def load_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as file:
            return file.read()

    except (OSError, UnicodeError):
        return ""


def save_output(filename, content):
    path = OUTPUT_DIR / filename

    with open(path, "w", encoding="utf-8") as file:
        file.write(content)

    return path


# ============================================================
# CONFIG GENERATOR
# ============================================================

def generate_configs(base_configs, addresses):
    output = []
    stats = {}

    for config in base_configs:
        proto = detect_protocol(config)
        stats[proto] = stats.get(proto, 0) + 1

        old_host = extract_host(config)

        if not old_host:
            continue

        for address in addresses:
            new_config = replace_host(
                config,
                old_host,
                address
            )

            if new_config != config:
                output.append(new_config)

    return remove_duplicates(output), stats


def show_stats(base, addresses, result):
    print("\n" + "=" * 45)

    print(
        f"{Fore.CYAN}Base Configs : "
        f"{Fore.GREEN}{len(base)}"
    )

    print(
        f"{Fore.CYAN}Addresses    : "
        f"{Fore.GREEN}{len(addresses)}"
    )

    print(
        f"{Fore.CYAN}Generated    : "
        f"{Fore.GREEN}{len(result)}"
    )

    print("=" * 45)


# ============================================================
# SENPAI FILE LOADER
# ============================================================

def load_scanner_file():
    files = []

    for file in os.listdir("."):
        if (
            file.startswith("SenPaiScannerResult")
            or file.startswith("GOOD")
            or file.startswith("BAD")
        ):
            files.append(file)

    if not files:
        print(f"{Fore.RED}No scanner files found.{Fore.RESET}")
        return ""

    print("\nAvailable Files:")

    for index, file in enumerate(files):
        print(f"[{index}] {file}")

    try:
        choice = int(input("\nSelect file: "))

        if choice < 0 or choice >= len(files):
            return ""

        return load_file(files[choice])

    except (ValueError, EOFError):
        return ""


# ============================================================
# SENPAI IPv4 CLEANER - ORIGINAL BEHAVIOR
# ============================================================

def clean_ips(data):
    ips = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        data
    )

    valid = []

    for ip in ips:
        try:
            if all(0 <= int(part) <= 255 for part in ip.split(".")):
                valid.append(ip)

        except (ValueError, AttributeError):
            pass

    valid = list(dict.fromkeys(valid))
    random.shuffle(valid)

    return valid


def copy_clipboard(valid):
    if not valid:
        print(f"{Fore.YELLOW}! Nothing to copy{Fore.RESET}")
        return False

    if copy_to_clipboard("\n".join(valid)):
        print(f"{Fore.GREEN}✓ Copied to Android Clipboard{Fore.RESET}")
        return True

    print(
        f"{Fore.YELLOW}"
        "! Clipboard unavailable (check Termux:API)"
        f"{Fore.RESET}"
    )

    return False


def save_output_ips(valid):
    with open(OUTPUT, "w", encoding="utf-8") as file:
        file.write("\n".join(valid))


def show_output(valid):
    print(
        f"\n{Fore.CYAN}"
        "========== OUTPUT =========="
        f"{Fore.RESET}\n"
    )

    for address in valid:
        print(address)

    print(f"\n{Fore.GREEN}Total Addresses: {len(valid)}{Fore.RESET}")
    print(f"{Fore.GREEN}Saved: {OUTPUT}{Fore.RESET}")


# ============================================================
# SCAN RESULT BROWSER - SENPAI SOURCE
# ============================================================

def scan_senpai_results():
    clear_screen()
    print(BANNER)

    files = glob.glob(
        os.path.expanduser("~/SenPaiScannerResult-*.txt")
    )

    if not files:
        print(f"{Fore.RED}No Scan Result Found{Fore.RESET}")
        pause()
        return []

    files.sort(reverse=True)

    print(f"\n{Fore.CYAN}====== SCAN RESULTS ======{Fore.RESET}\n")

    for index, file in enumerate(files, 1):
        print(f"{Fore.GREEN}[{index}]{Fore.RESET} {os.path.basename(file)}")

    print(f"\n{Fore.RED}[0]{Fore.RESET} Back")

    try:
        choice = int(
            input(f"\n{Fore.YELLOW}Select File Number: {Fore.RESET}")
        )

    except (ValueError, EOFError):
        return []

    if choice == 0:
        return []

    if choice < 1 or choice > len(files):
        print(f"{Fore.RED}Invalid Selection{Fore.RESET}")
        pause()
        return []

    selected = files[choice - 1]

    data = load_file(selected)
    valid = clean_ips(data)

    save_output_ips(valid)
    copy_clipboard(valid)
    show_output(valid)

    print(
        f"\n{Fore.CYAN}"
        "✓ IPs are now prepared for Generate New Configs."
        f"{Fore.RESET}"
    )

    pause()

    return valid


# ============================================================
# MANUAL ADDRESS INPUT
# IPv4 + IPv6 + DOMAIN
# ============================================================

def manual_ip_input():
    clear_screen()
    print(BANNER)

    print(f"{Fore.CYAN}====== MANUAL ADDRESS INPUT ======{Fore.RESET}")

    print(
        f"{Fore.YELLOW}"
        "Enter IPv4 / IPv6 / DNS domain addresses."
    )

    print(
        "You can mix all address types."
    )

    print(
        "One address per line. Pasted text/noise is filtered."
    )

    print(
        "Press CTRL+D on an empty line to finish."
        f"{Fore.RESET}\n"
    )

    raw_lines = []

    while True:
        try:
            value = input()

        except EOFError:
            break

        if value.strip():
            raw_lines.append(value.strip())

    addresses = []
    seen = set()

    duplicate_count = 0
    invalid_count = 0

    for value in raw_lines:
        extracted = extract_ips(value)

        if not extracted:
            invalid_count += 1
            continue

        for normalized in extracted:
            key = normalized.lower()

            if key in seen:
                duplicate_count += 1
                continue

            seen.add(key)
            addresses.append(normalized)

    if not addresses:
        print(
            f"\n{Fore.RED}"
            "No valid addresses entered."
            f"{Fore.RESET}"
        )

        if duplicate_count:
            print(
                f"{Fore.YELLOW}"
                f"Duplicates removed: {duplicate_count}"
                f"{Fore.RESET}"
            )

        if invalid_count:
            print(
                f"{Fore.RED}"
                f"Invalid lines skipped: {invalid_count}"
                f"{Fore.RESET}"
            )

        pause()
        return []

    ipv4_count = 0
    ipv6_count = 0
    domain_count = 0

    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address)

            if parsed.version == 4:
                ipv4_count += 1
            else:
                ipv6_count += 1

        except ValueError:
            domain_count += 1

    save_output_ips(addresses)

    print(
        f"\n{Fore.GREEN}"
        f"Valid unique addresses: {len(addresses)}"
        f"{Fore.RESET}"
    )

    print(f"{Fore.CYAN}IPv4    : {ipv4_count}{Fore.RESET}")
    print(f"{Fore.CYAN}IPv6    : {ipv6_count}{Fore.RESET}")
    print(f"{Fore.CYAN}Domains : {domain_count}{Fore.RESET}")

    print(
        f"{Fore.YELLOW}"
        f"Duplicates removed: {duplicate_count}"
        f"{Fore.RESET}"
    )

    if invalid_count:
        print(
            f"{Fore.RED}"
            f"Invalid lines skipped: {invalid_count}"
            f"{Fore.RESET}"
        )

    copy_clipboard(addresses)
    show_output(addresses)

    print(
        f"\n{Fore.GREEN}"
        "Address list prepared for Option 3."
        f"{Fore.RESET}"
    )

    pause()

    return addresses


# ============================================================
# OPTION 2 - ADDRESS SOURCE SELECTOR
# ============================================================

def scan_browser():
    clear_screen()
    print(BANNER)

    print(f"{Fore.CYAN}========== ADDRESS SOURCE =========={Fore.RESET}\n")

    print(f"{Fore.GREEN}[1]{Fore.RESET} SenPai Scan Results")

    print(
        f"{Fore.LIGHTMAGENTA_EX}[2]{Fore.RESET} "
        "Manual IPv4 / IPv6 / Domain Input"
    )

    print(f"{Fore.RED}[0]{Fore.RESET} Back to Main Menu")

    choice = input(
        f"\n{Fore.YELLOW}Select: {Fore.RESET}"
    ).strip()

    if choice == "1":
        return scan_senpai_results()

    if choice == "2":
        return manual_ip_input()

    if choice == "0":
        return []

    print(f"{Fore.RED}Invalid Option{Fore.RESET}")
    pause()

    return []


# ============================================================
# MANUAL CLEAN - PRESERVED FUNCTION
# ============================================================

def manual_clean():
    clear_screen()
    print(BANNER)

    if not os.path.exists(INPUT):
        open(INPUT, "w", encoding="utf-8").close()

    os.system(f'nano "{INPUT}"')

    data = load_file(INPUT)
    valid = clean_ips(data)

    save_output_ips(valid)
    copy_clipboard(valid)
    show_output(valid)

    open(INPUT, "w", encoding="utf-8").close()

    pause()

    return valid


# ============================================================
# ADVANCED SENPAI SEARCH - PRESERVED FUNCTION
# ============================================================

def find_senpai_files():
    paths = [
        ".",
        "/data/data/com.termux/files/home",
        "/data/data/com.termux/files/home/storage/downloads",
        "/data/data/com.termux/files/home/storage/shared",
    ]

    found = []

    for base in paths:
        if not os.path.exists(base):
            continue

        try:
            for root, dirs, files in os.walk(base):

                dirs[:] = [
                    directory
                    for directory in dirs
                    if directory not in {
                        ".git",
                        "node_modules",
                        ".cache"
                    }
                ]

                for file in files:
                    if (
                        "SenPaiScannerResult" in file
                        or file.startswith("GOOD")
                        or file.startswith("BAD")
                    ):
                        found.append(
                            os.path.join(root, file)
                        )

        except OSError:
            pass

    return sorted(set(found))


def sort_ips(ip_list):
    try:
        return sorted(
            ip_list,
            key=lambda value: (
                ipaddress.ip_address(value).version,
                int(ipaddress.ip_address(value))
            )
        )

    except ValueError:
        return ip_list


def save_ip_list(ips):
    ips = sort_ips(ips)

    filename = (
        "clean_ips_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".txt"
    )

    path = OUTPUT_DIR / filename

    with open(path, "w", encoding="utf-8") as file:
        file.write("\n".join(ips))

    return path


def advanced_scanner_menu():
    clear_screen()
    print(BANNER)

    files = find_senpai_files()

    if not files:
        print(f"{Fore.RED}No SenPai files found{Fore.RESET}")
        pause()
        return []

    print(f"{Fore.CYAN}Scanner files found:{Fore.RESET}")

    for index, file in enumerate(files):
        print(f"[{index}] {file}")

    try:
        number = int(input("\nSelect file: "))

        if number < 0 or number >= len(files):
            print(f"{Fore.RED}Invalid selection{Fore.RESET}")
            pause()
            return []

        data = load_file(files[number])

        addresses = sort_ips(extract_ips(data))

        saved = save_ip_list(addresses)

        print(f"\n{Fore.GREEN}Found Addresses: {len(addresses)}")
        print(f"{Fore.CYAN}Saved: {saved}")

        if addresses:
            if copy_to_clipboard("\n".join(addresses)):
                print(
                    f"{Fore.GREEN}"
                    "✓ Copied to Android Clipboard"
                    f"{Fore.RESET}"
                )
            else:
                print(
                    f"{Fore.YELLOW}"
                    "! Clipboard unavailable"
                    f"{Fore.RESET}"
                )

        pause()

        return addresses

    except (ValueError, EOFError):
        print(f"{Fore.RED}Invalid selection{Fore.RESET}")
        pause()
        return []


# ============================================================
# MAIN MENU
# ============================================================

def main():
    base_configs = []
    prepared_ips = []

    while True:
        clear_screen()
        print(BANNER)

        if base_configs:
            print(
                f"{Fore.CYAN}Loaded Configs: "
                f"{Fore.GREEN}{len(base_configs)}"
            )
        else:
            print(
                f"{Fore.CYAN}Loaded Configs: "
                f"{Fore.RED}None"
            )

        if prepared_ips:
            print(
                f"{Fore.CYAN}Prepared Addresses: "
                f"{Fore.GREEN}{len(prepared_ips)}"
            )
        else:
            print(
                f"{Fore.CYAN}Prepared Addresses: "
                f"{Fore.RED}None"
            )

        print("\n" + "=" * 55)

        print(f"{TITLE_COLOR}# MAIN MENU{RESET}\n")

        print(
            f"{WHITE}[1]{RESET} "
            f"{BRICK}Load Configs (Paste){RESET}"
        )

        print(
            f"{WHITE}[2]{RESET} "
            f"{LILAC}Address Source (SenPai / Manual){RESET}"
        )

        print(
            f"{WHITE}[3]{RESET} "
            f"{ORANGE}Generate New Configs{RESET}"
        )

        print("\n" + "=" * 55)

        print(f"{GREEN}# EXIT{RESET}\n")
        print(f"{WHITE}[0]{RESET} {GREEN}Exit{RESET}")

        print("=" * 55)

        try:
            choice = input(
                f"\n{Fore.GREEN}Select: {Fore.RESET}"
            ).strip()

        except EOFError:
            break

        # ----------------------------------------------------
        # OPTION 1: LOAD CONFIGS
        # ----------------------------------------------------

        if choice == "1":
            clear_screen()
            print(BANNER)

            print(f"{Fore.YELLOW}Paste configs{Fore.RESET}")

            print(
                f"{Fore.LIGHTBLACK_EX}"
                "(Finish with CTRL+D)"
                f"{Fore.RESET}\n"
            )

            data = []

            while True:
                try:
                    line = input()

                    if line.strip():
                        data.append(line)

                except EOFError:
                    break

            base_configs = load_configs_from_text(
                "\n".join(data)
            )

            print(
                f"\n{Fore.GREEN}"
                f"Loaded: {len(base_configs)}"
                f"{Fore.RESET}"
            )

            pause()

        # ----------------------------------------------------
        # OPTION 2: ADDRESS SOURCE
        # ----------------------------------------------------

        elif choice == "2":
            new_addresses = scan_browser()

            if new_addresses:
                prepared_ips = list(new_addresses)

        # ----------------------------------------------------
        # OPTION 3: GENERATE CONFIGS
        # ----------------------------------------------------

        elif choice == "3":
            clear_screen()
            print(BANNER)

            if not base_configs:
                print(
                    f"{Fore.RED}"
                    "Load configs first!"
                    f"{Fore.RESET}"
                )

                pause()
                continue

            if not prepared_ips:
                print(
                    f"{Fore.RED}"
                    "No prepared addresses found."
                    f"{Fore.RESET}"
                )

                print(
                    f"{Fore.YELLOW}"
                    "Run Address Source (Option 2) first."
                    f"{Fore.RESET}"
                )

                pause()
                continue

            print(
                f"{Fore.CYAN}"
                "Using prepared addresses from Option 2:"
                f"{Fore.RESET}"
            )

            print(
                f"{Fore.GREEN}"
                f"Address Count: {len(prepared_ips)}"
                f"{Fore.RESET}\n"
            )

            results, stats = generate_configs(
                base_configs,
                prepared_ips
            )

            if not results:
                print(
                    f"{Fore.RED}"
                    "Nothing generated. This version supports URI "
                    "configs with an @host authority. "
                    "VMess JSON/Base64 needs a dedicated decoder."
                    f"{Fore.RESET}"
                )

                pause()
                continue

            show_stats(
                base_configs,
                prepared_ips,
                results
            )

            timestamp = datetime.now().strftime(
                "%Y%m%d_%H%M%S"
            )

            filename = f"exact_configs_{timestamp}.txt"

            output = "\n\n".join(results)

            path = save_output(
                filename,
                output
            )

            print(
                f"\n{Fore.GREEN}"
                f"✔ Saved: {path}"
                f"{Fore.RESET}"
            )

            if copy_to_clipboard(output):
                print(
                    f"{Fore.GREEN}"
                    "✔ Generated configs copied to Android Clipboard"
                    f"{Fore.RESET}"
                )
            else:
                print(
                    f"{Fore.YELLOW}"
                    "Clipboard unavailable (check Termux:API)"
                    f"{Fore.RESET}"
                )

            pause()

        # ----------------------------------------------------
        # EXIT
        # ----------------------------------------------------

        elif choice == "0":
            clear_screen()

            print(
                f"{GREEN}Exit...{RESET}"
            )

            break

        else:
            print(
                f"{Fore.RED}"
                "Invalid Option"
                f"{Fore.RESET}"
            )

            pause()


if __name__ == "__main__":
    main()
