
#!/usr/bin/env python3
# ==========================================
# CONFIG SORTER PRO
# Termux | Nano | Base64 Detection
# Auto Clear Input | No Ping | No Connection Test
# ==========================================

import os
import re
import base64
import subprocess
from collections import defaultdict

HOME = os.path.expanduser("~")
INPUT = os.path.join(HOME, "configs_input.txt")
OUTPUT = "/sdcard/Download/ConfigSorter"

PROTOCOLS = {
    "VLESS": ["vless"],
    "VMESS": ["vmess"],
    "TROJAN": ["trojan"],
    "SS": ["ss"],
    "SSR": ["ssr"],
    "HYSTERIA": ["hysteria"],
    "HYSTERIA2": ["hysteria2", "hy2"],
    "TUIC": ["tuic"],
    "WIREGUARD": ["wireguard", "wg"],
    "SOCKS": ["socks", "socks5", "socks5h"],
    "HTTP": ["http", "https"],
    "SSH": ["ssh"],
    "ANYTLS": ["anytls"],
    "JUICITY": ["juicity"],
}


def detect(line):
    match = re.match(
        r"^([a-zA-Z][a-zA-Z0-9+.-]*)://",
        line.strip()
    )

    if not match:
        return None

    scheme = match.group(1).lower()

    for protocol, aliases in PROTOCOLS.items():
        if scheme in aliases:
            return protocol

    return "OTHER"


def decode_base64(line):
    value = line.strip()

    if not value or re.search(r"\s", value):
        return None

    try:
        if len(value) % 4 == 1:
            return None

        value = value.replace("-", "+").replace("_", "/")
        value += "=" * (-len(value) % 4)

        raw = base64.b64decode(value, validate=True)
        decoded = raw.decode("utf-8").strip()

        if not decoded:
            return None

        results = [
            item.strip()
            for item in decoded.splitlines()
            if item.strip()
        ]

        if results and all(
            detect(item) is not None
            for item in results
        ):
            return results

    except (ValueError, UnicodeDecodeError):
        pass

    return None


def read_input():

    # Always clear before opening Nano
    os.makedirs(HOME, exist_ok=True)

    with open(INPUT, "w", encoding="utf-8"):
        pass

    lines = []

    try:
        print("\nOpening Nano with EMPTY input...\n")

        result = subprocess.run(
            ["nano", INPUT],
            check=False
        )

        # Read input before clearing it
        with open(
            INPUT,
            "r",
            encoding="utf-8-sig",
            errors="replace"
        ) as file:
            lines = file.readlines()

        # Ctrl+C or Nano cancellation
        if result.returncode != 0:
            print("\nNano cancelled or interrupted.")

        return lines

    finally:
        # ALWAYS clear input after Nano exits
        with open(INPUT, "w", encoding="utf-8"):
            pass


def main():

    os.makedirs(OUTPUT, exist_ok=True)

    print("\n================================")
    print("       CONFIG SORTER PRO")
    print("================================")
    print("Input file will be EMPTY every time.")
    print("Opening Nano...\n")

    lines = read_input()

    groups = defaultdict(list)
    seen = set()

    total = 0
    duplicates = 0
    decoded_count = 0
    unknown_count = 0
    encoded_sources = []

    for raw in lines:

        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        total += 1

        # Normal URI detection
        protocol = detect(line)

        if protocol is not None:
            candidates = [line]

        else:
            # Try complete Base64 decoding
            decoded = decode_base64(line)

            if decoded is not None:
                candidates = decoded
                decoded_count += 1
                encoded_sources.append(line)

            else:
                groups["UNKNOWN"].append(line)
                unknown_count += 1
                continue

        for config in candidates:

            protocol = detect(config)

            if protocol is None:
                groups["UNKNOWN"].append(config)
                unknown_count += 1
                continue

            if config in seen:
                duplicates += 1
                continue

            seen.add(config)
            groups[protocol].append(config)

    # Individual protocol files
    for protocol, configs in groups.items():

        filename = protocol.lower() + ".txt"
        path = os.path.join(OUTPUT, filename)

        with open(path, "w", encoding="utf-8") as file:
            file.write("\n".join(configs) + "\n")

    # Combined output
    all_path = os.path.join(OUTPUT, "ALL_SORTED.txt")

    with open(all_path, "w", encoding="utf-8") as file:

        for protocol, configs in groups.items():

            file.write(
                f"\n========== {protocol} ==========\n"
            )

            file.write("\n".join(configs) + "\n")

    # Original Base64 lines
    base64_path = os.path.join(
        OUTPUT,
        "BASE64_ORIGINAL.txt"
    )

    with open(base64_path, "w", encoding="utf-8") as file:
        file.write("\n".join(encoded_sources))

        if encoded_sources:
            file.write("\n")

    # Report
    report_path = os.path.join(OUTPUT, "REPORT.txt")

    with open(report_path, "w", encoding="utf-8") as file:

        file.write("CONFIG SORTER REPORT\n")
        file.write("====================\n")

        file.write(f"Input lines: {total}\n")
        file.write(f"Unique configs: {len(seen)}\n")
        file.write(f"Duplicates: {duplicates}\n")
        file.write(f"Base64 decoded lines: {decoded_count}\n")
        file.write(f"Unknown lines: {unknown_count}\n\n")

        for protocol, configs in groups.items():
            file.write(
                f"{protocol}: {len(configs)}\n"
            )

    # Terminal summary
    print("\n================================")
    print("           COMPLETED")
    print("================================")

    print("Input:", total)
    print("Unique:", len(seen))
    print("Duplicates:", duplicates)
    print("Base64 decoded:", decoded_count)
    print("Unknown:", unknown_count)

    print("\n--- PROTOCOLS ---")

    for protocol, configs in groups.items():
        print(f"{protocol}: {len(configs)}")

    print("\nOutput folder:")
    print(OUTPUT)

    print("\nInput file cleared.")
    print("No ping or connection test performed.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nProgram interrupted.")
    finally:
        # Final safety cleanup
        with open(INPUT, "w", encoding="utf-8"):
            pass

