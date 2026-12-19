
#!/usr/bin/env python3
# ==========================================
# CONFIG SORTER PRO
# Termux | Nano | Base64 Detection
# No Ping | No Connection Test
# ==========================================

import os
import re
import base64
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
    """Decode a complete Base64-encoded config line."""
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

        # Accept only decoded lines that look like URIs.
        if results and all(detect(item) is not None
                           for item in results):
            return results

    except (ValueError, UnicodeDecodeError):
        pass

    return None


def read_input():
    if not os.path.exists(INPUT):
        open(INPUT, "w", encoding="utf-8").close()

    os.system("nano " + INPUT)

    with open(INPUT, "r", encoding="utf-8-sig",
              errors="replace") as file:
        return file.readlines()


def main():
    os.makedirs(OUTPUT, exist_ok=True)

    print("\n================================")
    print("       CONFIG SORTER PRO")
    print("================================")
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

        # First: detect normal URI
        protocol = detect(line)

        if protocol is not None:
            candidates = [line]

        else:
            # Second: try complete Base64 decoding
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

    # Write individual protocol files
    for protocol, configs in groups.items():
        filename = protocol.lower() + ".txt"
        path = os.path.join(OUTPUT, filename)

        with open(path, "w", encoding="utf-8") as file:
            file.write("\n".join(configs) + "\n")

    # Write combined categorized file
    all_path = os.path.join(OUTPUT, "ALL_SORTED.txt")

    with open(all_path, "w", encoding="utf-8") as file:
        for protocol, configs in groups.items():
            file.write(f"\n========== {protocol} ==========\n")
            file.write("\n".join(configs) + "\n")

    # Preserve successfully decoded original Base64 lines
    if encoded_sources:
        with open(
            os.path.join(OUTPUT, "BASE64_ORIGINAL.txt"),
            "w", encoding="utf-8"
        ) as file:
            file.write("\n".join(encoded_sources) + "\n")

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
            file.write(f"{protocol}: {len(configs)}\n")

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
    print("\nNo ping or connection test performed.")


if __name__ == "__main__":
    main()
