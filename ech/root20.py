
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
import subprocess
import ipaddress
from pathlib import Path
from colorama import Fore, init

init(autoreset=True)

INPUT_FILE = Path("ip_import.txt")
OUTPUT_FILE = Path("output_ips.txt")

G = Fore.GREEN
R = Fore.RED
C = Fore.CYAN
Y = Fore.YELLOW
W = Fore.WHITE


def open_nano():

    INPUT_FILE.touch(exist_ok=True)

    subprocess.run(["nano", str(INPUT_FILE)])


def load_data():

    return INPUT_FILE.read_text(
        encoding="utf-8",
        errors="ignore"
    )


def extract_ips(data):

    pattern = r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'

    found = re.findall(pattern, data)

    valid = set()

    for item in found:

        try:
            ip = ipaddress.ip_address(item)

            if ip.version == 4:
                valid.add(str(ip))

        except ValueError:
            continue

    return sorted(
        valid,
        key=lambda x: tuple(map(int, x.split(".")))
    )


def save_ips(ips):

    OUTPUT_FILE.write_text(
        "\n".join(ips) + ("\n" if ips else ""),
        encoding="utf-8"
    )


def copy_ips(ips):

    if not ips:
        return False

    try:

        subprocess.run(
            ["termux-clipboard-set"],
            input="\n".join(ips),
            text=True,
            check=True
        )

        return True

    except Exception:
        return False


def clear_input():

    INPUT_FILE.write_text("", encoding="utf-8")


def main():

    # Open Nano immediately
    open_nano()

    # Read entered data
    data = load_data()

    # Extract and clean IPs
    ips = extract_ips(data)

    # Save clean output
    save_ips(ips)

    # Copy clean IPs
    copied = copy_ips(ips)

    # Clear input
    clear_input()

    # Show status
    print()

    if ips:

        print(f"{G}IP IMPORT COMPLETED{W}")
        print(f"{C}Total: {len(ips)}{W}")
        print(f"{C}Saved: {OUTPUT_FILE}{W}")

        if copied:
            print(f"{G}Copied to Android Clipboard{W}")
        else:
            print(f"{R}Clipboard unavailable{W}")

    else:

        print(f"{R}No valid IP found.{W}")


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print(f"\n{Y}Stopped.{W}")
