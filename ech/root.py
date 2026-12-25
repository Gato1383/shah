
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import ipaddress
import subprocess
from pathlib import Path
from colorama import Fore, init

init(autoreset=True)

# ==========================================
# SETTINGS
# ==========================================

INPUT_FILE = Path("ip_import.txt")
OUTPUT_FILE = Path("output_ips.txt")

GREEN = Fore.LIGHTGREEN_EX
RED = Fore.LIGHTRED_EX
CYAN = Fore.CYAN
YELLOW = Fore.YELLOW
RESET = Fore.RESET


# ==========================================
# OPEN NANO
# ==========================================

def open_nano():

    INPUT_FILE.touch(exist_ok=True)

    subprocess.run(
        ["nano", str(INPUT_FILE)]
    )


# ==========================================
# LOAD INPUT
# ==========================================

def load_input():

    try:

        return INPUT_FILE.read_text(
            encoding="utf-8",
            errors="ignore"
        )

    except Exception:

        return ""


# ==========================================
# EXTRACT VALID IPV4
# ==========================================

def extract_ips(data):

    pattern = (
        r'(?<![\d.])'
        r'(?:\d{1,3}\.){3}\d{1,3}'
        r'(?![\d.])'
    )

    matches = re.findall(
        pattern,
        data
    )

    valid = []

    seen = set()

    for item in matches:

        try:

            ip = ipaddress.ip_address(item)

            if ip.version != 4:
                continue

            clean_ip = str(ip)

            if clean_ip not in seen:

                seen.add(clean_ip)

                valid.append(clean_ip)

        except ValueError:

            continue

    return valid


# ==========================================
# SORT IPs
# ==========================================

def sort_ips(ips):

    return sorted(
        ips,
        key=lambda ip: tuple(
            int(part)
            for part in ip.split(".")
        )
    )


# ==========================================
# SAVE OUTPUT
# ==========================================

def save_output(ips):

    content = "\n".join(ips)

    if ips:
        content += "\n"

    OUTPUT_FILE.write_text(
        content,
        encoding="utf-8"
    )


# ==========================================
# COPY TO ANDROID CLIPBOARD
# ==========================================

def copy_clipboard(ips):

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


# ==========================================
# CLEAR INPUT FILE
# ==========================================

def clear_input():

    INPUT_FILE.write_text(
        "",
        encoding="utf-8"
    )


# ==========================================
# MAIN
# ==========================================

def main():

    open_nano()

    data = load_input()

    ips = extract_ips(data)

    ips = sort_ips(ips)

    # No valid IPs

    if not ips:

        clear_input()

        print(
            f"\n{RED}"
            "No valid IP found."
            f"{RESET}"
        )

        return

    # Save clean IPs

    save_output(ips)

    # Copy only IPs

    copied = copy_clipboard(ips)

    # Clear original input

    clear_input()

    # Result information

    print(
        f"\n{GREEN}"
        "IP IMPORT COMPLETED"
        f"{RESET}"
    )

    print(
        f"{CYAN}"
        f"Total IPs: {len(ips)}"
        f"{RESET}"
    )

    print(
        f"{GREEN}"
        f"Saved: {OUTPUT_FILE}"
        f"{RESET}"
    )

    if copied:

        print(
            f"{GREEN}"
            "Copied to Android Clipboard."
            f"{RESET}"
        )

    else:

        print(
            f"{RED}"
            "Clipboard unavailable."
            f"{RESET}"
        )

    input(
        f"\n{YELLOW}"
        "Press Enter to exit..."
        f"{RESET}"
    )


# ==========================================
# START
# ==========================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print(
            f"\n{RED}"
            "Stopped."
            f"{RESET}"
        )
