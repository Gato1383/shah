#!/usr/bin/env python3
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from datetime import datetime

BASE = Path.home() / "V2ray-Collector"
CHANNELS = BASE / "telegram_channels.json"
BACKUP_DIR = BASE / "backups"
BACKUP_DIR.mkdir(exist_ok=True)

def normalize(value):
    value = value.strip()
    value = re.sub(r"^https?://t\.me/", "", value, flags=re.I)
    value = value.split("?")[0].strip("/")
    value = value.lstrip("@")

    if re.fullmatch(r"[A-Za-z0-9_]{5,32}", value):
        return value
    return None

def main():
    print("\n===================================")
    print(" V2RAY CUSTOM CHANNEL COLLECTOR")
    print("===================================")
    print("Enter Telegram channel IDs below.")
    print("One channel per line.")
    print("Finish with CTRL+D.\n")

    try:
        lines = sys.stdin.read().splitlines()
    except KeyboardInterrupt:
        print("\nCancelled.")
        return

    channels = []
    seen = set()

    for line in lines:
        if not line.strip():
            continue

        name = normalize(line)

        if not name:
            print("Invalid channel:", line)
            continue

        if name.lower() not in seen:
            channels.append(name)
            seen.add(name.lower())

    if not channels:
        print("No valid channels. Nothing changed.")
        return

    print("\nChannels received:", len(channels))

    for channel in channels:
        print("@" + channel)

    confirm = input("\nReplace old channel list and START? (YES/NO): ")

    if confirm != "YES":
        print("Cancelled. Old list preserved.")
        return

    old_data = json.loads(CHANNELS.read_text(encoding="utf-8"))

    if not isinstance(old_data, list):
        print("Unexpected JSON structure. Aborted.")
        return

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = BACKUP_DIR / f"channels-{timestamp}.json"

    shutil.copy2(CHANNELS, backup)

    temp = CHANNELS.with_suffix(".json.tmp")
    temp.write_text(
        json.dumps(channels, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8"
    )
    temp.replace(CHANNELS)

    print("\nBackup:", backup)
    print("New channel count:", len(channels))
    print("\nStarting collector...\n")

    result = subprocess.run(
        ["./smgo"],
        cwd=BASE
    )

    print("\nCollector exit code:", result.returncode)

if __name__ == "__main__":
    main()
