
#!/usr/bin/env python3
# ==================================================
# CONFIG SORTER PRO
# TERMUX | NANO | BASE64 | AUTO PROTOCOL DETECTION
# TLS FOLDER | REALITY | DUPLICATE REMOVAL
# NO PING | NO CONNECTION TEST
# ==================================================

import os
import re
import json
import base64
import subprocess

from urllib.parse import urlsplit, parse_qs
from collections import defaultdict

# ==================================================
# PATHS
# ==================================================

HOME = os.path.expanduser("~")
INPUT = os.path.join(HOME, "configs_input.txt")

OUTPUT = "/sdcard/Download/ConfigSorter"
TLS_DIR = os.path.join(OUTPUT, "TLS")

# ==================================================
# PROTOCOLS
# ==================================================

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

ALL_PROTOCOLS = list(PROTOCOLS.keys())

# ==================================================
# DETECT PROTOCOL
# ==================================================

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


# ==================================================
# BASE64 DECODER
# ==================================================

def decode_base64(line):

    value = line.strip()

    if not value or re.search(r"\s", value):
        return None

    try:

        if len(value) % 4 == 1:
            return None

        value = value.replace("-", "+").replace("_", "/")
        value += "=" * (-len(value) % 4)

        raw = base64.b64decode(
            value,
            validate=True
        )

        decoded = raw.decode("utf-8-sig").strip()

        if not decoded:
            return None

        results = [
            x.strip()
            for x in decoded.splitlines()
            if x.strip()
        ]

        if results and all(
            detect(x) is not None
            for x in results
        ):
            return results

    except (ValueError, UnicodeDecodeError):
        pass

    return None


# ==================================================
# VMESS JSON DECODER
# ==================================================

def decode_vmess(config):

    try:

        payload = config.split("://", 1)[1]

        payload += "=" * (-len(payload) % 4)

        raw = base64.b64decode(
            payload,
            altchars=b"-_"
        )

        data = json.loads(raw.decode("utf-8"))

        if isinstance(data, dict):
            return data

    except Exception:
        pass

    return {}


# ==================================================
# PARSE URI
# ==================================================

def get_uri_data(config):

    try:

        parsed = urlsplit(config)

        params = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        return parsed, params

    except Exception:

        return None, {}


# ==================================================
# TLS / REALITY DETECTION
# ==================================================

def classify_security(config, protocol):

    parsed, params = get_uri_data(config)

    scheme = config.split("://", 1)[0].lower()

    # VMESS uses Base64 JSON
    if protocol == "VMESS":

        data = decode_vmess(config)

        security = str(
            data.get("tls", "")
        ).strip().lower()

        if security == "reality":
            return "REALITY"

        if security in ("tls", "true", "1"):
            return "TLS"

        return "NON_TLS"

    # Query parameters
    security = ""

    if params.get("security"):
        security = params["security"][0].lower()

    tls_value = ""

    if params.get("tls"):
        tls_value = params["tls"][0].lower()

    # Reality must never be classified as TLS
    if security == "reality":
        return "REALITY"

    # Explicit TLS
    if security == "tls":
        return "TLS"

    if tls_value in ("1", "true", "tls", "yes"):
        return "TLS"

    # Explicitly disabled TLS
    if security in ("none", "false"):
        return "NON_TLS"

    if tls_value in ("0", "false", "none", "no"):
        return "NON_TLS"

    # HTTPS
    if scheme == "https":
        return "TLS"

    # Trojan normally uses TLS
    if protocol == "TROJAN":
        return "TLS"

    # These protocols normally use TLS
    if protocol in (
        "HYSTERIA",
        "HYSTERIA2",
        "TUIC",
        "ANYTLS",
        "JUICITY"
    ):
        return "TLS"

    # Shadowsocks TLS plugins
    if protocol in ("SS", "SSR"):

        plugin = " ".join(
            params.get("plugin", [])
        ).lower()

        if re.search(r"obfs=tls|tls|v2ray-plugin", plugin):
            return "TLS"

        if protocol == "SSR":

            obfs = " ".join(
                params.get("obfs", [])
            ).lower()

            if "tls" in obfs:
                return "TLS"

    return "NON_TLS"


# ==================================================
# VLESS EXTRA CLASSIFICATION
# ==================================================

def classify_vless(config):

    parsed, params = get_uri_data(config)

    network = "TCP"

    if params.get("type"):
        network = params["type"][0].lower()

    if network in ("raw", ""):
        network = "tcp"

    if network in ("ws", "websocket"):
        return "WS"

    if network in ("http", "h2"):
        return "HTTP"

    if network in ("xhttp", "splithttp"):
        return "XHTTP"

    if network == "grpc":
        return "GRPC"

    if network in ("httpupgrade", "http-upgrade"):
        return "HTTPUPGRADE"

    if network in ("kcp", "mkcp"):
        return "KCP"

    if network == "quic":
        return "QUIC"

    if network == "tcp":
        return "TCP"

    return "OTHER"


# ==================================================
# NANO INPUT
# ==================================================

def read_input():

    os.makedirs(HOME, exist_ok=True)

    # Always empty before Nano
    with open(INPUT, "w", encoding="utf-8"):
        pass

    lines = []

    try:

        print("\nOpening Nano - EMPTY INPUT\n")

        subprocess.run(
            ["nano", INPUT],
            check=False
        )

        # Read before clearing
        with open(
            INPUT,
            "r",
            encoding="utf-8-sig",
            errors="replace"
        ) as file:

            lines = file.readlines()

        return lines

    finally:

        # Always clear after Nano
        with open(INPUT, "w", encoding="utf-8"):
            pass


# ==================================================
# OUTPUT WRITER
# ==================================================

def write_file(path, configs):

    with open(
        path,
        "w",
        encoding="utf-8"
    ) as file:

        if configs:
            file.write("\n".join(configs) + "\n")


# ==================================================
# CLEAN PREVIOUS GENERATED FILES
# ==================================================

def clean_outputs():

    os.makedirs(OUTPUT, exist_ok=True)
    os.makedirs(TLS_DIR, exist_ok=True)

    # Main generated files
    filenames = [
        "ALL_SORTED.txt",
        "BASE64_ORIGINAL.txt",
        "REPORT.txt",
        "unknown.txt",
        "other.txt",
        "vless_reality.txt",
        "vless_non_tls.txt",
        "vless_tcp.txt",
        "vless_http.txt",
    ]

    filenames += [
        protocol.lower() + ".txt"
        for protocol in ALL_PROTOCOLS
    ]

    for filename in filenames:

        path = os.path.join(OUTPUT, filename)

        if os.path.isfile(path):
            os.remove(path)

    # Only remove files generated inside TLS
    for filename in os.listdir(TLS_DIR):

        path = os.path.join(TLS_DIR, filename)

        if (
            filename.endswith("-tls.txt")
            and os.path.isfile(path)
        ):
            os.remove(path)


# ==================================================
# MAIN
# ==================================================

def main():

    os.makedirs(OUTPUT, exist_ok=True)

    clean_outputs()

    print("\n====================================")
    print("         CONFIG SORTER PRO")
    print("====================================")

    lines = read_input()

    # Main groups
    groups = defaultdict(list)

    # TLS groups
    tls_groups = defaultdict(list)

    # VLESS groups
    reality_configs = []
    non_tls_vless = []
    tcp_configs = []
    http_configs = []

    seen = set()

    total = 0
    duplicates = 0
    decoded_count = 0
    unknown_count = 0
    tls_count = 0
    reality_count = 0

    encoded_sources = []

    # ==================================================
    # PROCESS
    # ==================================================

    for raw in lines:

        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        total += 1

        protocol = detect(line)

        # Normal URI
        if protocol is not None:

            candidates = [line]

        else:

            # Complete Base64 input
            decoded = decode_base64(line)

            if decoded is None:

                groups["UNKNOWN"].append(line)
                unknown_count += 1
                continue

            candidates = decoded

            decoded_count += 1
            encoded_sources.append(line)

        for config in candidates:

            protocol = detect(config)

            if protocol is None:

                groups["UNKNOWN"].append(config)
                unknown_count += 1
                continue

            # Duplicate check
            if config in seen:

                duplicates += 1
                continue

            seen.add(config)

            # Main protocol output
            groups[protocol].append(config)

            # Security classification
            security = classify_security(
                config,
                protocol
            )

            if security == "TLS":

                tls_groups[protocol].append(config)
                tls_count += 1

            elif security == "REALITY":

                reality_count += 1

                if protocol == "VLESS":
                    reality_configs.append(config)

            # VLESS extra groups
            if protocol == "VLESS":

                if security == "NON_TLS":
                    non_tls_vless.append(config)

                network = classify_vless(config)

                if network == "TCP":
                    tcp_configs.append(config)

                if network == "HTTP":
                    http_configs.append(config)

    # ==================================================
    # MAIN PROTOCOL FILES
    # ==================================================

    for protocol in ALL_PROTOCOLS:

        configs = groups.get(protocol, [])

        path = os.path.join(
            OUTPUT,
            protocol.lower() + ".txt"
        )

        write_file(path, configs)

    # ==================================================
    # UNKNOWN / OTHER
    # ==================================================

    write_file(
        os.path.join(OUTPUT, "unknown.txt"),
        groups["UNKNOWN"]
    )

    write_file(
        os.path.join(OUTPUT, "other.txt"),
        groups["OTHER"]
    )

    # ==================================================
    # TLS FOLDER
    # ==================================================

    for protocol in ALL_PROTOCOLS:

        configs = tls_groups.get(protocol, [])

        if configs:

            filename = protocol.lower() + "-tls.txt"

            path = os.path.join(
                TLS_DIR,
                filename
            )

            write_file(path, configs)

    # ==================================================
    # VLESS SPECIAL FILES
    # ==================================================

    write_file(
        os.path.join(OUTPUT, "vless_reality.txt"),
        reality_configs
    )

    write_file(
        os.path.join(OUTPUT, "vless_non_tls.txt"),
        non_tls_vless
    )

    write_file(
        os.path.join(OUTPUT, "vless_tcp.txt"),
        tcp_configs
    )

    write_file(
        os.path.join(OUTPUT, "vless_http.txt"),
        http_configs
    )

    # ==================================================
    # ALL SORTED
    # ==================================================

    all_path = os.path.join(
        OUTPUT,
        "ALL_SORTED.txt"
    )

    with open(
        all_path,
        "w",
        encoding="utf-8"
    ) as file:

        for protocol, configs in groups.items():

            file.write(
                f"\n========== {protocol} ==========\n"
            )

            if configs:
                file.write("\n".join(configs) + "\n")

    # ==================================================
    # BASE64 ORIGINAL
    # ==================================================

    write_file(
        os.path.join(
            OUTPUT,
            "BASE64_ORIGINAL.txt"
        ),
        encoded_sources
    )

    # ==================================================
    # REPORT
    # ==================================================

    report_path = os.path.join(
        OUTPUT,
        "REPORT.txt"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("CONFIG SORTER PRO REPORT\n")
        file.write("========================\n\n")

        file.write(f"Input lines: {total}\n")
        file.write(f"Unique configs: {len(seen)}\n")
        file.write(f"Duplicates: {duplicates}\n")
        file.write(f"Base64 decoded: {decoded_count}\n")
        file.write(f"TLS configs: {tls_count}\n")
        file.write(f"Reality configs: {reality_count}\n")
        file.write(f"Unknown lines: {unknown_count}\n")

        file.write("\nPROTOCOLS\n")

        for protocol in ALL_PROTOCOLS:

            file.write(
                f"{protocol}: {len(groups.get(protocol, []))}\n"
            )

        file.write("\nTLS BREAKDOWN\n")

        for protocol in ALL_PROTOCOLS:

            file.write(
                f"{protocol}-TLS: "
                f"{len(tls_groups.get(protocol, []))}\n"
            )

        file.write("\nVLESS BREAKDOWN\n")

        file.write(f"Reality: {len(reality_configs)}\n")
        file.write(f"Non-TLS: {len(non_tls_vless)}\n")
        file.write(f"TCP: {len(tcp_configs)}\n")
        file.write(f"HTTP: {len(http_configs)}\n")

    # ==================================================
    # TERMINAL SUMMARY
    # ==================================================

    print("\n====================================")
    print("             COMPLETED")
    print("====================================")

    print("Input:", total)
    print("Unique:", len(seen))
    print("Duplicates:", duplicates)
    print("Base64 decoded:", decoded_count)
    print("TLS:", tls_count)
    print("Reality:", reality_count)
    print("Unknown:", unknown_count)

    print("\n--- PROTOCOLS ---")

    for protocol in ALL_PROTOCOLS:

        print(
            protocol + ":",
            len(groups.get(protocol, []))
        )

    print("\n--- TLS ---")

    for protocol in ALL_PROTOCOLS:

        count = len(tls_groups.get(protocol, []))

        if count:
            print(protocol + "-TLS:", count)

    print("\n--- VLESS ---")

    print("Reality:", len(reality_configs))
    print("Non-TLS:", len(non_tls_vless))
    print("TCP:", len(tcp_configs))
    print("HTTP:", len(http_configs))

    print("\nOUTPUT:")
    print(OUTPUT)

    print("\nTLS OUTPUT:")
    print(TLS_DIR)

    print("\nInput file cleared.")
    print("No ping or connection test performed.")


# ==================================================
# START + FINAL CLEANUP
# ==================================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print("\nProgram interrupted.")

    except Exception as error:

        print("\nERROR:", error)

    finally:

        # Always empty Nano input
        try:

            with open(
                INPUT,
                "w",
                encoding="utf-8"
            ):
                pass

        except OSError:
            pass

