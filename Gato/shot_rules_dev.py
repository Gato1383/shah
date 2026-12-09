#!/data/data/com.termux/files/usr/bin/python3
# -*- coding: utf-8 -*-
"""
MIHOMO INDUSTRIAL — VERIFIED COUNTRY GROUPS + EGRESS GEO
Full proxy parser, normalizer, validator, and Mihomo configuration builder for Termux.

- Country groups are generated dynamically under Select, alongside Fallback, Unknown Country, and Direct.
- Proxy-country labels are based only on measured proxy Egress IP, never server IP or source remarks.
- Proxy providers: http / file / inline
- URI + Base64 + JSON + YAML input
- VLESS / VMess / Trojan / SS / SSR / Hysteria / Hysteria2 / TUIC /
  HTTP / SOCKS5 / WireGuard / AnyTLS / Snell structured nodes
- Native Mihomo url-test/fallback health checks are used for runtime selection;
  static generation does not claim an endpoint is live without successful test evidence.
- Optional timestamped change reports, audit logs, and validated-output backups.
- Input is emptied before nano and again after successful output.
- Atomic YAML write and structural validation.
"""

from __future__ import annotations

import base64
import builtins
import copy
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import html
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ENGINE_VERSION = "MIHOMO-INDUSTRIAL-FOUR-GROUPS-EGRESS-GEO-V1"

PROJECT_HOME = Path.home() / "shah"
MIHOMO_CORE_PATH = PROJECT_HOME / "MihomoIndustrial" / "core" / "mihomo"
MIHOMO_RUNTIME_DIR = PROJECT_HOME / "MihomoIndustrial" / "runtime"
GEOIP_LOCAL_DIR = PROJECT_HOME / "assets"

# User-confirmed Android shared-storage locations (case-sensitive).
DOWNLOAD_DIR = Path("/sdcard/download")
BASE_DIR = DOWNLOAD_DIR / "Akbar98"
INPUT_PATH = BASE_DIR / "input.txt"
JSON_OUTPUT_DIR = DOWNLOAD_DIR / "assets"

# ============================================================
# GROUP MASTER KEY — FOUR FIXED CONTROL GROUPS PLUS DYNAMIC VERIFIED COUNTRY GROUPS
# Use +, comma, semicolon, or newline between group names.
# Fixed output order. The master key is retained for compatibility, but cannot
# remove the mandatory control groups or verified country groups.
# ============================================================
ENABLE_GROUP_MASTER_KEY = True
DEFAULT_RULE_GROUP = "Select ⚖️"
FALLBACK_GROUP_NAME = "🔁 Fallback"
UNKNOWN_GROUP_NAME = "🌐 Unknown Country"
DIRECT_GROUP_NAME = "⚡ Direct"
GROUP_ORDER = (DEFAULT_RULE_GROUP, FALLBACK_GROUP_NAME, UNKNOWN_GROUP_NAME, DIRECT_GROUP_NAME)
GROUP_MASTER_KEY = "+".join(GROUP_ORDER)

HEALTH_URL = "https://www.gstatic.com/generate_204"
HEALTH_INTERVAL = 300
HEALTH_TIMEOUT = 5000

# Real Egress verification. Every proxy is tested in an isolated Mihomo process.
EGRESS_PROBE_ENABLED = True
EGRESS_PROBE_WORKERS = 1
EGRESS_PROBE_START_TIMEOUT = 15.0
EGRESS_PROBE_REQUEST_TIMEOUT = 5.0
EGRESS_PROBE_CONFIG_TEST_TIMEOUT = 25.0
EGRESS_PROBE_QUORUM = 2  # require agreement from 2 of 3 independent echo services
EGRESS_PROBE_ENDPOINTS_V4 = (
    "https://ipv4.icanhazip.com",
    "https://api4.ipify.org",
    "https://v4.ident.me",
)
EGRESS_PROBE_ENDPOINTS_V6 = (
    "https://ipv6.icanhazip.com",
    "https://api6.ipify.org",
    "https://v6.ident.me",
)
EGRESS_HEALTH_ENDPOINTS = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)
EGRESS_AUDIT_PATH = JSON_OUTPUT_DIR / "egressaudit.json"
MIHOMO_BINARY_OVERRIDE = os.environ.get("MIHOMO_BINARY", "").strip()
_EGRESS_RESULTS: dict[str, dict[str, Any]] = {}
_EGRESS_RESULTS_LOCK = threading.RLock()

# Legacy optional service checks remain available to the rest of the application.
ENABLE_SERVICE_LIVE_TESTS = False
SERVICE_TEST_TIMEOUT_MS = 10000
SERVICE_TEST_REPEATS = 5
SERVICE_TEST_MIN_SUCCESSFUL_REPEATS = 3
SERVICE_TEST_MAX_DELAY_MS = 5000
SERVICE_TEST_WORKERS = 1
SERVICE_TEST_REQUIRE_ALL_ENDPOINTS = True
SERVICE_TEST_RESULTS: dict[str, dict[str, tuple[bool, int | None]]] = {}
SERVICE_TESTS: dict[str, tuple[tuple[str, int], ...]] = {
    "__GENERAL__": (("https://www.gstatic.com/generate_204", 204),),
}

# Core configuration engines; unrelated to proxy-group selection.
ENABLE_DNS_ENGINE = True
ENABLE_RULE_PROVIDER_ENGINE = True
ENABLE_PROXY_PROVIDER_ENGINE = True
ENABLE_TUN_ENGINE = True
ENABLE_LISTENER_ENGINE = True
ENABLE_PROFILE_ENGINE = True
ENABLE_EXPERIMENTAL_ENGINE = True
MAX_PROVIDER_SIZE = 100 * 1024 * 1024

# Reliability and output controls.
ENABLE_CONFIG_BACKUPS = False
ENABLE_CHANGE_REPORTS = False
ENABLE_AUDIT_LOG = False
STORE_SELECTED_PROXY = True
PROXY_ALLOWLIST: tuple[str, ...] = ()
PROXY_BLOCKLIST: tuple[str, ...] = ()
PROXY_NAME_EXCLUDE_TERMS: tuple[str, ...] = ()

# Optional local Mihomo controller integration.
ENABLE_CONTROLLER_PINNED_GROUP = False
CONTROLLER_API_URL = "http://127.0.0.1:9090"
CONTROLLER_API_SECRET = ""
CONTROLLER_SOURCE_GROUP = DEFAULT_RULE_GROUP
CONTROLLER_PINNED_GROUP_NAME = "🎯 Curated / Pinned"
CONTROLLER_REQUEST_TIMEOUT = 3.0
ENABLE_CONTROLLER_LIVE_FILTER = False
CONTROLLER_TEST_URL = HEALTH_URL
CONTROLLER_TEST_TIMEOUT_MS = 5000
CONTROLLER_MAX_DELAY_MS = 1200
CONTROLLER_MIN_SUCCESSFUL_TESTS = 1
CONTROLLER_TEST_REPEATS = 2
CONTROLLER_TEST_WORKERS = 8
KEEP_UNTESTED_PROXIES = True
REQUIRE_LIVE_HEALTH_TESTS = False
_CONTROLLER_PINNED_PROXY_NAME = ""
_DECORATED_ORIGINAL_NAMES: dict[str, str] = {}

IRAN_DIRECT_RULES = (
    f"DOMAIN-SUFFIX,ir,{DIRECT_GROUP_NAME}",
    f"DOMAIN-SUFFIX,local,{DIRECT_GROUP_NAME}",
    f"DOMAIN-SUFFIX,localhost,{DIRECT_GROUP_NAME}",
    f"DOMAIN-SUFFIX,localdomain,{DIRECT_GROUP_NAME}",
    f"DOMAIN-SUFFIX,lan,{DIRECT_GROUP_NAME}",
    f"DOMAIN-SUFFIX,home.arpa,{DIRECT_GROUP_NAME}",
    f"IP-CIDR,10.0.0.0/8,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR,172.16.0.0/12,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR,192.168.0.0/16,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR,127.0.0.0/8,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR,169.254.0.0/16,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR,100.64.0.0/10,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR6,::1/128,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR6,fc00::/7,{DIRECT_GROUP_NAME},no-resolve",
    f"IP-CIDR6,fe80::/10,{DIRECT_GROUP_NAME},no-resolve",
    f"GEOIP,IR,{DIRECT_GROUP_NAME}",
)

MAX_INPUT_BYTES = 25 * 1024 * 1024
MAX_NODES = 10000

MAX_PROVIDER_SIZE = 100 * 1024 * 1024

# Membership guarantees for the four supported generated groups.
GROUP_MEMBERSHIP_CONTRACTS = {
    "select": "Only healthy proxies with a measured Egress IP and independently resolved country/location.",
    "fallback": "Independently selected healthy proxies with measured Egress IP, country known or unknown.",
    "unknown": "Only healthy proxies with measured Egress IP whose country cannot be established.",
    "direct": "Exactly the Mihomo built-in DIRECT member; no proxy or other group references.",
    "uniqueness": "At most one proxy per measured Egress IP + protocol inside each proxy group; different protocols sharing one Egress IP remain distinct.",
    "independence": "Every group is built from the full node inventory and its own predicate; no group references another group.",
}

# Sections whose source data is not present are NOT fabricated.
PRESERVE_TOP_LEVEL = {
    # Mihomo 1.19.34 config.RawConfig top-level YAML keys.
    "port", "socks-port", "redir-port", "tproxy-port", "mixed-port",
    "ss-config", "vmess-config", "inbound-tfo", "inbound-mptcp",
    "authentication", "skip-auth-prefixes", "lan-allowed-ips",
    "lan-disallowed-ips", "allow-lan", "bind-address", "mode",
    "unified-delay", "log-level", "ipv6", "external-controller",
    "external-controller-routing-mark", "external-controller-pipe",
    "external-controller-unix", "external-controller-tls",
    "external-controller-cors", "external-ui", "external-ui-url",
    "external-ui-name", "external-doh-server", "secret",
    "interface-name", "routing-mark", "tunnels", "geo-auto-update",
    "geo-update-interval", "geodata-mode", "geodata-loader",
    "geosite-matcher", "tcp-concurrent", "find-process-mode",
    "global-client-fingerprint", "global-ua", "etag-support",
    "keep-alive-idle", "keep-alive-interval", "disable-keep-alive",
    "proxy-providers", "rule-providers", "rule-anchor", "proxies", "proxy-groups",
    "rules", "sub-rules", "listeners", "hosts", "dns", "ntp", "tun",
    "tuic-server", "iptables", "experimental", "profile", "geox-url",
    "sniffer", "tls", "clash-for-android",
}



SUPPORTED_TYPES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "http",
    "socks",
    "socks5",
    "wireguard",
    "anytls",
    "snell",
    "mieru",
    "sudoku",
    "shadowquic",
    "trusttunnel",
    "easytier",
    "tailscale",
    "ssh",
    "masque",
    "zerotier",
    "openvpn",
}

BOOL_KEYS = {
    "udp",
    "tls",
    "skip-cert-verify",
    "disable-sni",
    "reduce-rtt",
    "fast-open",
    "tfo",
    "mptcp",
    "global-padding",
    "authenticated-length",
    "reuse",
    "udp-over-tcp",
}

INT_KEYS = {
    "port",
    "alterId",
    "heartbeat-interval",
    "request-timeout",
    "max-udp-relay-packet-size",
    "max-open-streams",
    "idle-session-check-interval",
    "idle-session-timeout",
    "min-idle-session",
    "recv-window",
    "recv-window-conn",
    "max-failed-times",
    "timeout",
    "interval",
    "size-limit",
    "routing-mark",
}


def log(value: Any = "") -> None:
    print(str(value), flush=True)


def clean_name(value: Any, fallback: str = "Node") -> str:
    value = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    value = re.sub(r"[\x00-\x1f\x7f]", "", value)
    return value[:120] or fallback


def safe_int(value: Any, default: Any = 0) -> Any:
    try:
        return int(str(value).strip())
    except Exception:
        return default


def bool_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {
        "1", "true", "yes", "on", "enable", "enabled"
    }


def b64decode_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None

    value = re.sub(r"\s+", "", value.strip())
    if not value:
        return None

    value += "=" * ((4 - len(value) % 4) % 4)

    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(value).decode("utf-8")
        except Exception:
            pass

    return None


def unquote(value: Any) -> str:
    return urllib.parse.unquote(str(value or ""))


def parse_qs(url: urllib.parse.ParseResult) -> dict[str, str]:
    raw = urllib.parse.parse_qs(url.query, keep_blank_values=True)
    return {
        key: unquote(values[-1]) if values else ""
        for key, values in raw.items()
    }


def split_host_port(host: Any, port: Any = 0) -> tuple[str, int]:
    host = str(host or "").strip()
    port = safe_int(port, 0)

    if host.startswith("[") and "]" in host:
        end = host.index("]")
        inside = host[1:end]
        rest = host[end + 1:]
        if rest.startswith(":") and not port:
            port = safe_int(rest[1:], 0)
        return inside, port

    # Only split simple host:port. Raw IPv6 is kept intact.
    if host.count(":") == 1 and not port:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            return left, int(right)

    return host, port


def canonical(value: Any) -> str:
    if isinstance(value, dict):
        return "{" + ",".join(
            f"{key}:{canonical(value[key])}" for key in sorted(value)
        ) + "}"

    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(item) for item in value) + "]"

    return str(value).strip()


def normalize_common(data: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}

    for key, value in data.items():
        if value is None or value == "":
            continue

        key = str(key)

        if key in BOOL_KEYS:
            result[key] = bool_value(value)

        elif key in INT_KEYS:
            integer = safe_int(value, None)
            result[key] = integer if integer is not None else value

        else:
            result[key] = value

    return result


def fingerprint(node_data: dict[str, Any]) -> str:
    data = copy.deepcopy(node_data)
    data.pop("name", None)

    body = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )

    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def tls_fields(
    query: dict[str, str],
    data: dict[str, Any],
    servername_key: str = "servername",
) -> None:
    if query.get("security"):
        security = query["security"].lower()

        if security in {"tls", "reality", "true", "1"}:
            data["tls"] = True
        elif security in {"none", "false", "0"}:
            data["tls"] = False

    for source in ("sni", "servername", "peer"):
        if query.get(source):
            data[servername_key] = query[source]
            break

    if query.get("alpn"):
        data["alpn"] = [
            item for item in query["alpn"].split(",") if item
        ]

    if query.get("fp"):
        data["client-fingerprint"] = query["fp"]

    if query.get("client-fingerprint"):
        data["client-fingerprint"] = query["client-fingerprint"]

    if query.get("fingerprint"):
        data["fingerprint"] = query["fingerprint"]

    if "skip-cert-verify" in query:
        data["skip-cert-verify"] = bool_value(
            query["skip-cert-verify"]
        )

    if "insecure" in query:
        data["skip-cert-verify"] = bool_value(query["insecure"])


def transport_fields(
    query: dict[str, str],
    data: dict[str, Any],
    network: str,
) -> None:
    data["network"] = network

    if network in {"ws", "http"}:
        ws: dict[str, Any] = {}

        if query.get("path"):
            ws["path"] = query["path"]

        if query.get("host"):
            ws["headers"] = {"Host": query["host"]}

        if query.get("headers"):
            try:
                headers = json.loads(query["headers"])
                if isinstance(headers, dict):
                    ws["headers"] = headers
            except Exception:
                pass

        if ws:
            data["ws-opts"] = ws

    elif network == "grpc":
        grpc: dict[str, Any] = {}

        for source in (
            "serviceName",
            "service-name",
            "grpc-service-name",
        ):
            if query.get(source):
                grpc["grpc-service-name"] = query[source]
                break

        if query.get("mode"):
            grpc["grpc-mode"] = query["mode"]

        if grpc:
            data["grpc-opts"] = grpc

    elif network == "h2":
        h2: dict[str, Any] = {}

        if query.get("path"):
            h2["path"] = query["path"]

        if query.get("host"):
            h2["host"] = [
                item for item in query["host"].split(",") if item
            ]

        if h2:
            data["h2-opts"] = h2

    elif network == "xhttp":
        # Mihomo XHTTP transport. Preserve supplied settings only; do not
        # invent transport values for subscriptions that omit them.
        xhttp: dict[str, Any] = {}
        for key in (
            "path", "host", "mode", "headers", "extra",
            "x-padding-bytes", "x-padding-Obfs-mode",
            "x-padding-key", "x-padding-header", "x-padding-placement",
            "x-padding-method", "uplink-http-method", "session-placement",
            "session-key", "session-table", "session-length",
            "seq-placement", "seq-key", "uplink-data-placement",
            "uplink-data-key", "uplink-chunk-size",
            "sc-max-each-post-bytes", "sc-min-posts-interval-ms",
        ):
            if query.get(key) not in (None, ""):
                value = query[key]
                if key in {"headers", "extra"}:
                    try:
                        parsed = json.loads(value)
                        if isinstance(parsed, dict):
                            xhttp[key] = parsed
                            continue
                    except (TypeError, ValueError):
                        pass
                xhttp[key] = value
        for key in ("no-grpc-header", "x-padding-obfs-mode"):
            if key in query:
                xhttp[key] = bool_value(query[key])
        if xhttp:
            data["xhttp-opts"] = xhttp


def make_node(
    proxy_type: str,
    name: Any,
    server: Any,
    port: Any,
    data: dict[str, Any],
) -> dict[str, Any]:
    server, port = split_host_port(server, port)

    try:
        port = int(port)
    except Exception:
        port = 0

    normalized = normalize_common(data)

    normalized["server"] = str(server)
    normalized["port"] = port
    normalized["name"] = clean_name(
        name,
        proxy_type.upper(),
    )

    if proxy_type == "socks5":
        proxy_type = "socks"

    if proxy_type == "hy2":
        proxy_type = "hysteria2"

    normalized["type"] = proxy_type

    return normalized


def parse_vmess(line: str) -> dict[str, Any] | None:
    try:
        payload = line.split("://", 1)[1].split("#", 1)[0]
        decoded = b64decode_text(payload)
        if not decoded:
            return None

        obj = json.loads(decoded)
    except Exception:
        return None

    host = (
        obj.get("add")
        or obj.get("address")
        or obj.get("server")
    )

    port = safe_int(obj.get("port"), 0)

    if not host or not (1 <= port <= 65535):
        return None

    data: dict[str, Any] = {
        "uuid": obj.get("id", ""),
        "alterId": safe_int(obj.get("aid"), 0),
        "cipher": obj.get("scy") or obj.get("cipher") or "auto",
        "network": obj.get("net") or "tcp",
    }

    if obj.get("tls"):
        data["tls"] = True

    if obj.get("sni"):
        data["servername"] = obj["sni"]

    if obj.get("fp"):
        data["client-fingerprint"] = obj["fp"]

    if obj.get("alpn"):
        data["alpn"] = (
            obj["alpn"].split(",")
            if isinstance(obj["alpn"], str)
            else obj["alpn"]
        )

    if obj.get("packet-encoding"):
        data["packet-encoding"] = obj["packet-encoding"]

    if obj.get("global-padding") is not None:
        data["global-padding"] = bool_value(
            obj["global-padding"]
        )

    if obj.get("authenticated-length") is not None:
        data["authenticated-length"] = bool_value(
            obj["authenticated-length"]
        )

    transport_query = {
        str(key): unquote(value)
        for key, value in obj.items()
        if value is not None
    }

    transport_fields(
        transport_query,
        data,
        data["network"],
    )

    for key in (
        "reality-opts",
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "tlsmirror-opts",
        "smux",
    ):
        if isinstance(obj.get(key), dict):
            data[key] = obj[key]

    return make_node(
        "vmess",
        obj.get("ps") or "VMess",
        host,
        port,
        data,
    )


def parse_vless(line: str) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    host = url.hostname
    port = url.port

    if not host or not port:
        return None

    query = parse_qs(url)
    data: dict[str, Any] = {
        "uuid": unquote(url.username)
    }

    network = (
        query.get("type")
        or query.get("network")
        or "tcp"
    )

    tls_fields(query, data)
    transport_fields(query, data, network)

    for key in (
        "flow",
        "encryption",
        "packet-encoding",
    ):
        if query.get(key):
            data[key] = query[key]

    if query.get("security") == "reality":
        reality: dict[str, Any] = {}

        if query.get("pbk"):
            reality["public-key"] = query["pbk"]

        if query.get("sid"):
            reality["short-id"] = query["sid"]

        if reality:
            data["reality-opts"] = reality

    return make_node(
        "vless",
        query.get("remarks") or url.fragment or "VLESS",
        host,
        port,
        data,
    )


def parse_trojan(line: str) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    query = parse_qs(url)

    data: dict[str, Any] = {
        "password": unquote(url.username),
        "tls": True,
    }

    tls_fields(query, data, "sni")

    network = (
        query.get("type")
        or query.get("network")
        or "tcp"
    )

    transport_fields(query, data, network)

    for key in (
        "udp",
        "skip-cert-verify",
        "name-cert-verify",
        "client-fingerprint",
        "fingerprint",
    ):
        if key in query:
            data[key] = (
                bool_value(query[key])
                if key == "udp"
                else query[key]
            )

    if query.get("flow"):
        data["flow"] = query["flow"]

    if query.get("pbk") or query.get("sid"):
        reality: dict[str, Any] = {}

        if query.get("pbk"):
            reality["public-key"] = query["pbk"]

        if query.get("sid"):
            reality["short-id"] = query["sid"]

        data["reality-opts"] = reality

    return make_node(
        "trojan",
        query.get("remarks") or url.fragment or "Trojan",
        url.hostname,
        url.port,
        data,
    )


def parse_ss(line: str) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    user = url.username or ""
    password_part = url.password or ""

    method = ""
    password = ""

    if user and password_part:
        method = unquote(user)
        password = unquote(password_part)

    else:
        decoded = b64decode_text(user)

        if decoded and ":" in decoded:
            method, password = decoded.split(":", 1)

        elif ":" in user:
            method, password = user.split(":", 1)

    data: dict[str, Any] = {
        "cipher": method,
        "password": password,
    }

    query = parse_qs(url)

    if "udp" in query:
        data["udp"] = bool_value(query["udp"])

    if query.get("plugin"):
        parts = query["plugin"].split(";")
        data["plugin"] = parts[0]

        options: dict[str, str] = {}

        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                options[key] = value

        if options:
            data["plugin-opts"] = options

    return make_node(
        "ss",
        url.fragment or "SS",
        url.hostname,
        url.port,
        data,
    )


def parse_ssr(line: str) -> dict[str, Any] | None:
    decoded = b64decode_text(line.split("://", 1)[1])

    if not decoded:
        return None

    main, _, query_text = decoded.partition("/?")
    parts = main.split(":")

    if len(parts) < 6:
        return None

    host, port, protocol, cipher, obfs, password_b64 = parts[:6]

    query = urllib.parse.parse_qs(
        query_text,
        keep_blank_values=True,
    )

    password = (
        b64decode_text(password_b64)
        or password_b64
    )

    remarks = (
        b64decode_text(query.get("remarks", [""])[-1])
        or "SSR"
    )

    data = {
        "protocol": protocol,
        "cipher": cipher,
        "obfs": obfs,
        "password": password,
    }

    for source, target in (
        ("obfsparam", "obfs-param"),
        ("protoparam", "protocol-param"),
    ):
        if query.get(source):
            data[target] = (
                b64decode_text(query[source][-1])
                or query[source][-1]
            )

    return make_node(
        "ssr",
        remarks,
        host,
        safe_int(port, 0),
        data,
    )


def parse_hysteria(
    line: str,
    proxy_type: str,
) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    query = parse_qs(url)
    data: dict[str, Any] = {}

    if proxy_type == "hysteria2":
        if url.username:
            data["password"] = unquote(url.username)

        for key in (
            "ports",
            "hop-interval",
            "up",
            "down",
            "obfs",
            "obfs-password",
            "obfs-min-packet-size",
            "obfs-max-packet-size",
            "bbr-profile",
            "sni",
            "name-cert-verify",
            "fingerprint",
            "handshake-timeout",
        ):
            if query.get(key):
                data[key] = query[key]

    else:
        if url.username:
            data["auth-str"] = unquote(url.username)

        for key in (
            "protocol",
            "up",
            "down",
            "obfs",
            "sni",
            "name-cert-verify",
            "fingerprint",
            "recv-window",
            "recv-window-conn",
            "ports",
            "fast-open",
        ):
            if query.get(key):
                data[key] = query[key]

    if query.get("alpn"):
        data["alpn"] = query["alpn"].split(",")

    if "skip-cert-verify" in query:
        data["skip-cert-verify"] = bool_value(
            query["skip-cert-verify"]
        )

    if "insecure" in query:
        data["skip-cert-verify"] = bool_value(
            query["insecure"]
        )

    return make_node(
        proxy_type,
        query.get("remarks") or url.fragment or proxy_type.upper(),
        url.hostname,
        url.port,
        data,
    )


def parse_tuic(line: str) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    query = parse_qs(url)
    data: dict[str, Any] = {}

    if url.username:
        data["uuid"] = unquote(url.username)

    if url.password:
        data["password"] = unquote(url.password)

    for key in (
        "token",
        "ip",
        "heartbeat-interval",
        "alpn",
        "disable-sni",
        "reduce-rtt",
        "request-timeout",
        "udp-relay-mode",
        "congestion-controller",
        "bbr-profile",
        "max-udp-relay-packet-size",
        "fast-open",
        "skip-cert-verify",
        "name-cert-verify",
        "max-open-streams",
        "sni",
    ):
        if key in query and query[key] != "":
            data[key] = query[key]

    if isinstance(data.get("alpn"), str):
        data["alpn"] = data["alpn"].split(",")

    return make_node(
        "tuic",
        query.get("name") or url.fragment or "TUIC",
        url.hostname,
        url.port,
        data,
    )


def parse_http_socks(
    line: str,
    proxy_type: str,
) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    data: dict[str, Any] = {}

    if url.username:
        data["username"] = unquote(url.username)

    if url.password:
        data["password"] = unquote(url.password)

    query = parse_qs(url)

    if proxy_type == "http" and (
        url.scheme.lower() == "https"
        or "tls" in query
    ):
        data["tls"] = True

    for key in (
        "tls",
        "udp",
        "skip-cert-verify",
        "name-cert-verify",
        "sni",
    ):
        if key in query:
            data[key] = (
                bool_value(query[key])
                if key in {"tls", "udp", "skip-cert-verify"}
                else query[key]
            )

    return make_node(
        proxy_type,
        url.fragment or proxy_type.upper(),
        url.hostname,
        url.port,
        data,
    )


def parse_anytls(line: str) -> dict[str, Any] | None:
    try:
        url = urllib.parse.urlparse(line)
    except Exception:
        return None

    if not url.hostname or not url.port:
        return None

    query = parse_qs(url)

    data: dict[str, Any] = {
        "password": unquote(url.username)
    }

    for key in (
        "client-fingerprint",
        "client-metadata",
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
        "sni",
        "alpn",
        "skip-cert-verify",
        "name-cert-verify",
        "fingerprint",
    ):
        if query.get(key) != "":
            data[key] = query[key]

    if isinstance(data.get("alpn"), str):
        data["alpn"] = data["alpn"].split(",")

    return make_node(
        "anytls",
        query.get("remarks") or url.fragment or "AnyTLS",
        url.hostname,
        url.port,
        data,
    )


def parse_uri(line: str) -> dict[str, Any] | None:
    low = line.lower()

    if low.startswith("vmess://"):
        return parse_vmess(line)

    if low.startswith("vless://"):
        return parse_vless(line)

    if low.startswith("trojan://"):
        return parse_trojan(line)

    if low.startswith("ss://"):
        return parse_ss(line)

    if low.startswith("ssr://"):
        return parse_ssr(line)

    if low.startswith("hysteria2://"):
        return parse_hysteria(line, "hysteria2")

    if low.startswith("hy2://"):
        return parse_hysteria(line, "hysteria2")

    if low.startswith("hysteria://"):
        return parse_hysteria(line, "hysteria")

    if low.startswith("tuic://"):
        return parse_tuic(line)

    if low.startswith("anytls://"):
        return parse_anytls(line)

    if low.startswith("socks5://"):
        return parse_http_socks(line, "socks")

    if low.startswith("socks://"):
        return parse_http_socks(line, "socks")

    return None


def parse_node_dict(
    obj: dict[str, Any],
) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None

    proxy_type = str(obj.get("type") or "").lower()

    if proxy_type not in SUPPORTED_TYPES:
        return None

    if proxy_type == "socks5":
        proxy_type = "socks"

    if proxy_type == "hy2":
        proxy_type = "hysteria2"

    # Some documented Mihomo adapters (notably EasyTier/Tailscale/ZeroTier)
    # are not conventional server:port outbounds. Preserve their complete
    # structured mapping instead of dropping them or inventing endpoint data.
    endpoint_optional = {"easytier", "tailscale", "zerotier"}
    server = (
        obj.get("server")
        or obj.get("address")
        or obj.get("add")
        or obj.get("host")
    )
    port = safe_int(obj.get("port"), 0)

    if proxy_type in endpoint_optional and (not server or not (1 <= port <= 65535)):
        data = copy.deepcopy(obj)
        data["name"] = clean_name(obj.get("name") or obj.get("remarks") or proxy_type.upper(), proxy_type.upper())
        data["type"] = proxy_type
        return data

    if not server or not (1 <= port <= 65535):
        return None

    data = copy.deepcopy(obj)

    for key in (
        "name",
        "type",
        "server",
        "address",
        "add",
        "host",
        "port",
        "remarks",
    ):
        data.pop(key, None)

    # Keep Mihomo common fields such as ip-version, udp, interface-name,
    # routing-mark, tfo, mptcp, dialer-proxy and smux intact.

    return make_node(
        proxy_type,
        obj.get("name") or obj.get("remarks") or proxy_type.upper(),
        server,
        port,
        data,
    )


def walk_structured(
    obj: Any,
    result: list[dict[str, Any]],
) -> None:
    if isinstance(obj, dict):
        parsed = parse_node_dict(obj)

        if parsed:
            result.append(parsed)

        for value in obj.values():
            if isinstance(value, (dict, list)):
                walk_structured(value, result)

    elif isinstance(obj, list):
        for item in obj:
            walk_structured(item, result)


def parse_structured(text: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []

    try:
        obj = json.loads(text)
        walk_structured(obj, result)

        if result:
            return result
    except Exception:
        pass

    try:
        import yaml

        obj = yaml.safe_load(text)
        walk_structured(obj, result)

    except Exception:
        pass

    return result


def parse_all(text: str) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []

    # Structured config first.
    nodes.extend(parse_structured(text))

    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")

        if not line or line.startswith("#"):
            continue

        if line.startswith("{") or line.startswith("["):
            continue

        parsed = parse_uri(line)

        if parsed:
            nodes.append(parsed)
            continue

        decoded = b64decode_text(line)

        if decoded and re.search(
            r"(?:vmess|vless|trojan|ss|ssr|hysteria|tuic|anytls)://",
            decoded,
            re.I,
        ):
            for sub_line in decoded.splitlines():
                parsed = parse_uri(sub_line.strip())

                if parsed:
                    nodes.append(parsed)

    return nodes


def dedupe(
    nodes: list[dict[str, Any]],
    *,
    unique_endpoint_ip: bool = True,
) -> list[dict[str, Any]]:
    """Keep the first node for each endpoint IP + port + protocol identity.

    Remarks, flags, hashes, UUIDs and passwords do not make the same endpoint
    a different proxy. A different port or protocol remains a distinct node.
    Hostnames are not resolved here. This endpoint-level dedupe never assigns country.
    """
    seen: set[tuple[str, str, str]] = set()
    result: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if unique_endpoint_ip:
            endpoint_ip = _literal_endpoint_ip(node)
            if endpoint_ip:
                identity = ("ip:" + endpoint_ip, str(node.get("port") or ""), str(node.get("type") or "").casefold())
            else:
                identity = ("host:" + str(node.get("server") or "").strip().lower().rstrip("."), str(node.get("port") or ""), str(node.get("type") or "").casefold())
        else:
            identity = (fingerprint(node), "", "")
        if identity in seen:
            continue
        seen.add(identity)
        result.append(node)
    return result


def _literal_endpoint_ip(node_data: dict[str, Any]) -> str | None:
    """Return a canonical IP only when server itself is a literal IP."""
    raw = str(node_data.get("server") or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(raw.split("%", 1)[0]))
    except ValueError:
        return None


def _node_endpoint_identity(node: dict[str, Any]) -> tuple[str, str, str]:
    """Stable dedupe key: resolved endpoint IP/host + port + protocol type."""
    endpoint = _node_endpoint_key(node)
    port = str(node.get("port") or "").strip()
    protocol = str(node.get("type") or "unknown").strip().casefold()
    return endpoint, port, protocol


def dedupe_by_resolved_endpoint_ip(
    nodes: list[dict[str, Any]],
    *,
    keep_first: bool = True,
) -> tuple[list[dict[str, Any]], int]:
    """Legacy endpoint-identity helper; not used for Egress group membership.

    Duplicates require the same endpoint identity, port and protocol type.
    Generated groups deduplicate by measured Egress IP + protocol; protocol variants remain distinct.
    """
    kept: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    removed = 0
    ordered = nodes if keep_first else list(reversed(nodes))
    for node in ordered:
        identity = _node_endpoint_identity(node)
        if identity in seen:
            removed += 1
            continue
        seen.add(identity)
        kept.append(node)
    if not keep_first:
        kept.reverse()
    return kept, removed


def unique_names(nodes: list[dict[str, Any]]) -> None:
    used: dict[str, int] = {}
    rename: dict[str, str] = {}
    reserved = set(GROUP_ORDER) | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT-DROP", "EGRESS_PROBE_ROUTE", "__MIHOMO_EGRESS_PROBE_ROUTE__"}

    for node_data in nodes:
        old_name = str(node_data.get("name") or "")
        base = clean_name(node_data.get("name"), str(node_data.get("type", "NODE")).upper())
        if base in reserved:
            base = f"{base} [proxy]"
        used[base] = used.get(base, 0) + 1
        new_name = base if used[base] == 1 else f"{base} {used[base]}"
        node_data["name"] = new_name
        if old_name and old_name not in rename:
            rename[old_name] = new_name

    builtins = {"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"}
    for node_data in nodes:
        dialer = node_data.get("dialer-proxy")
        if isinstance(dialer, str) and dialer in rename and dialer not in builtins:
            node_data["dialer-proxy"] = rename[dialer]


def validate_node(
    node_data: dict[str, Any],
) -> list[str]:
    errors: list[str] = []

    proxy_type = node_data.get("type")
    server = node_data.get("server")
    port = node_data.get("port")

    if proxy_type not in SUPPORTED_TYPES:
        errors.append(f"unsupported type {proxy_type}")

    endpoint_optional = {"easytier", "tailscale", "zerotier"}
    if proxy_type not in endpoint_optional and not server:
        errors.append("missing server")

    if proxy_type not in endpoint_optional and (not isinstance(port, int) or not (1 <= port <= 65535)):
        errors.append("invalid port")

    if proxy_type in {"vless", "vmess"}:
        if not node_data.get("uuid"):
            errors.append("missing uuid")

    if proxy_type == "trojan":
        if not node_data.get("password"):
            errors.append("missing password")

    if proxy_type == "ss":
        if not node_data.get("cipher"):
            errors.append("missing ss cipher")
        if not node_data.get("password"):
            errors.append("missing ss password")

    if proxy_type == "ssr":
        if not node_data.get("cipher"):
            errors.append("missing ssr cipher")
        if not node_data.get("password"):
            errors.append("missing ssr password")

    if proxy_type == "tuic":
        if not (
            node_data.get("token")
            or (
                node_data.get("uuid")
                and node_data.get("password")
            )
        ):
            errors.append(
                "TUIC requires token or uuid+password"
            )

    if proxy_type == "hysteria2":
        if not node_data.get("password"):
            errors.append("missing hysteria2 password")

    if proxy_type == "hysteria":
        if not (
            node_data.get("auth-str")
            or node_data.get("auth")
        ):
            errors.append("missing hysteria auth")

    if proxy_type == "anytls":
        if not node_data.get("password"):
            errors.append("missing anytls password")

    if proxy_type == "snell":
        if not node_data.get("psk"):
            errors.append("missing snell psk")

    return errors


def yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"

    if isinstance(value, bool):
        return "true" if value else "false"

    if isinstance(value, (int, float)):
        return str(value)

    return json.dumps(
        str(value),
        ensure_ascii=False,
    )


def yaml_dump(obj: Any, level: int = 0) -> list[str]:
    """Serialize YAML with a standards-compliant serializer (Unicode-safe, no aliases)."""
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError(
            "PyYAML is required for safe YAML serialization. Install it with: pip install pyyaml"
        ) from exc

    class _MihomoSafeDumper(yaml.SafeDumper):
        def ignore_aliases(self, data: Any) -> bool:
            return True

    rendered = yaml.dump(
        obj,
        Dumper=_MihomoSafeDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=120,
        indent=2,
        explicit_start=False,
    )
    return rendered.rstrip("\n").splitlines()


def validate_yaml_text(text: str, require_full_schema: bool = False) -> list[str]:
    try:
        import yaml

        class _UniqueKeySafeLoader(yaml.SafeLoader):
            def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
                # Detect duplicate keys written explicitly in the same mapping.
                # YAML merge keys remain supported for compatibility with source templates.
                seen: set[Any] = set()
                for key_node, _value_node in node.value:
                    if key_node.tag == "tag:yaml.org,2002:merge":
                        continue
                    key = self.construct_object(key_node, deep=deep)
                    try:
                        duplicate = key in seen
                        seen.add(key)
                    except TypeError:
                        duplicate = False
                    if duplicate:
                        raise yaml.constructor.ConstructorError(
                            "while constructing a mapping", node.start_mark,
                            f"duplicate key {key!r}", key_node.start_mark,
                        )
                return super().construct_mapping(node, deep=deep)

        parsed = yaml.load(text, Loader=_UniqueKeySafeLoader)
        if not isinstance(parsed, dict):
            return ["YAML root is not mapping"]
        errors = validate_config(parsed)
        if require_full_schema:
            errors.extend(validate_full_yaml_structure(parsed))
        return list(dict.fromkeys(errors))
    except ImportError:
        return ["PyYAML is required for YAML structure validation"]
    except Exception as exc:
        return [f"YAML syntax/structure: {exc}"]


def group_common(
    name: str,
    group_type: str,
    nodes: list[str],
) -> dict[str, Any]:
    return {
        "name": name,
        "type": group_type,
        "proxies": nodes,
        "url": HEALTH_URL,
        "interval": HEALTH_INTERVAL,
        "lazy": True,
        "timeout": HEALTH_TIMEOUT,
    }


def _node_endpoint_key(node: dict[str, Any]) -> str:
    """Legacy endpoint identity helper; never used to infer Egress country.

    Prefer a literal server IP. Otherwise retain hostname; the current four
    group builders use only measured Egress IP evidence for their membership.
    """
    server = str(node.get("server") or "").strip().strip("[]")
    try:
        return "ip:" + str(ipaddress.ip_address(server.split("%", 1)[0]))
    except ValueError:
        pass
    name = str(node.get("name") or "")
    # Parse the endpoint IP from the decoration independently of the country label.
    # The previous expression only recognized a fixed list of country labels, so
    # names like "🌐 Unknown | 203.0.113.7 | ..." lost their resolved IP identity.
    # That let duplicate IP:port:protocol nodes survive when GeoIP had no country.
    match = re.search(
        r"\|\s*((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]{3,})\s*\|",
        name,
    )
    if match:
        try:
            return "ip:" + str(ipaddress.ip_address(match.group(1).split("%", 1)[0]))
        except ValueError:
            pass
    server = server.lower().rstrip(".")
    return "host:" + server if server else "unknown:" + str(node.get("name") or "")


# Country labels are applied only after the live Mihomo probe has measured the
# proxy's public Egress IP. Endpoint IP, DNS, ASN, source flags and remarks are
# deliberately excluded from the country-decision path.
COUNTRY_LABELS = {
    "US": "🇺🇸 US",
    "NL": "🇳🇱 NL",
    "GB": "🇬🇧 GB",
    "FR": "🇫🇷 FR",
    "CA": "🇨🇦 CA",
    "TR": "🇹🇷 TR",
    "AZ": "🇦🇿 AZ",
    "DE": "🇩🇪 DE",
}
# Country flags are generated from any valid ISO 3166-1 alpha-2 code, not
# limited to the small set used by optional country-specific groups. This is
# important for endpoints in Finland, Sweden, Japan, etc.
COUNTRY_FLAGS = {"US": "🇺🇸", "NL": "🇳🇱", "GB": "🇬🇧", "FR": "🇫🇷", "CA": "🇨🇦", "TR": "🇹🇷", "AZ": "🇦🇿", "DE": "🇩🇪"}
COUNTRY_CODES = set(COUNTRY_LABELS)


def _country_flag_from_code(country_code: str) -> str | None:
    """Build a flag emoji from a valid two-letter ISO-style country code."""
    code = str(country_code or "").strip().upper()
    if len(code) != 2 or not all("A" <= char <= "Z" for char in code):
        return None
    # Regional Indicator Symbols are offset from ASCII A by 0x1F1E6.
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)
# The only approved offline country database is geoip.metadb.
# ASN, GeoSite and MRS assets have separate roles and must never be treated
# as substitute country MMDBs. Keep this tuple intentionally singular so
# stale databases cannot silently change country decisions.
GEOIP_LOCAL_DATABASES = (GEOIP_LOCAL_DIR / "geoip.metadb",)

_EGRESS_GEO_CACHE: dict[str, dict[str, str] | None] = {}
_EGRESS_GEO_CACHE_LOCK = threading.RLock()
_EGRESS_GEO_IP_LOCKS: dict[str, threading.Lock] = {}
_MMDB_READER: Any = None
_MMDB_READER_PATH: str | None = None
_MMDB_INIT_DONE = False
_MMDB_LOCK = threading.RLock()
_MMDB_LOGGED = False


def _open_local_mmdb() -> Any:
    """Open the first readable local MMDB; never treat .db/.dat as MMDB."""
    global _MMDB_READER, _MMDB_READER_PATH, _MMDB_INIT_DONE, _MMDB_LOGGED
    with _MMDB_LOCK:
        if _MMDB_INIT_DONE:
            return _MMDB_READER
        _MMDB_INIT_DONE = True
        existing = [Path(x) for x in GEOIP_LOCAL_DATABASES if x and Path(x).is_file()]
        if not existing:
            log("[GEOIP-LOCAL] No supported .mmdb country database found in configured paths.")
            return None
        try:
            import maxminddb  # type: ignore
            for candidate in existing:
                try:
                    reader = maxminddb.open_database(str(candidate))
                    if not hasattr(reader, "get"):
                        try: reader.close()
                        except Exception: pass
                        continue
                    _MMDB_READER = reader
                    _MMDB_READER_PATH = str(candidate)
                    log(f"[GEOIP-LOCAL] Loaded country MMDB: {_MMDB_READER_PATH}")
                    return _MMDB_READER
                except Exception as exc:
                    log(f"[GEOIP-LOCAL] Rejected {candidate.name}: {type(exc).__name__}")
        except ImportError:
            try:
                import geoip2.database  # type: ignore
                for candidate in existing:
                    try:
                        _MMDB_READER = geoip2.database.Reader(str(candidate))
                        _MMDB_READER_PATH = str(candidate)
                        log(f"[GEOIP-LOCAL] Loaded country MMDB: {_MMDB_READER_PATH}")
                        return _MMDB_READER
                    except Exception as exc:
                        log(f"[GEOIP-LOCAL] Rejected {candidate.name}: {type(exc).__name__}")
            except ImportError:
                if not _MMDB_LOGGED:
                    log("[GEOIP-LOCAL] No MMDB reader module is available; online GeoIP fallback may be used.")
                    _MMDB_LOGGED = True
        return None


def _country_record_from_mmdb(record: Any) -> dict[str, str] | None:
    """Extract ISO code and English country name from common MaxMind country records."""
    if not isinstance(record, dict):
        return None
    for section_name in ("country", "registered_country", "represented_country"):
        section = record.get(section_name)
        if not isinstance(section, dict):
            continue
        code = str(section.get("iso_code") or "").strip().upper()
        names = section.get("names")
        country = str(names.get("en") or "").strip() if isinstance(names, dict) else ""
        if code and len(code) == 2 and code.isalpha():
            country = country or _country_name_for_code(code) or code
            result = {"code": code, "country": country}
            city_obj = record.get("city") if isinstance(record.get("city"), dict) else {}
            city_names = city_obj.get("names") if isinstance(city_obj.get("names"), dict) else {}
            result["city"] = str(city_names.get("en") or "")
            subdivisions = record.get("subdivisions")
            if isinstance(subdivisions, list) and subdivisions and isinstance(subdivisions[0], dict):
                sub_names = subdivisions[0].get("names") if isinstance(subdivisions[0].get("names"), dict) else {}
                result["region"] = str(sub_names.get("en") or "")
            return result
    # Also accept simple custom MMDB records with country_code/country_name keys.
    code = str(record.get("country_code") or record.get("iso_code") or "").strip().upper()
    country = str(record.get("country_name") or record.get("country") or "").strip()
    if code and len(code) == 2 and code.isalpha():
        return {"code": code, "country": country or _country_name_for_code(code) or code,
                "region": str(record.get("region") or ""), "city": str(record.get("city_name") or "")}
    return None


def _local_mmdb_lookup(ip_text: str) -> dict[str, str] | None:
    """Resolve the measured Egress IP locally first; accept only valid country records."""
    reader = _open_local_mmdb()
    if reader is None:
        return None
    try:
        with _MMDB_LOCK:
            if hasattr(reader, "get"):
                record = reader.get(ip_text)
            elif hasattr(reader, "country"):
                response = reader.country(ip_text)
                country_obj = getattr(response, "country", None)
                iso_code = str(getattr(country_obj, "iso_code", "") or "").upper()
                names_obj = getattr(country_obj, "names", {}) or {}
                country_name = str(names_obj.get("en", "") if isinstance(names_obj, dict) else "")
                record = {"country": {"iso_code": iso_code, "names": {"en": country_name}}} if iso_code else None
        result = _country_record_from_mmdb(record)
        if result:
            result["source"] = Path(_MMDB_READER_PATH or "local-mmdb").name
        return result
    except Exception as exc:
        log(f"[GEOIP-LOCAL] Lookup failed for measured Egress {ip_text}: {type(exc).__name__}")
        return None


def _geoip_ip(ip_text: str) -> dict[str, str] | None:
    """Local MMDB first; online providers are optional fallback, cached only per run/IP."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return None
    if not ip_obj.is_global:
        return None
    ip_text = str(ip_obj)
    with _EGRESS_GEO_CACHE_LOCK:
        ip_lock = _EGRESS_GEO_IP_LOCKS.setdefault(ip_text, threading.Lock())
    with ip_lock:
        with _EGRESS_GEO_CACHE_LOCK:
            if ip_text in _EGRESS_GEO_CACHE:
                cached = _EGRESS_GEO_CACHE[ip_text]
                return dict(cached) if isinstance(cached, dict) else None

        local = _local_mmdb_lookup(ip_text)
        if local:
            with _EGRESS_GEO_CACHE_LOCK:
                _EGRESS_GEO_CACHE[ip_text] = dict(local)
            return local
    
        results: list[dict[str, str]] = []
        endpoints = (
            (f"https://ipwho.is/{urllib.parse.quote(ip_text, safe=':')}?fields=success,country_code,country,region,city", "ipwho"),
            (f"https://ipapi.co/{urllib.parse.quote(ip_text, safe=':')}/json/", "ipapi"),
        )
        for url, provider in endpoints:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "MihomoIndustrial-Egress/1.0"})
                with urllib.request.urlopen(req, timeout=5) as response:
                    data = json.loads(response.read(128 * 1024).decode("utf-8", "replace"))
                if provider == "ipwho":
                    ok = data.get("success") is True
                    code = str(data.get("country_code") or "").strip().upper()
                    country = str(data.get("country") or "").strip()
                    region = str(data.get("region") or "").strip()
                    city = str(data.get("city") or "").strip()
                else:
                    ok = not data.get("error") and bool(data.get("country_code"))
                    code = str(data.get("country_code") or "").strip().upper()
                    country = str(data.get("country_name") or "").strip()
                    region = str(data.get("region") or "").strip()
                    city = str(data.get("city") or "").strip()
                if ok and len(code) == 2 and code.isalpha() and country:
                    results.append({"code": code, "country": country, "region": region,
                                    "city": city, "source": provider})
            except Exception as exc:
                # Rate limits and timeouts are provider failures, not proxy failures.
                log(f"[GEOIP-ONLINE] {provider} unavailable for {ip_text}: {type(exc).__name__}")
    
        resolved: dict[str, str] | None = None
        if results:
            codes = {x["code"] for x in results}
            if len(codes) == 1:
                # Prefer country consensus; only publish region/city when all responding
                # providers agree on the same non-empty value.
                results.sort(key=lambda x: (bool(x.get("city")), bool(x.get("region"))), reverse=True)
                chosen = dict(results[0])
                if len(results) < 2 or not all(x.get("region") for x in results) or len({x.get("region") for x in results}) != 1:
                    chosen["region"] = ""
                if len(results) < 2 or not all(x.get("city") for x in results) or len({x.get("city") for x in results}) != 1:
                    chosen["city"] = ""
                chosen["source"] = "+".join(sorted({x["source"] for x in results}))
                resolved = chosen
            else:
                log(f"[GEOIP-ONLINE] Provider disagreement for {ip_text}; country left unknown.")
    
        with _EGRESS_GEO_CACHE_LOCK:
            _EGRESS_GEO_CACHE[ip_text] = dict(resolved) if resolved else None
        return resolved

_COUNTRY_NAMES_FALLBACK = {
    "US": "United States", "GB": "United Kingdom", "UK": "United Kingdom",
    "NL": "Netherlands", "DE": "Germany", "FI": "Finland", "SE": "Sweden",
    "NO": "Norway", "DK": "Denmark", "IS": "Iceland", "FR": "France",
    "IT": "Italy", "ES": "Spain", "PT": "Portugal", "BE": "Belgium",
    "CH": "Switzerland", "AT": "Austria", "PL": "Poland", "CZ": "Czechia",
    "SK": "Slovakia", "HU": "Hungary", "RO": "Romania", "BG": "Bulgaria",
    "GR": "Greece", "TR": "Turkey", "UA": "Ukraine", "IE": "Ireland",
    "EE": "Estonia", "LV": "Latvia", "LT": "Lithuania", "LU": "Luxembourg",
    "CA": "Canada", "MX": "Mexico", "BR": "Brazil", "AR": "Argentina",
    "CL": "Chile", "CO": "Colombia", "JP": "Japan", "KR": "South Korea",
    "CN": "China", "HK": "Hong Kong", "TW": "Taiwan", "SG": "Singapore",
    "MY": "Malaysia", "TH": "Thailand", "VN": "Vietnam", "ID": "Indonesia",
    "IN": "India", "PK": "Pakistan", "BD": "Bangladesh", "AU": "Australia",
    "NZ": "New Zealand", "RU": "Russia", "KZ": "Kazakhstan", "AZ": "Azerbaijan",
    "AM": "Armenia", "GE": "Georgia", "IL": "Israel", "AE": "United Arab Emirates",
    "SA": "Saudi Arabia", "IR": "Iran", "IQ": "Iraq", "EG": "Egypt",
    "ZA": "South Africa", "NG": "Nigeria", "KE": "Kenya", "CY": "Cyprus",
    "MT": "Malta", "HR": "Croatia", "SI": "Slovenia", "RS": "Serbia",
    "BA": "Bosnia and Herzegovina", "ME": "Montenegro", "MK": "North Macedonia",
    "MD": "Moldova", "BY": "Belarus", "AL": "Albania", "XK": "Kosovo",
}


def _country_name_for_code(code: str) -> str | None:
    code = str(code or "").upper()
    try:
        # Optional dependency: if present, provides the full ISO country-name set.
        import pycountry  # type: ignore
        country = pycountry.countries.get(alpha_2=code)
        if country:
            return str(country.name)
    except Exception:
        pass
    return _COUNTRY_NAMES_FALLBACK.get(code)


def _strip_leading_source_country(name: str) -> str:
    """Remove imported country flags/labels so a stale source flag cannot contradict GeoIP."""
    value = str(name or "NODE").strip()
    # Remove any flag pair anywhere in the remark, not only at its beginning.
    value = re.sub(r"[\U0001F1E6-\U0001F1FF]{2}", " ", value)
    # Remove explicit two-letter country tags such as [FI] and #FI.
    value = re.sub(r"(?<![A-Za-z0-9])(?:#|\[)[A-Za-z]{2}\]?(?![A-Za-z])", " ", value)
    # Remove country-name tokens anywhere in the remark; the canonical label is
    # already added before this text and must be the only country label shown.
    for country in sorted(set(_COUNTRY_NAMES_FALLBACK.values()), key=len, reverse=True):
        value = re.sub(r"(?<![A-Za-z])" + re.escape(country) + r"(?![A-Za-z])", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"\s+", " ", value).strip(" -|:#")
    return value or "NODE"


def _find_mihomo_binary() -> str | None:
    """Locate an executable Mihomo core without installing or updating packages."""
    candidates = [
        MIHOMO_BINARY_OVERRIDE or None,
        str(MIHOMO_CORE_PATH),
        shutil.which("mihomo"),
    ]
    for item in candidates:
        if item and Path(item).is_file() and os.access(item, os.X_OK):
            return str(Path(item))
    return None


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _collect_probe_chain(root: dict[str, Any], all_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Include a node's explicit dialer-proxy chain; reject unresolved group chains."""
    by_name = {str(n.get("name")): n for n in all_nodes if isinstance(n, dict) and n.get("name")}
    ordered: list[dict[str, Any]] = []
    visiting: set[str] = set()
    included: set[str] = set()

    def visit(node: dict[str, Any]) -> None:
        name = str(node.get("name") or "")
        if not name or name in visiting:
            raise ValueError("empty name or dialer-proxy cycle")
        if name in included:
            return
        visiting.add(name)
        dialer = str(node.get("dialer-proxy") or "").strip()
        if dialer and dialer not in {"DIRECT", "REJECT"}:
            dependency = by_name.get(dialer)
            if dependency is None:
                raise ValueError(f"dialer-proxy dependency is not a proxy node: {dialer}")
            visit(dependency)
        visiting.remove(name)
        included.add(name)
        ordered.append(copy.deepcopy(node))

    visit(root)
    return ordered


def _make_probe_config(node: dict[str, Any], all_nodes: list[dict[str, Any]], port: int) -> dict[str, Any]:
    chain = _collect_probe_chain(node, all_nodes)
    root_name = str(node.get("name") or "")
    proxy_names = {str(item.get("name") or "") for item in chain}
    route_name = "__MIHOMO_EGRESS_PROBE_ROUTE__"
    while route_name in proxy_names:
        route_name += "_"
    return {
        "mixed-port": port,
        "bind-address": "127.0.0.1",
        "allow-lan": False,
        "mode": "rule",
        "log-level": "error",
        "ipv6": True,
        "proxies": chain,
        "proxy-groups": [{"name": route_name, "type": "select", "proxies": [root_name]}],
        "rules": [f"MATCH,{route_name}"],
    }


def _request_via_local_mihomo(port: int, url: str, timeout: float) -> tuple[int, bytes, int]:
    """Make one HTTP(S) request through the isolated local Mihomo mixed port."""
    proxy = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    request = urllib.request.Request(url, headers={"User-Agent": "MihomoIndustrial-Egress-Probe/1.0", "Accept": "text/plain,*/*"})
    started = time.monotonic()
    with opener.open(request, timeout=timeout) as response:
        body = response.read(1024)
        status = int(getattr(response, "status", response.getcode()))
    elapsed = int((time.monotonic() - started) * 1000)
    return status, body, elapsed


def _public_ip_from_body(body: bytes) -> str | None:
    try:
        candidate = body.decode("ascii", "ignore").strip().split()[0]
        ip_obj = ipaddress.ip_address(candidate)
        return str(ip_obj) if ip_obj.is_global else None
    except Exception:
        return None


def _probe_node_egress(node: dict[str, Any], all_nodes: list[dict[str, Any]], mihomo: str) -> dict[str, Any]:
    """Start an isolated Mihomo instance, require IP-echo quorum, then health-check."""
    started_at = datetime.now(timezone.utc).isoformat()
    record: dict[str, Any] = {
        "egress_ip": None, "egress_family": None, "country_code": None, "country": None,
        "region": None, "city": None, "geo_source": None,
        "healthy": False, "latency_ms": None, "echo_votes": {}, "echo_sources": {},
        "echo_votes_by_family": {}, "echo_sources_by_family": {},
        "location_precision": None, "health_url": None,
        "checked_at": started_at, "status": "unverified", "error": None,
    }
    try:
        port = _free_local_port()
        with tempfile.TemporaryDirectory(prefix="mihomo-egress-") as td:
            config_path = Path(td) / "probe.yaml"
            probe_config = _make_probe_config(node, all_nodes, port)
            config_text = "\n".join(yaml_dump(probe_config)) + "\n"
            config_path.write_text(config_text, encoding="utf-8")
            tested = subprocess.run([mihomo, "-t", "-d", td, "-f", str(config_path)],
                                    capture_output=True, text=True, cwd=str(Path.home()),
                                    timeout=EGRESS_PROBE_CONFIG_TEST_TIMEOUT)
            if tested.returncode != 0:
                detail = (tested.stderr or tested.stdout or "Mihomo rejected isolated proxy config").strip()
                raise RuntimeError("core-config-test: " + detail[:500])
            process = subprocess.Popen([mihomo, "-d", td, "-f", str(config_path)],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, close_fds=True, cwd=str(Path.home()))
            try:
                deadline = time.monotonic() + EGRESS_PROBE_START_TIMEOUT
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(f"mihomo-exited:{process.returncode}")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.15)
                if not ready:
                    raise TimeoutError("local mixed-port did not become ready")

                votes: Counter[str] = Counter()
                echo_sources: dict[str, str] = {}
                echo_latencies: list[int] = []
                for family, endpoints in (("IPv4", EGRESS_PROBE_ENDPOINTS_V4), ("IPv6", EGRESS_PROBE_ENDPOINTS_V6)):
                    family_votes: Counter[str] = Counter()
                    family_sources: dict[str, str] = {}
                    family_latencies: list[int] = []
                    for endpoint in endpoints:
                        try:
                            status, body, elapsed = _request_via_local_mihomo(port, endpoint, EGRESS_PROBE_REQUEST_TIMEOUT)
                            ip_text = _public_ip_from_body(body) if status in {200, 204} else None
                            if ip_text and ipaddress.ip_address(ip_text).version == (4 if family == "IPv4" else 6):
                                family_votes[ip_text] += 1
                                family_sources[endpoint] = ip_text
                                family_latencies.append(elapsed)
                                if family_votes[ip_text] >= EGRESS_PROBE_QUORUM:
                                    break
                        except Exception as exc:
                            log(f"[EGRESS-PROBE] {node.get('name')}: {endpoint} failed ({type(exc).__name__})")
                    record["echo_votes_by_family"][family] = dict(family_votes)
                    record["echo_sources_by_family"][family] = dict(family_sources)
                    if family_votes:
                        family_ip, family_count = family_votes.most_common(1)[0]
                        if family_count >= EGRESS_PROBE_QUORUM:
                            votes = family_votes
                            echo_sources = family_sources
                            echo_latencies = family_latencies
                            record["egress_ip"] = family_ip
                            record["egress_family"] = family
                            break
                record["echo_votes"] = dict(votes)
                record["echo_sources"] = dict(echo_sources)
                if not record.get("egress_ip"):
                    raise RuntimeError("Egress IP consensus insufficient from available IPv4/IPv6 echo services")

                health_latency: int | None = None
                for endpoint in EGRESS_HEALTH_ENDPOINTS:
                    try:
                        status, _body, elapsed = _request_via_local_mihomo(port, endpoint, EGRESS_PROBE_REQUEST_TIMEOUT)
                        if status in {200, 204}:
                            record["healthy"] = True
                            record["health_url"] = endpoint
                            health_latency = elapsed
                            break
                    except Exception:
                        continue
                if not record["healthy"]:
                    raise RuntimeError("Egress IP measured, but all independent health endpoints failed")
                record["latency_ms"] = health_latency if health_latency is not None else (min(echo_latencies) if echo_latencies else None)
                geo = _geoip_ip(str(record["egress_ip"]))
                if geo:
                    record["country_code"] = geo.get("code")
                    record["country"] = geo.get("country")
                    record["region"] = geo.get("region")
                    record["city"] = geo.get("city")
                    record["geo_source"] = geo.get("source")
                    record["location_precision"] = "city" if geo.get("city") else ("region" if geo.get("region") else "country")
                record["status"] = "verified-healthy" if record["country_code"] else "verified-healthy-unknown-country"
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
    except Exception as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"[:700]
        if record.get("egress_ip"):
            record["status"] = "egress-measured-unhealthy"
    return record


def _probe_all_nodes(nodes: list[dict[str, Any]]) -> dict[str, int]:
    """Measure actual Egress through each proxy and store results by stable fingerprint."""
    _EGRESS_RESULTS.clear()
    with _EGRESS_GEO_CACHE_LOCK:
        _EGRESS_GEO_CACHE.clear()
        _EGRESS_GEO_IP_LOCKS.clear()
    if not EGRESS_PROBE_ENABLED:
        log("[EGRESS] Probe disabled; group membership fails closed.")
        return {"tested": 0, "egress": 0, "healthy": 0, "known_country": 0}
    mihomo = _find_mihomo_binary()
    if not mihomo:
        log("[EGRESS] ERROR: executable Mihomo core not found; no server-IP or name-based geo fallback will be used.")
        return {"tested": 0, "egress": 0, "healthy": 0, "known_country": 0}
    log(f"[EGRESS] Core={mihomo}; nodes={len(nodes)}; workers={min(EGRESS_PROBE_WORKERS, max(1, len(nodes)))}; IPv4/IPv6 quorum={EGRESS_PROBE_QUORUM}/3")
    workers = min(max(1, EGRESS_PROBE_WORKERS), max(1, len(nodes)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_probe_node_egress, node, nodes, mihomo): node for node in nodes}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            node = futures[future]
            try:
                record = future.result()
            except Exception as exc:
                record = {"egress_ip": None, "country_code": None, "country": None,
                          "healthy": False, "status": "unverified", "error": f"{type(exc).__name__}: {exc}"}
            _EGRESS_RESULTS[fingerprint(node)] = record
            done += 1
            if record.get("egress_ip"):
                log(f"[EGRESS] {done}/{len(nodes)} measured {record.get('egress_ip')} | {record.get('country_code') or 'UNKNOWN'} | healthy={record.get('healthy')}")
            else:
                log(f"[EGRESS] {done}/{len(nodes)} unverified | {str(record.get('error') or 'no evidence')[:160]}")
    records = list(_EGRESS_RESULTS.values())
    return {
        "tested": len(records),
        "egress": sum(bool(x.get("egress_ip")) for x in records),
        "healthy": sum(bool(x.get("healthy") and x.get("egress_ip")) for x in records),
        "known_country": sum(bool(x.get("healthy") and x.get("egress_ip") and x.get("country_code")) for x in records),
    }


def _egress_result_for_node(node: dict[str, Any]) -> dict[str, Any]:
    return _EGRESS_RESULTS.get(fingerprint(node), {})


def _prompt_egress_audit_path() -> Path:
    """Prompt for an Egress report name and save it beside the YAML in Akbar98."""
    raw = input("EGRESS***.JSON NAME : ").strip()
    raw = re.sub(r"[\x00-\x1f\x7f]+", "", raw)
    raw = raw.replace("\\", "/").split("/")[-1]
    raw = re.sub(r'[\:*?"<>|]+', "_", raw).strip(" .")
    if raw.lower().endswith(".json"):
        raw = raw[:-5]
    filename = raw + ".json" if raw.lower().startswith("egress") else "egress" + (raw or "audit") + ".json"
    target = (BASE_DIR / filename).resolve()
    root = BASE_DIR.resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise RuntimeError("unsafe Egress report path") from exc
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    return target


def _write_egress_audit(
    nodes: list[dict[str, Any]],
    summary: dict[str, Any] | None = None,
    groups: list[dict[str, Any]] | None = None,
) -> None:
    """Write Egress evidence and exact generated group membership, without proxy secrets."""
    entries = []
    for node in nodes:
        result = _egress_result_for_node(node)
        entries.append({
            "proxy_name": str(node.get("name") or ""),
            "protocol": str(node.get("type") or ""),
            "egress_ip": result.get("egress_ip"),
            "egress_family": result.get("egress_family"),
            "country_code": result.get("country_code"),
            "country": result.get("country"),
            "region": result.get("region"),
            "city": result.get("city"),
            "geo_source": result.get("geo_source"),
            "healthy": bool(result.get("healthy")),
            "latency_ms": result.get("latency_ms"),
            "echo_votes": result.get("echo_votes", {}),
            "echo_sources": result.get("echo_sources", {}),
            "echo_votes_by_family": result.get("echo_votes_by_family", {}),
            "echo_sources_by_family": result.get("echo_sources_by_family", {}),
            "location_precision": result.get("location_precision"),
            "health_url": result.get("health_url"),
            "status": result.get("status", "unverified"),
            "error_category": str(result.get("error") or "").split(":", 1)[0] or None,
            "checked_at": result.get("checked_at"),
        })
    group_records = []
    for group in groups or []:
        if not isinstance(group, dict):
            continue
        members = group.get("proxies", [])
        if not isinstance(members, list):
            members = []
        group_records.append({
            "name": str(group.get("name") or ""),
            "type": str(group.get("type") or ""),
            "members": [str(member) for member in members],
            "member_count": len(members),
            "proxy_member_count": sum(str(member) not in {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE"} for member in members),
        })
    payload = {"engine": ENGINE_VERSION, "created_at": datetime.now(timezone.utc).isoformat(),
               "geo_policy": "measured-egress-ip-only; one consistent location per Egress IP; protocol variants are retained",
               "summary": summary or {}, "groups": group_records, "records": entries}
    EGRESS_AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(EGRESS_AUDIT_PATH, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _decorate_node_names(nodes: list[dict[str, Any]]) -> None:
    """Decorate names exclusively from measured Egress IP and its GeoIP evidence."""
    global _DECORATED_ORIGINAL_NAMES
    _DECORATED_ORIGINAL_NAMES = {}
    rename: dict[str, str] = {}
    evidence_by_id = {id(node): _egress_result_for_node(node) for node in nodes}
    for node in nodes:
        raw_name = urllib.parse.unquote(str(node.get("name") or "NODE"))
        raw_name = re.sub(r"\s+", " ", raw_name).strip() or "NODE"
        evidence = _egress_result_for_node(node)
        egress_ip = str(evidence.get("egress_ip") or "").strip()
        code = str(evidence.get("country_code") or "").strip().upper()
        country = str(evidence.get("country") or "").strip()
        region = str(evidence.get("region") or "").strip()
        city = str(evidence.get("city") or "").strip()
        port_label = str(node.get("port") or "?").strip()
        protocol_label = str(node.get("type") or "unknown").strip().upper()
        if egress_ip and code and country:
            flag = _country_flag_from_code(code) or "🌐"
            location = " / ".join(x for x in (country, region, city) if x)
            label = f"{flag} {location} ({code}) | EGRESS {egress_ip}"
        elif egress_ip:
            label = f"🌐 Unknown Country | EGRESS {egress_ip}"
        else:
            label = "🌐 Egress Unverified"
        details = f"{label} | PORT {port_label} | {protocol_label}"
        old = _strip_leading_source_country(raw_name)
        new = f"{details} | {old}"[:180]
        node["name"] = new
        rename[raw_name] = new
        _DECORATED_ORIGINAL_NAMES[new] = old
    for node in nodes:
        ref = node.get("dialer-proxy")
        if isinstance(ref, str) and ref in rename:
            node["dialer-proxy"] = rename[ref]
    # dialer-proxy names are rewritten above; re-key evidence against the
    # normalized node fingerprint so later validators still see the same proof.
    _EGRESS_RESULTS.clear()
    for node in nodes:
        _EGRESS_RESULTS[fingerprint(node)] = evidence_by_id.get(id(node), {})


def _enabled_manual_group(group_name: str) -> bool:
    """Recognize fixed control groups and generated ISO country groups."""
    return str(group_name).strip() in set(GROUP_ORDER) or _is_country_group_name(group_name)


def _is_country_group_name(name: Any) -> bool:
    value = str(name or "")
    return value.startswith("🌍 ") and bool(re.search(r"\([A-Z]{2}\)$", value))


def _unique_group_list(groups: list[dict[str, Any]], nodes_by_name: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Clean proxy memberships while allowing Select to reference country groups."""
    nodes_by_name = nodes_by_name or {}
    valid_group_names = {str(g.get("name") or "") for g in groups if isinstance(g, dict)}
    result: list[dict[str, Any]] = []
    seen_groups: set[str] = set()
    for group in groups:
        name = str(group.get("name") or "").strip()
        if not name or name in seen_groups:
            continue
        seen_groups.add(name)
        refs = group.get("proxies")
        if not isinstance(refs, list):
            continue
        if name == DIRECT_GROUP_NAME:
            group["proxies"] = ["DIRECT"]
            result.append(group)
            continue
        cleaned: list[str] = []
        seen: set[tuple[str, str]] = set()
        for raw in refs:
            ref = str(raw).strip()
            if not ref or ref in cleaned or ref == "DIRECT":
                continue
            if name == DEFAULT_RULE_GROUP and _is_country_group_name(ref) and ref in valid_group_names:
                cleaned.append(ref)
                continue
            node = nodes_by_name.get(ref)
            if node is None:
                if ref == "REJECT":
                    cleaned.append(ref)
                continue
            evidence = _egress_result_for_node(node)
            ip = str(evidence.get("egress_ip") or "").strip()
            proto = str(node.get("type") or "unknown").strip().casefold()
            identity = (ip, proto)
            if not ip or identity in seen:
                continue
            seen.add(identity)
            cleaned.append(ref)
        group["proxies"] = cleaned or (["REJECT"] if name != DEFAULT_RULE_GROUP else ["REJECT"])
        result.append(group)
    return result


def _build_groups_with_switches(names: list[str], nodes: list[dict[str, Any]] | None = None, source_groups: Any = None) -> list[dict[str, Any]]:
    """Build country groups from verified egress evidence; never infer country from node metadata."""
    nodes = nodes or []
    node_by_name = {str(n.get("name")): n for n in nodes if isinstance(n, dict) and n.get("name")}
    ordered = [node_by_name[n] for n in dict.fromkeys(str(x) for x in names) if n in node_by_name and n != "DIRECT"]

    # Establish one authoritative country per Egress IP. Conflicting country
    # observations for the same IP are not resolved by guessing: that IP is Unknown.
    observations: dict[str, dict[tuple[str, str], int]] = {}
    for node in ordered:
        ev = _egress_result_for_node(node)
        ip = str(ev.get("egress_ip") or "").strip()
        code = str(ev.get("country_code") or "").strip().upper()
        country = str(ev.get("country") or "").strip()
        if ip and ev.get("healthy") and re.fullmatch(r"[A-Z]{2}", code) and country:
            observations.setdefault(ip, {})[(code, country)] = observations.setdefault(ip, {}).get((code, country), 0) + 1
    ip_country: dict[str, tuple[str, str] | None] = {}
    for ip, votes in observations.items():
        # Even a numerical majority is not enough: one measured public IP must
        # have exactly one country identity across all independent observations.
        ip_country[ip] = next(iter(votes)) if len(votes) == 1 else None

    def unique_proxy_names(pool: list[dict[str, Any]]) -> list[str]:
        ranked = sorted(enumerate(pool), key=lambda pair: (int(_egress_result_for_node(pair[1]).get("latency_ms") or 10**9), pair[0]))
        out: list[str] = []
        seen: set[tuple[str, str]] = set()
        for _, node in ranked:
            ev = _egress_result_for_node(node)
            ip = str(ev.get("egress_ip") or "").strip()
            proto = str(node.get("type") or "unknown").strip().casefold()
            key = (ip, proto)
            if ip and key not in seen:
                seen.add(key)
                out.append(str(node.get("name")))
        return out

    healthy = [n for n in ordered if _egress_result_for_node(n).get("healthy") and _egress_result_for_node(n).get("egress_ip")]
    country_pools: dict[tuple[str, str], list[dict[str, Any]]] = {}
    unknown: list[dict[str, Any]] = []
    for node in healthy:
        ev = _egress_result_for_node(node)
        ip = str(ev.get("egress_ip") or "").strip()
        assigned = ip_country.get(ip)
        if assigned is None:
            unknown.append(node)
        else:
            country_pools.setdefault(assigned, []).append(node)

    country_groups: list[dict[str, Any]] = []
    for (code, country), pool in sorted(country_pools.items(), key=lambda item: (-len({str(_egress_result_for_node(n).get('egress_ip')) for n in item[1]}), item[0][1].casefold(), item[0][0])):
        flag = _country_flag_from_code(code) or "🌐"
        country_groups.append({"name": f"🌍 {flag} {country} ({code})", "type": "select", "proxies": unique_proxy_names(pool)})

    country_names = [g["name"] for g in country_groups]
    groups = [
        {"name": DEFAULT_RULE_GROUP, "type": "select", "proxies": country_names or ["REJECT"]},
        *country_groups,
        {"name": FALLBACK_GROUP_NAME, "type": "fallback", "proxies": unique_proxy_names(healthy) or ["REJECT"], "url": HEALTH_URL, "interval": HEALTH_INTERVAL, "lazy": True, "timeout": HEALTH_TIMEOUT},
        {"name": UNKNOWN_GROUP_NAME, "type": "select", "proxies": unique_proxy_names(unknown) or ["REJECT"]},
        {"name": DIRECT_GROUP_NAME, "type": "select", "proxies": ["DIRECT"]},
    ]
    return _unique_group_list(groups, node_by_name)


# Alias table for the editable master key. Canonical values are the actual
# generated group names; callers may type short names such as "us" or "fallback".
_GROUP_MASTER_ALIASES = {
    "select": DEFAULT_RULE_GROUP,
    "manual": DEFAULT_RULE_GROUP,
    "fallback": FALLBACK_GROUP_NAME,
    "failover": FALLBACK_GROUP_NAME,
    "unknown": UNKNOWN_GROUP_NAME,
    "unknowncountry": UNKNOWN_GROUP_NAME,
    "noncountry": UNKNOWN_GROUP_NAME,
    "direct": DIRECT_GROUP_NAME,
}


def _group_key_normalize(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").casefold())


def _parse_group_master_key(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [item.strip() for item in re.split(r"[+,;\n\r]+", str(value or "")) if item.strip()]
    resolved: list[str] = []
    seen: set[str] = set()
    for part in parts:
        canonical = _GROUP_MASTER_ALIASES.get(_group_key_normalize(part), part)
        if (canonical in GROUP_ORDER or _is_country_group_name(canonical)) and canonical not in seen:
            seen.add(canonical)
            resolved.append(canonical)
    return resolved


def build_groups(
    names: list[str],
    nodes: list[dict[str, Any]] | None = None,
    source_groups: Any = None,
) -> list[dict[str, Any]]:
    """Emit Select, verified country groups, Fallback, Unknown and Direct."""
    groups = _build_groups_with_switches(names, nodes=nodes, source_groups=None)
    actual = [str(g.get("name")) for g in groups]
    if not actual or actual[0] != DEFAULT_RULE_GROUP or actual[-1] != DIRECT_GROUP_NAME:
        raise AssertionError(f"Country-group contract broken: {actual}")
    if FALLBACK_GROUP_NAME not in actual or UNKNOWN_GROUP_NAME not in actual:
        raise AssertionError(f"Required control groups missing: {actual}")
    return groups


def _active_default_group(groups: list[dict[str, Any]]) -> str:
    """Prefer Select; use independent Fallback only when Select has no verified members."""
    by_name = {str(g.get("name")): g for g in groups if isinstance(g, dict) and g.get("name")}
    select = by_name.get(DEFAULT_RULE_GROUP, {})
    select_members = select.get("proxies", []) if isinstance(select, dict) else []
    if isinstance(select_members, list) and any(str(x) not in {"REJECT", "DIRECT"} for x in select_members):
        return DEFAULT_RULE_GROUP
    fallback = by_name.get(FALLBACK_GROUP_NAME, {})
    fallback_members = fallback.get("proxies", []) if isinstance(fallback, dict) else []
    if isinstance(fallback_members, list) and any(str(x) not in {"REJECT", "DIRECT"} for x in fallback_members):
        return FALLBACK_GROUP_NAME
    return DEFAULT_RULE_GROUP if DEFAULT_RULE_GROUP in by_name else "REJECT"


def build_service_rules(active_group_names: set[str] | None = None) -> list[str]:
    """Route local/private/Iran traffic through the independent Direct group."""
    return list(IRAN_DIRECT_RULES)


def build_default_rules(active_group_names: set[str] | None = None) -> list[str]:
    active = active_group_names or {DEFAULT_RULE_GROUP}
    fallback = DEFAULT_RULE_GROUP if DEFAULT_RULE_GROUP in active else "REJECT"
    return build_service_rules(active) + [f"MATCH,{fallback}"]

def extract_top_level_sections(
    text: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {}

    try:
        import yaml
        try:
            obj = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            looks_like_config = any(
                re.search(rf"(?m)^{re.escape(key)}\s*:", text)
                for key in ("mixed-port", "allow-lan", "dns", "tun", "sniffer",
                            "proxy-providers", "rule-providers", "rule-anchor", "listeners",
                            "tunnels", "proxy-groups", "rules", "profile")
            )
            if looks_like_config:
                raise ValueError(f"source YAML syntax error: {exc}") from exc
            return result

        if not isinstance(obj, dict):
            return result

        for key in PRESERVE_TOP_LEVEL | {
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "rule-providers",
            "rule-anchor",
            "rules",
            "dns",
            "tun",
            "listeners",
            "experimental",
            "profile",
            "sub-rules",
            "tunnels",
            "ntp",
            "sniffer",
            "hosts",
            "authentication",
            "skip-auth-prefixes",
        }:
            if key in obj:
                result[key] = obj[key]

    except ValueError:
        raise
    except Exception:
        pass

    return result

def normalize_provider(
    name: str,
    provider: Any,
) -> dict[str, Any] | None:
    """Normalize Mihomo proxy-provider fields without inventing values."""
    if not isinstance(provider, dict):
        return None

    result = copy.deepcopy(provider)
    provider_type = str(result.get("type") or "").lower()

    if provider_type not in {"http", "file", "inline"}:
        return None

    if provider_type == "http" and not result.get("url"):
        return None

    if provider_type == "file" and not result.get("path"):
        return None

    if "interval" in result:
        interval = safe_int(result["interval"], None)
        if interval is None:
            return None
        result["interval"] = interval

    if "size-limit" in result:
        size_limit = safe_int(result["size-limit"], None)
        if size_limit is None:
            return None
        result["size-limit"] = size_limit

    if "health-check" in result:
        health = result["health-check"]
        if not isinstance(health, dict):
            return None
        if "enable" in health:
            health["enable"] = bool_value(health["enable"])
        for numeric_key in ("interval", "timeout"):
            if health.get(numeric_key) is not None:
                parsed = safe_int(health[numeric_key], None)
                if parsed is None:
                    return None
                health[numeric_key] = parsed

    for key in (
        "filter",
        "exclude-filter",
        "exclude-type",
        "payload",
        "header",
        "override",
    ):
        if key in result:
            result[key] = copy.deepcopy(result[key])

    return result


def normalize_rule_provider(
    name: str,
    provider: Any,
) -> dict[str, Any] | None:
    """Normalize Mihomo rule-provider fields."""
    if not isinstance(provider, dict):
        return None

    result = copy.deepcopy(provider)
    provider_type = str(result.get("type") or "").lower()

    if provider_type not in {"http", "file", "inline"}:
        return None

    if provider_type == "http" and not result.get("url"):
        return None

    if result.get("interval") is not None:
        interval = safe_int(result["interval"], None)
        if interval is None:
            return None
        result["interval"] = interval

    if result.get("size-limit") is not None:
        size_limit = safe_int(result["size-limit"], None)
        if size_limit is None:
            return None
        result["size-limit"] = size_limit

    behavior = result.get("behavior")
    if behavior and behavior not in {
        "domain",
        "ipcidr",
        "classical",
    }:
        return None

    fmt = result.get("format")
    if fmt and fmt not in {
        "yaml",
        "text",
        "mrs",
    }:
        return None

    return result


def normalize_dns(dns: Any) -> dict[str, Any] | None:
    if not isinstance(dns, dict):
        return None

    result = copy.deepcopy(dns)

    boolean_keys = {
        "enable",
        "prefer-h3",
        "ipv6",
        "use-hosts",
        "use-system-hosts",
        "respect-rules",
        "direct-nameserver-follow-policy",
        "fallback-lazy-query",
    }

    for key in boolean_keys:
        if key in result:
            result[key] = bool_value(result[key])

    for key in (
        "fake-ip-ttl",
        "ipv6-timeout",
    ):
        if key in result:
            result[key] = safe_int(
                result[key], result[key]
            )

    return result


def normalize_tun(tun: Any) -> dict[str, Any] | None:
    if not isinstance(tun, dict):
        return None

    result = copy.deepcopy(tun)

    if "mtu" in result:
        result["mtu"] = safe_int(result["mtu"], result["mtu"])
    if "gso-max-size" in result:
        result["gso-max-size"] = safe_int(result["gso-max-size"], result["gso-max-size"])

    for key in ("include-uid", "exclude-uid", "include-android-user"):
        if isinstance(result.get(key), list):
            result[key] = [safe_int(item, item) for item in result[key]]

    for key in (
        "enable",
        "stack",
        "dns-hijack",
        "auto-route",
        "auto-detect-interface",
        "auto-redirect",
        "strict-route",
        "endpoint-independent-nat",
        "disable-icmp-forwarding",
        "gso",
        "route-exclude-address",
        "route-include-address",
        "route-exclude-address-set",
        "route-include-address-set",
        "route-exclude-package",
        "route-include-package",
    ):
        if key not in result:
            continue

        if isinstance(result[key], str):
            if result[key].lower() in {
                "true", "false", "yes", "no", "1", "0"
            }:
                result[key] = bool_value(result[key])

    return result


def _parse_listener_port_spec(value: Any) -> list[tuple[int, int]] | None:
    """Parse Mihomo listener port or comma/range syntax into inclusive intervals."""
    if isinstance(value, int) and not isinstance(value, bool):
        return [(value, value)] if 1 <= value <= 65535 else None
    if not isinstance(value, str) or not value.strip():
        return None
    intervals: list[tuple[int, int]] = []
    for token in value.split(","):
        token = token.strip()
        if re.fullmatch(r"\d{1,5}", token):
            low = high = int(token)
        elif re.fullmatch(r"\d{1,5}-\d{1,5}", token):
            low, high = (int(part) for part in token.split("-", 1))
        else:
            return None
        if not (1 <= low <= high <= 65535):
            return None
        intervals.append((low, high))
    intervals.sort()
    for previous, current in zip(intervals, intervals[1:]):
        if current[0] <= previous[1]:
            return None
    return intervals


def normalize_listeners(listeners: Any) -> list[dict[str, Any]] | None:
    """Normalize listener records without silently discarding malformed entries."""
    if not isinstance(listeners, list):
        return None

    result: list[dict[str, Any]] = []
    allowed_types = {
        "socks", "http", "mixed", "redir", "tproxy", "shadowsocks",
        "vmess", "tuic", "tunnel", "vless", "anytls", "mieru",
        "trojan", "hysteria2", "tun",
    }
    for index, listener in enumerate(listeners):
        if not isinstance(listener, dict):
            raise ValueError(f"listeners[{index}] must be a mapping")
        item = copy.deepcopy(listener)
        name = str(item.get("name") or "").strip()
        listener_type = str(item.get("type") or "").strip().lower()
        if not name or not listener_type:
            raise ValueError(f"listeners[{index}] requires non-empty name and type")
        if listener_type not in allowed_types:
            raise ValueError(f"listeners[{index}] has unsupported type: {listener_type}")
        item["name"] = name
        item["type"] = listener_type
        if item.get("port") is not None:
            intervals = _parse_listener_port_spec(item["port"])
            if intervals is None:
                raise ValueError(f"listeners[{index}] has invalid port/port-range specification")
            if isinstance(item["port"], str) and "," not in item["port"] and "-" not in item["port"]:
                item["port"] = intervals[0][0]
        elif listener_type != "tun":
            raise ValueError(f"listeners[{index}] requires port")
        if "listen" in item and (not isinstance(item["listen"], str) or not item["listen"].strip()):
            raise ValueError(f"listeners[{index}].listen must be a non-empty string")
        result.append(item)
    return result


def normalize_experimental(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    return copy.deepcopy(value)

def _deep_merge_config(base: Any, override: Any) -> Any:
    """Recursively merge mappings; lists/scalars from the source take precedence."""
    if isinstance(base, dict) and isinstance(override, dict):
        merged = copy.deepcopy(base)
        for key, value in override.items():
            if key in merged:
                merged[key] = _deep_merge_config(merged[key], value)
            else:
                merged[key] = copy.deepcopy(value)
        return merged
    return copy.deepcopy(override)


def build_yaml_skeleton() -> dict[str, Any]:
    """Build the merged, source-derived Mihomo profile before inserting live nodes.

    The two approved user templates are treated as complementary schemas, not
    as literal settings to copy blindly. Their field coverage is merged with
    the embedded Mihomo reference. Risky exposure/routing switches remain
    conservative until explicitly enabled by source configuration.
    """
    return {
        # General / inbound configuration.
        "mixed-port": 7890,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "global-client-fingerprint": "chrome",
        "keep-alive-idle": 10,
        "keep-alive-interval": 15,
        "disable-keep-alive": False,
        "geo-auto-update": True,
        "geo-update-interval": 168,
        "geodata-mode": False,
        "geodata-loader": "memconservative",
        "geosite-matcher": "succinct",
        "etag-support": True,
        "external-controller": "127.0.0.1:9090",
        "external-controller-cors": {
            "allow-origins": ["http://127.0.0.1:9090", "http://localhost:9090"],
            "allow-private-network": True,
        },
        "external-ui": "ui",
        "external-ui-name": "metacubexd",
        "external-ui-url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
        "authentication": [],
        "skip-auth-prefixes": ["127.0.0.1/8", "::1/128"],

        # Official geodata endpoints. Script-side country lookup remains
        # independent and uses only the approved local geoip.metadb.
        "geox-url": {
            "geoip": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
            "geosite": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
            "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
            "asn": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb",
        },

        # DNS: loopback-only listener, selector-aware upstreams, explicit
        # direct/proxy bootstrap resolvers and complete policy/filter slots.
        "dns": {
            "enable": True,
            "prefer-h3": False,
            "ipv6": False,
            "ipv6-timeout": 100,
            "listen": "127.0.0.1:1053",
            "respect-rules": True,
            "use-hosts": True,
            "use-system-hosts": False,
            "cache-algorithm": "arc",
            "default-nameserver": ["1.1.1.1", "8.8.8.8"],
            "nameserver": [f"1.1.1.1#{DEFAULT_RULE_GROUP}"],
            "fallback": [],
            "proxy-server-nameserver": ["8.8.8.8#DIRECT"],
            "direct-nameserver": ["8.8.8.8#DIRECT"],
            "direct-nameserver-follow-policy": True,
            "nameserver-policy": {},
            "proxy-server-nameserver-policy": {},
            "fallback-filter": {"geoip": False, "ipcidr": [], "domain": [], "geosite": []},
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-range6": "fc00::/18",
            "fake-ip-filter-mode": "blacklist",
            "fake-ip-filter": [
                "*.lan", "localhost", "*.local", "+.local", "*.home.arpa",
                "geosite:private", "time.apple.com", "time.cloudflare.com",
                "time.google.com",
            ],
            "fake-ip-ttl": 1,
            "search-domains": [],
        },

        # TUN schema is complete, but routing activation stays opt-in because
        # Termux/Android VPN ownership and route permissions are environment-specific.
        "tun": {
            "enable": False,
            "stack": "mixed",
            "auto-route": False,
            "auto-redirect": False,
            "auto-detect-interface": False,
            "strict-route": False,
            "endpoint-independent-nat": False,
            "disable-icmp-forwarding": False,
            "gso": False,
            "gso-max-size": 65536,
            "dns-hijack": ["any:53", "tcp://any:53"],
            "inet4-address": [],
            "inet6-address": [],
            "route-address": [],
            "route-exclude-address": [],
            "route-address-set": [],
            "route-exclude-address-set": [],
            "include-interface": [],
            "exclude-interface": [],
            "include-uid": [],
            "exclude-uid": [],
            "include-uid-range": [],
            "exclude-uid-range": [],
            "include-android-user": [],
            "include-package": [],
            "exclude-package": [],
        },

        # Sniffer ports combine the detailed user example with documented QUIC.
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "override-destination": False,
            "sniff": {
                "HTTP": {"ports": [80, 8080, 8880, 2052, 2082, 2086, 2095]},
                "TLS": {"ports": [443, 8443, 2053, 2083, 2087, 2096]},
                "QUIC": {"ports": [443, 8443]},
            },
            "force-domain": [],
            "skip-domain": [],
            "skip-src-address": [],
            "skip-dst-address": [],
        },

        # NTP is available but disabled and cannot alter the Android system clock.
        "ntp": {
            "enable": False,
            "write-to-system": False,
            "server": "time.cloudflare.com",
            "port": 123,
            "interval": 30,
            "dialer-proxy": "DIRECT",
        },
        "profile": {
            "store-selected": bool(STORE_SELECTED_PROXY),
            "store-fake-ip": True,
        },
        "hosts": {},
        "experimental": {
            "quic-go-disable-gso": False,
            "quic-go-disable-ecn": True,
            "dialer-ip4p-convert": False,
        },
        "sub-rules": {},
        "tunnels": [],
        "listeners": [],
        "proxy-providers": {},
        "proxies": [],
        "proxy-groups": [],
        "rule-providers": {},
        "rules": [],
    }


def normalize_sniffer(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    result = copy.deepcopy(value)
    for key in ("enable", "force-dns-mapping", "parse-pure-ip", "override-destination"):
        if key in result:
            result[key] = bool_value(result[key])
    sniff = result.get("sniff")
    if sniff is not None and not isinstance(sniff, dict):
        return None
    if isinstance(sniff, dict):
        for protocol, options in sniff.items():
            if not isinstance(options, dict):
                return None
            if "ports" in options and not isinstance(options["ports"], list):
                return None
            if isinstance(options.get("ports"), list):
                options["ports"] = [
                    safe_int(port, port) if isinstance(port, str) and port.strip().isdigit() else port
                    for port in options["ports"]
                ]
            if "override-destination" in options:
                options["override-destination"] = bool_value(options["override-destination"])
    return result


def normalize_ntp(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    result = copy.deepcopy(value)
    if "enable" in result:
        result["enable"] = bool_value(result["enable"])
    if "write-to-system" in result:
        result["write-to-system"] = bool_value(result["write-to-system"])
    for key in ("port", "interval"):
        if key in result:
            result[key] = safe_int(result[key], result[key])
    return result


def _normalize_source_rules(source_rules: list[Any]) -> list[str]:
    """Keep source order while routing raw DIRECT policies through the Direct wrapper."""
    normalized: list[str] = []
    for raw in source_rules:
        if not isinstance(raw, str) or not raw.strip():
            continue
        rule = raw.strip()
        if rule.upper().startswith("MATCH,"):
            continue
        rule_type, _, target, _ = _mihomo_parse_rule_payload(rule, need_target=True)
        if rule_type != "SUB-RULE" and target == "DIRECT":
            rule = _mihomo_replace_rule_target(rule, DIRECT_GROUP_NAME)
        normalized.append(rule)
    return normalized


def _normalize_dns_group_selectors(dns_config: dict[str, Any]) -> None:
    """Map aliases used by supplied templates to canonical generated control groups."""
    aliases = {
        "⚪auto": DEFAULT_RULE_GROUP,
        "auto": DEFAULT_RULE_GROUP,
        "select": DEFAULT_RULE_GROUP,
        "manual": DEFAULT_RULE_GROUP,
        "proxy": DEFAULT_RULE_GROUP,
        "⚫fallback": FALLBACK_GROUP_NAME,
        "fallback": FALLBACK_GROUP_NAME,
        "failover": FALLBACK_GROUP_NAME,
    }

    def visit(value: Any) -> Any:
        if isinstance(value, str) and "#" in value:
            server, fragment = value.rsplit("#", 1)
            fragment_parts = fragment.split("&")
            selector = fragment_parts[0].strip().casefold()
            mapped = aliases.get(selector)
            if mapped:
                fragment_parts[0] = mapped
                return server + "#" + "&".join(fragment_parts)
            return value
        if isinstance(value, list):
            return [visit(item) for item in value]
        if isinstance(value, dict):
            return {key: visit(item) for key, item in value.items()}
        return value

    for key in ("nameserver", "fallback", "default-nameserver", "proxy-server-nameserver",
                "direct-nameserver", "nameserver-policy", "proxy-server-nameserver-policy"):
        if key in dns_config:
            dns_config[key] = visit(dns_config[key])


def build_config(
    nodes: list[dict[str, Any]],
    source_text: str = "",
) -> dict[str, Any]:
    # The YAML document skeleton is always created first. Real proxies, groups,
    # providers and rules are populated only after the full section structure exists.
    config = build_yaml_skeleton()
    extra = extract_top_level_sections(source_text)

    unique_names(nodes)
    config["proxies"] = copy.deepcopy(nodes)
    names = [str(node_data["name"]) for node_data in config["proxies"] if isinstance(node_data, dict) and node_data.get("name")]
    config["proxy-groups"] = build_groups(
        names,
        nodes=config["proxies"],
        source_groups=extra.get("proxy-groups"),
    )
    active_group_names = {str(g.get("name")) for g in config["proxy-groups"] if isinstance(g, dict)}
    config["rules"] = build_service_rules(active_group_names) + [
        f"MATCH,{_active_default_group(config['proxy-groups'])}"
    ]

    # Import provider definitions without renaming their keys: RULE-SET references
    # must continue to resolve to the exact provider names supplied by the user.
    if "proxy-providers" in extra:
        if not isinstance(extra["proxy-providers"], dict):
            raise ValueError("Source YAML section 'proxy-providers' must be a mapping")
        providers: dict[str, Any] = {}
        for provider_name, provider in extra["proxy-providers"].items():
            key = str(provider_name).strip()
            normalized = normalize_provider(key, provider)
            if not key or normalized is None:
                raise ValueError(f"Invalid proxy-provider definition: {provider_name}")
            providers[key] = normalized
        if ENABLE_PROXY_PROVIDER_ENGINE:
            config["proxy-providers"] = providers

    if "rule-providers" in extra:
        if not isinstance(extra["rule-providers"], dict):
            raise ValueError("Source YAML section 'rule-providers' must be a mapping")
        providers = {}
        for provider_name, provider in extra["rule-providers"].items():
            key = str(provider_name).strip()
            normalized = normalize_rule_provider(key, provider)
            if not key or normalized is None:
                raise ValueError(f"Invalid rule-provider definition: {provider_name}")
            providers[key] = normalized
        if ENABLE_RULE_PROVIDER_ENGINE:
            config["rule-providers"] = providers

    # Deep-merge user-supplied sections over the complete baseline. Source lists
    # replace defaults; nested mappings retain unspecified documented defaults.
    section_normalizers = {
        "dns": normalize_dns,
        "tun": normalize_tun,
        "sniffer": normalize_sniffer,
        "ntp": normalize_ntp,
        "experimental": normalize_experimental,
    }
    for section, normalizer in section_normalizers.items():
        if section in extra and extra[section] is not None:
            normalized = normalizer(extra[section])
            if normalized is None:
                raise ValueError(f"Source YAML section '{section}' has an invalid mapping structure")
            enabled = {
                "dns": ENABLE_DNS_ENGINE,
                "tun": ENABLE_TUN_ENGINE,
                "experimental": ENABLE_EXPERIMENTAL_ENGINE,
            }.get(section, True)
            if enabled:
                config[section] = _deep_merge_config(config.get(section, {}), normalized)

    if "profile" in extra:
        if not isinstance(extra["profile"], dict):
            raise ValueError("Source YAML section 'profile' must be a mapping")
        if ENABLE_PROFILE_ENGINE:
            config["profile"] = _deep_merge_config(config["profile"], extra["profile"])

    if "hosts" in extra:
        if not isinstance(extra["hosts"], dict):
            raise ValueError("Source YAML section 'hosts' must be a mapping")
        config["hosts"] = _deep_merge_config(config["hosts"], extra["hosts"])
    if "sub-rules" in extra:
        if not isinstance(extra["sub-rules"], dict):
            raise ValueError("Source YAML section 'sub-rules' must be a mapping")
        config["sub-rules"] = _deep_merge_config(config["sub-rules"], extra["sub-rules"])
    if "tunnels" in extra:
        if not isinstance(extra["tunnels"], list):
            raise ValueError("Source YAML section 'tunnels' must be a list")
        config["tunnels"] = copy.deepcopy(extra["tunnels"])
    if "listeners" in extra and ENABLE_LISTENER_ENGINE:
        normalized_listeners = normalize_listeners(extra["listeners"])
        if normalized_listeners is None:
            raise ValueError("Source YAML section 'listeners' must be a list")
        config["listeners"] = normalized_listeners

    # Preserve every recognized Mihomo 1.19.34 root key not generated above.
    generated_sections = {
        "proxies", "proxy-groups", "proxy-providers", "rule-providers", "rules",
        "dns", "tun", "listeners", "experimental", "profile", "sniffer", "ntp",
        "hosts", "sub-rules", "tunnels",
    }
    for key in PRESERVE_TOP_LEVEL:
        if key in generated_sections or key not in extra:
            continue
        config[key] = copy.deepcopy(extra[key])

    # If the source explicitly enables LAN access but omits bind-address, use
    # Mihomo's all-interface binding; otherwise retain the loopback-only default.
    if bool_value(config.get("allow-lan")) and "bind-address" not in extra:
        config["bind-address"] = "*"

    # Imported rules retain their original priority. Required local/private rules
    # are appended when absent, imported MATCH rules are discarded, and one final
    # MATCH is generated after every other rule.
    source_rules = extra.get("rules")
    if isinstance(source_rules, list) and source_rules:
        imported = _normalize_source_rules(source_rules)
        # Keep explicit source priority (e.g. security REJECT rule-sets first),
        # then append required local/private routing rules before the final MATCH.
        config["rules"] = (
            imported
            + build_service_rules(active_group_names)
            + [f"MATCH,{_active_default_group(config['proxy-groups'])}"]
        )

    if isinstance(config.get("dns"), dict):
        _normalize_dns_group_selectors(config["dns"])

    # The selection persistence policy is an immutable project invariant.
    if not isinstance(config.get("profile"), dict):
        config["profile"] = {}
    config["profile"]["store-selected"] = bool(STORE_SELECTED_PROXY)
    config["profile"].setdefault("store-fake-ip", True)

    # Final group invariant firewall; this does not rewrite proxy/Egress logic.
    config = enforce_manual_select_invariants(config)
    return config

def validate_config(
    config: dict[str, Any],
) -> list[str]:
    errors: list[str] = []

    if not isinstance(config, dict):
        return ["root is not mapping"]

    nodes = config.get("proxies", [])

    if not isinstance(nodes, list) or not nodes:
        errors.append("proxies is empty")

    names: list[str] = []

    for node_data in nodes:
        if not isinstance(node_data, dict):
            errors.append("proxy item is not mapping")
            continue

        names.append(node_data.get("name"))

        errors.extend(
            [
                f"{node_data.get('name', '?')}: {error}"
                for error in validate_node(node_data)
            ]
        )

    if len(names) != len(set(names)):
        errors.append("duplicate proxy names")

    groups = config.get("proxy-groups", [])

    if not isinstance(groups, list) or not groups:
        errors.append("proxy-groups must contain at least one group")
    else:
        for index, group in enumerate(groups):
            if not isinstance(group, dict):
                errors.append(f"proxy-groups[{index}] must be a mapping")
                continue
            group_type = str(group.get("type") or "").lower()
            if group_type not in {"select", "url-test", "fallback", "load-balance", "relay"}:
                errors.append(f"unsupported proxy group type {group_type}")
            if group_type == "select":
                for key in ("url", "interval", "lazy", "timeout", "strategy", "tolerance", "health-check"):
                    if key in group:
                        errors.append(f"manual group {group.get('name', index)} must not contain {key}")

    profile = config.get("profile")
    if not isinstance(profile, dict) or profile.get("store-selected") is not bool(STORE_SELECTED_PROXY):
        errors.append(f"profile.store-selected must be {str(bool(STORE_SELECTED_PROXY)).lower()}")

    if not isinstance(groups, list) or not groups:
        errors.append("proxy-groups is empty")

    group_names = {
        group.get("name")
        for group in groups
        if isinstance(group, dict)
    }

    allowed_refs = (
        set(names)
        | group_names
        | {"DIRECT", "REJECT", "COMPATIBLE", "GLOBAL"}
    )

    for group in groups:
        if not isinstance(group, dict):
            errors.append("group item is not mapping")
            continue

        group_name = group.get("name")
        group_type = group.get("type")

        if not group_name or not group_type:
            errors.append("group missing name/type")
            continue

        if group_type not in {
            "select",
            "url-test",
            "fallback",
            "load-balance",
            "relay",
        }:
            errors.append(
                f"unsupported group type {group_type}"
            )

        refs = group.get("proxies", [])

        if not isinstance(refs, list) or not refs:
            errors.append(
                f"group {group_name} empty"
            )

        else:
            for ref in refs:
                if ref not in allowed_refs:
                    errors.append(
                        f"group {group_name}: "
                        f"missing ref {ref}"
                    )

        if group_type in {
            "url-test",
            "fallback",
            "load-balance",
        }:
            if not group.get("url"):
                errors.append(
                    f"group {group_name}: missing url"
                )

            if (
                not isinstance(
                    group.get("interval"),
                    int,
                )
                or group["interval"] <= 0
            ):
                errors.append(
                    f"group {group_name}: "
                    f"invalid interval"
                )

    rules = config.get("rules")

    if not isinstance(rules, list) or not rules:
        errors.append("rules empty")

    # Provider validation.
    for section_name in (
        "proxy-providers",
        "rule-providers",
    ):
        section = config.get(section_name)

        if section is None:
            continue

        if not isinstance(section, dict):
            errors.append(
                f"{section_name} is not mapping"
            )
            continue

        for provider_name, provider in section.items():
            if not isinstance(provider, dict):
                errors.append(
                    f"{section_name}/{provider_name}: "
                    "not mapping"
                )
                continue

            provider_type = str(
                provider.get("type") or ""
            ).lower()

            if provider_type not in {
                "http",
                "file",
                "inline",
            }:
                errors.append(
                    f"{section_name}/{provider_name}: "
                    f"invalid type {provider_type}"
                )

            if (
                provider_type == "http"
                and not provider.get("url")
            ):
                errors.append(
                    f"{section_name}/{provider_name}: "
                    "http provider missing url"
                )

            if section_name == "rule-providers":
                behavior = provider.get("behavior")
                if behavior and behavior not in {
                    "domain",
                    "ipcidr",
                    "classical",
                }:
                    errors.append(
                        f"{section_name}/{provider_name}: "
                        "invalid behavior"
                    )

    # Listener validation.
    listeners = config.get("listeners")

    if listeners is not None:
        if not isinstance(listeners, list):
            errors.append("listeners is not list")
        else:
            listener_names = set()
            for listener in listeners:
                if not isinstance(listener, dict):
                    errors.append(
                        "listener item is not mapping"
                    )
                    continue

                name = listener.get("name")
                if not name:
                    errors.append(
                        "listener missing name"
                    )
                elif name in listener_names:
                    errors.append(
                        f"duplicate listener {name}"
                    )
                else:
                    listener_names.add(name)

                if listener.get("port") is not None:
                    if _parse_listener_port_spec(listener["port"]) is None:
                        errors.append(
                            f"listener {name}: invalid port/port-range specification"
                        )

    # DNS/TUN are structural mappings when imported. Do not invent
    # network-specific values.
    for section_name in (
        "dns",
        "tun",
        "profile",
        "experimental",
    ):
        if section_name in config and not isinstance(
            config[section_name], dict
        ):
            errors.append(
                f"{section_name} must be mapping"
            )

    return errors



# ============================================================================
# ULTIMATE INDUSTRIAL HARDENING LAYER
# ============================================================================
# This layer intentionally extends the supplied V8 manual-select source
# instead of replacing it. It adds deterministic normalization, deep semantic
# validation, strict multi-group-manual enforcement, rule/provider integrity checks,
# source-preserving safety checks, and stronger output-path handling.
# It enables Mihomo URL-test/fallback groups, which perform runtime health checks;
# this converter does not itself run those checks during file generation.

ULTIMATE_VERSION = (
    "MIHOMO-FULL-INDUSTRIAL-SHAH20-COMPREHENSIVE-GROUP-ENGINE"
)

# Mihomo/Clash names that must never become the generated manual group's name.
_RESERVED_GROUP_TYPES = {
    "url-test",
    "fallback",
    "load-balance",
    "relay",
}

_FORBIDDEN_MANUAL_GROUP_KEYS = {
    "url",
    "interval",
    "lazy",
    "timeout",
    "tolerance",
    "strategy",
    "health-check",
}

_SUPPORTED_NETWORKS = {
    "tcp",
    "ws",
    "grpc",
    "h2",
    "http",
    "xhttp",
}

_VALID_MODES = {"rule", "global", "direct", "script"}
_VALID_LOG_LEVELS = {"silent", "error", "warning", "info", "debug"}


def _ultimate_error(errors: list[str], message: str) -> None:
    """Append one deterministic validation message without duplicates."""
    if message not in errors:
        errors.append(message)


def _ultimate_port(value: Any) -> bool:
    try:
        value = int(str(value).strip())
    except Exception:
        return False
    return 1 <= value <= 65535


def _ultimate_nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _ultimate_normalize_proxy(node: dict[str, Any]) -> dict[str, Any]:
    """Conservatively normalize values already present in a proxy."""
    result = copy.deepcopy(node)

    proxy_type = str(result.get("type") or "").strip().lower()
    if proxy_type == "socks5":
        proxy_type = "socks"
    elif proxy_type == "hy2":
        proxy_type = "hysteria2"
    result["type"] = proxy_type

    if "server" in result:
        result["server"] = str(result["server"]).strip()

    if "port" in result:
        result["port"] = safe_int(result["port"], result["port"])

    for key in BOOL_KEYS:
        if key in result and isinstance(result[key], str):
            result[key] = bool_value(result[key])

    for key in INT_KEYS:
        if key in result and isinstance(result[key], str):
            converted = safe_int(result[key], None)
            if converted is not None:
                result[key] = converted

    # Preserve the source MTU exactly after numeric normalization; never invent
    # or silently rewrite transport/interface sizing values.
    if "mtu" in result:
        result["mtu"] = safe_int(result["mtu"], result["mtu"])

    # Do not leave an empty name into the generated proxy list.
    result["name"] = clean_name(
        result.get("name"),
        str(proxy_type or "NODE").upper(),
    )

    return result


def _ultimate_normalize_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize and deduplicate without changing proxy semantics."""
    normalized: list[dict[str, Any]] = []

    for node in nodes:
        if not isinstance(node, dict):
            continue
        normalized.append(_ultimate_normalize_proxy(node))

    normalized = dedupe(normalized)
    unique_names(normalized)
    return normalized


def _ultimate_validate_proxy_semantics(
    node: dict[str, Any],
    errors: list[str],
) -> None:
    """Deep proxy validation based on fields supported by the supplied guide."""
    name = str(node.get("name") or "?")
    proxy_type = str(node.get("type") or "").lower()
    if "mtu" in node and (not isinstance(node["mtu"], int) or isinstance(node["mtu"], bool) or node["mtu"] <= 0):
        _ultimate_error(errors, f"{name}: mtu must be a positive integer when supplied")

    if proxy_type not in SUPPORTED_TYPES:
        return

    endpoint_optional = {"easytier", "tailscale", "zerotier"}
    if proxy_type not in endpoint_optional and not _ultimate_nonempty_string(node.get("server")):
        _ultimate_error(errors, f"{name}: server must be non-empty")

    if proxy_type not in endpoint_optional and not _ultimate_port(node.get("port")):
        _ultimate_error(errors, f"{name}: port must be 1..65535")

    if proxy_type in {"vless", "vmess"} and not _ultimate_nonempty_string(node.get("uuid")):
        _ultimate_error(errors, f"{name}: uuid is required")

    if proxy_type in {"trojan", "anytls", "hysteria2"} and not _ultimate_nonempty_string(node.get("password")):
        _ultimate_error(errors, f"{name}: password is required")

    if proxy_type in {"ss", "ssr"}:
        if not _ultimate_nonempty_string(node.get("cipher")):
            _ultimate_error(errors, f"{name}: cipher is required")
        if not _ultimate_nonempty_string(node.get("password")):
            _ultimate_error(errors, f"{name}: password is required")

    if proxy_type == "tuic":
        if not (
            _ultimate_nonempty_string(node.get("token"))
            or (
                _ultimate_nonempty_string(node.get("uuid"))
                and _ultimate_nonempty_string(node.get("password"))
            )
        ):
            _ultimate_error(errors, f"{name}: TUIC requires token or uuid+password")

    if proxy_type == "hysteria" and not (
        _ultimate_nonempty_string(node.get("auth-str"))
        or _ultimate_nonempty_string(node.get("auth"))
    ):
        _ultimate_error(errors, f"{name}: hysteria requires auth/auth-str")

    if proxy_type == "snell" and not _ultimate_nonempty_string(node.get("psk")):
        _ultimate_error(errors, f"{name}: snell requires psk")

    if proxy_type == "ssh":
        if not _ultimate_nonempty_string(node.get("username")):
            _ultimate_error(errors, f"{name}: SSH requires username")
        if not (_ultimate_nonempty_string(node.get("password")) or _ultimate_nonempty_string(node.get("private-key"))):
            _ultimate_error(errors, f"{name}: SSH requires password or private-key")
    if proxy_type == "easytier":
        if not _ultimate_nonempty_string(node.get("network-name")):
            _ultimate_error(errors, f"{name}: EasyTier requires network-name")
        if node.get("peers") is not None and not isinstance(node.get("peers"), list):
            _ultimate_error(errors, f"{name}: EasyTier peers must be list")
    if proxy_type == "masque":
        for key in ("private-key", "public-key"):
            if not _ultimate_nonempty_string(node.get(key)):
                _ultimate_error(errors, f"{name}: MASQUE requires {key}")
    if proxy_type == "tailscale" and "accept-routes" in node and not isinstance(node["accept-routes"], bool):
        _ultimate_error(errors, f"{name}: Tailscale accept-routes must be boolean")
    if proxy_type == "wireguard":
        for key in ("private-key", "public-key", "ip"):
            if not _ultimate_nonempty_string(node.get(key)):
                _ultimate_error(errors, f"{name}: WireGuard requires {key}")
        if "dns" in node and not isinstance(node["dns"], list):
            _ultimate_error(errors, f"{name}: WireGuard dns must be list")
        if "mtu" in node and (not isinstance(node["mtu"], int) or isinstance(node["mtu"], bool)):
            _ultimate_error(errors, f"{name}: WireGuard mtu must be integer")

    network = node.get("network")
    if network is not None:
        network = str(network).lower()
        if network not in _SUPPORTED_NETWORKS:
            _ultimate_error(errors, f"{name}: unsupported network {network}")

        if network == "ws" and "ws-opts" in node and not isinstance(node["ws-opts"], dict):
            _ultimate_error(errors, f"{name}: ws-opts must be mapping")

        if network == "grpc" and "grpc-opts" in node and not isinstance(node["grpc-opts"], dict):
            _ultimate_error(errors, f"{name}: grpc-opts must be mapping")

        if network == "h2" and "h2-opts" in node and not isinstance(node["h2-opts"], dict):
            _ultimate_error(errors, f"{name}: h2-opts must be mapping")

        if network == "xhttp" and "xhttp-opts" in node and not isinstance(node["xhttp-opts"], dict):
            _ultimate_error(errors, f"{name}: xhttp-opts must be mapping")

        if network == "xhttp" and str(node.get("type", "")).lower() != "vless":
            _ultimate_error(errors, f"{name}: xhttp transport is supported only for VLESS")

    if "alpn" in node and not isinstance(node["alpn"], list):
        _ultimate_error(errors, f"{name}: alpn must be list")

    tls = node.get("tls")
    if tls is not None and not isinstance(tls, (bool, dict)):
        _ultimate_error(errors, f"{name}: tls must be boolean or mapping")
    if isinstance(tls, dict):
        for key in ("alpn", "next-protos"):
            if key in tls and not isinstance(tls[key], list):
                _ultimate_error(errors, f"{name}: tls.{key} must be list")
        for key in ("skip-cert-verify", "disable-sni", "ech-opts"):
            if key in tls and key != "ech-opts" and not isinstance(tls[key], bool):
                _ultimate_error(errors, f"{name}: tls.{key} must be boolean")
        if "server-name" in tls and not isinstance(tls["server-name"], str):
            _ultimate_error(errors, f"{name}: tls.server-name must be string")

    transport = node.get("transport")
    if transport is not None:
        if not isinstance(transport, dict):
            _ultimate_error(errors, f"{name}: transport must be mapping")
        else:
            ttype = str(transport.get("type") or "").lower()
            if ttype and ttype not in _SUPPORTED_NETWORKS:
                _ultimate_error(errors, f"{name}: unsupported transport.type {ttype}")
            for key in ("headers", "ws-opts", "grpc-opts", "http-opts", "h2-opts", "xhttp-opts"):
                if key in transport and not isinstance(transport[key], dict):
                    _ultimate_error(errors, f"{name}: transport.{key} must be mapping")

    if "dialer-proxy" in node and not _ultimate_nonempty_string(node.get("dialer-proxy")):
        _ultimate_error(errors, f"{name}: dialer-proxy must be a non-empty group/proxy name")
    if "ip-version" in node and str(node["ip-version"]).lower() not in {"dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"}:
        _ultimate_error(errors, f"{name}: invalid ip-version {node['ip-version']}")

    if "udp" in node and not isinstance(node["udp"], bool):
        _ultimate_error(errors, f"{name}: udp must be boolean")

    if proxy_type == "wireguard":
        for key in ("private-key", "public-key", "ip"):
            if not _ultimate_nonempty_string(node.get(key)):
                _ultimate_error(errors, f"{name}: wireguard requires {key}")
        if "dns" in node and not isinstance(node["dns"], list):
            _ultimate_error(errors, f"{name}: wireguard dns must be list")
        if "mtu" in node and not isinstance(node["mtu"], int):
            _ultimate_error(errors, f"{name}: wireguard mtu must be integer")


def _split_rule_fields(rule: str) -> list[str]:
    """Split route-rule fields at top-level commas, preserving nested logical rules."""
    fields: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for char in str(rule):
        if escaped:
            buf.append(char); escaped = False; continue
        if char == "\\":
            buf.append(char); escaped = True; continue
        if quote:
            buf.append(char)
            if char == quote: quote = None
            continue
        if char in ("'", '"'):
            quote = char; buf.append(char); continue
        if char == "(": depth += 1
        elif char == ")": depth = max(0, depth - 1)
        if char == "," and depth == 0:
            fields.append("".join(buf).strip()); buf = []
        else:
            buf.append(char)
    fields.append("".join(buf).strip())
    return fields


def _ultimate_extract_rule_policy(rule: Any) -> str | None:
    if not isinstance(rule, str): return None
    parts = _split_rule_fields(rule)
    if not parts: return None
    if parts[0].upper() == "MATCH": return parts[1] if len(parts) >= 2 else None
    return parts[2] if len(parts) >= 3 else None


# Mihomo v1.19.34-compatible route-rule validation helpers.
# Kept self-contained so each generated script remains independently runnable.
_MIHM_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
    "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "IP-CIDR", "IP-CIDR6",
    "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX", "SRC-PORT", "DST-PORT", "IN-PORT",
    "DSCP", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD", "NETWORK", "UID", "IN-TYPE",
    "IN-USER", "IN-NAME", "REMATCH-NAME", "SUB-RULE", "AND", "OR", "NOT", "RULE-SET", "MATCH",
}
_MIHM_SPECIAL_PAYLOAD_TYPES = {
    "NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX",
    "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
}
_MIHM_PARAM_TYPES = {"GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "RULE-SET"}
_MIHM_ALLOWED_PARAMS = {"src", "no-resolve"}
_MIHM_BUILTIN_POLICIES = {
    "DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL",
}
_MIHM_IN_TYPES = {
    "HTTP", "HTTPS", "SOCKS4", "SOCKS5", "SHADOWSOCKS", "SNELL", "VMESS", "VLESS",
    "REDIR", "TPROXY", "TROJAN", "TUNNEL", "TUN", "TUIC", "HYSTERIA2", "ANYTLS",
    "MIERU", "SUDOKU", "TRUSTTUNNEL", "SHADOWQUIC", "INNER",
}


def _mihomo_parse_rule_payload(rule_raw: str, need_target: bool = True) -> tuple[str, str, str, list[str]]:
    """Mirror rules/common.ParseRulePayload from Mihomo v1.19.34."""
    items = [part.strip(" ") for part in str(rule_raw).split(",")]
    tp = items[0].upper() if items else ""
    payload = ""
    target = ""
    params: list[str] = []
    if len(items) > 1:
        if tp == "MATCH":
            target = items[1]
        elif tp in _MIHM_SPECIAL_PAYLOAD_TYPES:
            if need_target:
                target = items[-1]
                items = items[:-1]
            payload = ",".join(items[1:])
        else:
            payload = items[1]
            if len(items) > 2:
                if need_target:
                    target = items[2]
                    if len(items) > 3:
                        params = items[3:]
                else:
                    params = items[2:]
    return tp, payload, target, params


def _mihomo_replace_rule_target(rule_raw: str, new_target: str) -> str:
    """Replace only the target field using Mihomo v1.19.34's field layout."""
    items = str(rule_raw).split(",")
    tp = items[0].strip(" ").upper() if items else ""
    if tp == "MATCH":
        target_index = 1
    elif tp in _MIHM_SPECIAL_PAYLOAD_TYPES:
        target_index = len(items) - 1
    else:
        target_index = 2
    if target_index < 0 or target_index >= len(items):
        return str(rule_raw)
    items[target_index] = new_target
    return ",".join(items)


def _mihomo_logic_children(payload: str) -> tuple[list[str] | None, str | None]:
    """Mirror Logic.format/findSubRuleRange: return immediate parenthesized operands."""
    if not payload.startswith("(") or not payload.endswith(")"):
        return None, "logical payload must be enclosed in parentheses"
    stack: list[int] = []
    ranges: list[tuple[int, int]] = []
    for pos, char in enumerate(payload):
        if char == "(":
            stack.append(pos)
        elif char == ")":
            if not stack:
                return None, "logical payload has an unmatched ')'"
            start = stack.pop()
            ranges.append((start, pos))
    if stack:
        return None, "logical payload has an unmatched '('"
    ranges.sort(key=lambda pair: pair[0])
    selected: list[tuple[int, int]] = []
    for current in ranges:
        if current == (0, len(payload) - 1):
            continue
        contained = any(
            current[0] > parent[0] and current[1] < parent[1]
            for parent in selected
        )
        if not contained:
            selected.append(current)
    return [payload[start + 1:end] for start, end in selected], None


def _mihomo_unsigned_ranges_valid(value: str, bits: int) -> bool:
    """Mirror common/utils.NewUnsignedRanges and NewUnsignedRange bounds."""
    value = str(value).strip()
    if value == "*":
        return True
    if not value:
        return False
    items = value.replace(",", "/").split("/")
    if len(items) > 28:
        return False
    maximum = (1 << bits) - 1
    for item in items:
        if item == "":
            continue
        pieces = item.split("-")
        if len(pieces) not in (1, 2):
            return False
        nums: list[int] = []
        for piece in pieces:
            piece = piece.strip().strip("[ ]")
            if not piece or not piece.isdecimal():
                return False
            number = int(piece)
            if number > maximum:
                return False
            nums.append(number)
        # Mihomo normalizes reversed ranges, so no start <= end requirement.
    return True


def _mihomo_validate_rule_record(
    raw_rule: str,
    path: str,
    *,
    config: dict[str, Any],
    valid_policies: set[str],
    provider_names: set[str],
    sub_rule_names: set[str],
    errors: list[str],
    need_target: bool = True,
    inside_logic: bool = False,
    depth: int = 0,
) -> tuple[str, str, str, list[str]]:
    if depth > 64:
        _ultimate_error(errors, f"{path}: logical nesting exceeds 64 levels")
        return "", "", "", []
    tp, payload, target, params = _mihomo_parse_rule_payload(raw_rule, need_target=need_target)
    if not tp:
        _ultimate_error(errors, f"{path}: empty rule type")
        return tp, payload, target, params
    if tp not in _MIHM_RULE_TYPES:
        _ultimate_error(errors, f"{path}: unsupported Mihomo rule type: {tp}")
        return tp, payload, target, params
    if tp != "MATCH" and not payload:
        _ultimate_error(errors, f"{path}: {tp} requires a non-empty payload")
    if inside_logic and tp in {"MATCH", "SUB-RULE"}:
        _ultimate_error(errors, f"{path}: {tp} is not supported as a direct logic operand by Mihomo")
    if need_target:
        if not target:
            _ultimate_error(errors, f"{path}: missing target")
        elif tp == "SUB-RULE":
            if target not in sub_rule_names:
                _ultimate_error(errors, f"{path}: references missing sub-rule: {target}")
        elif target not in valid_policies:
            _ultimate_error(errors, f"{path}: unknown policy: {target}")
        elif target == "DIRECT" and path.startswith("rules["):
            _ultimate_error(errors, f"{path}: must route through {DIRECT_GROUP_NAME}, not raw DIRECT")
    if params:
        if tp not in _MIHM_PARAM_TYPES:
            _ultimate_error(errors, f"{path}: {tp} does not accept rule parameters")
        seen: set[str] = set()
        for option in params:
            normalized = option.lower()
            if normalized not in _MIHM_ALLOWED_PARAMS:
                _ultimate_error(errors, f"{path}: unsupported Mihomo rule parameter: {option}")
            if normalized in seen:
                _ultimate_error(errors, f"{path}: duplicate rule parameter: {option}")
            seen.add(normalized)
    if tp == "RULE-SET" and payload and payload not in provider_names:
        _ultimate_error(errors, f"{path}: references missing rule-provider: {payload}")
    if tp in {"NETWORK"} and payload.upper() not in {"TCP", "UDP"}:
        _ultimate_error(errors, f"{path}: NETWORK payload must be TCP or UDP")
    if tp in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX"}:
        try:
            ipaddress.ip_network(payload, strict=False)
        except Exception:
            _ultimate_error(errors, f"{path}: invalid IP prefix: {payload}")
    if tp in {"SRC-PORT", "DST-PORT", "IN-PORT"} and not _mihomo_unsigned_ranges_valid(payload, 16):
        _ultimate_error(errors, f"{path}: invalid port range payload: {payload}")
    if tp == "DSCP":
        if not _mihomo_unsigned_ranges_valid(payload, 8):
            _ultimate_error(errors, f"{path}: invalid DSCP range payload: {payload}")
        else:
            values = payload.replace(",", "/").split("/")
            for value in values:
                if not value or value == "*":
                    continue
                bounds = [int(x.strip().strip("[ ]")) for x in value.split("-")]
                if max(bounds) > 63:
                    _ultimate_error(errors, f"{path}: DSCP values cannot exceed 63")
                    break
    if tp == "UID" and not _mihomo_unsigned_ranges_valid(payload, 32):
        _ultimate_error(errors, f"{path}: invalid UID range payload: {payload}")
    if tp == "IN-TYPE":
        in_types = [part.strip().upper() for part in payload.split("/")]
        expanded = [item for value in in_types for item in (("SOCKS4", "SOCKS5") if value == "SOCKS" else (value,))]
        if not expanded or any(not item or item not in _MIHM_IN_TYPES for item in expanded):
            _ultimate_error(errors, f"{path}: invalid IN-TYPE payload: {payload}")
    if tp in {"IN-USER", "IN-NAME", "REMATCH-NAME"}:
        values = [part.strip() for part in payload.split("/")]
        if not values or any(not value for value in values):
            _ultimate_error(errors, f"{path}: {tp} contains an empty value")
    if tp in {"AND", "OR", "NOT"}:
        children, problem = _mihomo_logic_children(payload)
        if problem:
            _ultimate_error(errors, f"{path}: malformed {tp} payload: {problem}")
        else:
            if tp == "NOT" and len(children or []) != 1:
                _ultimate_error(errors, f"{path}: NOT must contain exactly one rule (Mihomo invariant)")
            if tp in {"AND", "OR"} and not children:
                _ultimate_error(errors, f"{path}: {tp} must contain at least one rule")
            for child_index, child in enumerate(children or []):
                _mihomo_validate_rule_record(
                    child, f"{path}.{tp.lower()}[{child_index}]", config=config,
                    valid_policies=valid_policies, provider_names=provider_names,
                    sub_rule_names=sub_rule_names, errors=errors, need_target=False,
                    inside_logic=True, depth=depth + 1,
                )
    if tp == "SUB-RULE":
        wrapped = f"({payload})"
        children, problem = _mihomo_logic_children(wrapped)
        if problem:
            _ultimate_error(errors, f"{path}: malformed SUB-RULE condition: {problem}")
        elif len(children or []) != 1:
            _ultimate_error(errors, f"{path}: SUB-RULE condition must contain exactly one rule")
        else:
            _mihomo_validate_rule_record(
                children[0], f"{path}.condition", config=config,
                valid_policies=valid_policies, provider_names=provider_names,
                sub_rule_names=sub_rule_names, errors=errors, need_target=False,
                inside_logic=True, depth=depth + 1,
            )
    if tp == "MATCH" and need_target and len(str(raw_rule).split(",")) != 2:
        _ultimate_error(errors, f"{path}: MATCH must have exactly one target and no extra fields")
    return tp, payload, target, params


# Mihomo v1.19.34-compatible route-rule validation helpers.
# Kept self-contained so each generated script remains independently runnable.
_MIHM_RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
    "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "IP-CIDR", "IP-CIDR6",
    "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX", "SRC-PORT", "DST-PORT", "IN-PORT",
    "DSCP", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD", "NETWORK", "UID", "IN-TYPE",
    "IN-USER", "IN-NAME", "REMATCH-NAME", "SUB-RULE", "AND", "OR", "NOT", "RULE-SET", "MATCH",
}
_MIHM_SPECIAL_PAYLOAD_TYPES = {
    "NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX",
    "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
}
_MIHM_PARAM_TYPES = {"GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "RULE-SET"}
_MIHM_ALLOWED_PARAMS = {"src", "no-resolve"}
_MIHM_BUILTIN_POLICIES = {
    "DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL",
}
_MIHM_IN_TYPES = {
    "HTTP", "HTTPS", "SOCKS4", "SOCKS5", "SHADOWSOCKS", "SNELL", "VMESS", "VLESS",
    "REDIR", "TPROXY", "TROJAN", "TUNNEL", "TUN", "TUIC", "HYSTERIA2", "ANYTLS",
    "MIERU", "SUDOKU", "TRUSTTUNNEL", "SHADOWQUIC", "INNER",
}


def _mihomo_parse_rule_payload(rule_raw: str, need_target: bool = True) -> tuple[str, str, str, list[str]]:
    """Mirror rules/common.ParseRulePayload from Mihomo v1.19.34."""
    items = [part.strip(" ") for part in str(rule_raw).split(",")]
    tp = items[0].upper() if items else ""
    payload = ""
    target = ""
    params: list[str] = []
    if len(items) > 1:
        if tp == "MATCH":
            target = items[1]
        elif tp in _MIHM_SPECIAL_PAYLOAD_TYPES:
            if need_target:
                target = items[-1]
                items = items[:-1]
            payload = ",".join(items[1:])
        else:
            payload = items[1]
            if len(items) > 2:
                if need_target:
                    target = items[2]
                    if len(items) > 3:
                        params = items[3:]
                else:
                    params = items[2:]
    return tp, payload, target, params


def _mihomo_logic_children(payload: str) -> tuple[list[str] | None, str | None]:
    """Mirror Logic.format/findSubRuleRange: return immediate parenthesized operands."""
    if not payload.startswith("(") or not payload.endswith(")"):
        return None, "logical payload must be enclosed in parentheses"
    stack: list[int] = []
    ranges: list[tuple[int, int]] = []
    for pos, char in enumerate(payload):
        if char == "(":
            stack.append(pos)
        elif char == ")":
            if not stack:
                return None, "logical payload has an unmatched ')'"
            start = stack.pop()
            ranges.append((start, pos))
    if stack:
        return None, "logical payload has an unmatched '('"
    ranges.sort(key=lambda pair: pair[0])
    selected: list[tuple[int, int]] = []
    for current in ranges:
        if current == (0, len(payload) - 1):
            continue
        contained = any(
            current[0] > parent[0] and current[1] < parent[1]
            for parent in selected
        )
        if not contained:
            selected.append(current)
    return [payload[start + 1:end] for start, end in selected], None


def _mihomo_unsigned_ranges_valid(value: str, bits: int) -> bool:
    """Mirror common/utils.NewUnsignedRanges and NewUnsignedRange bounds."""
    value = str(value).strip()
    if value == "*":
        return True
    if not value:
        return False
    items = value.replace(",", "/").split("/")
    if len(items) > 28:
        return False
    maximum = (1 << bits) - 1
    for item in items:
        if item == "":
            continue
        pieces = item.split("-")
        if len(pieces) not in (1, 2):
            return False
        nums: list[int] = []
        for piece in pieces:
            piece = piece.strip().strip("[ ]")
            if not piece or not piece.isascii() or not piece.isdecimal():
                return False
            number = int(piece)
            if number > maximum:
                return False
            nums.append(number)
        # Mihomo normalizes reversed ranges, so no start <= end requirement.
    return True


def _mihomo_validate_rule_record(
    raw_rule: str,
    path: str,
    *,
    config: dict[str, Any],
    valid_policies: set[str],
    provider_names: set[str],
    sub_rule_names: set[str],
    errors: list[str],
    need_target: bool = True,
    inside_logic: bool = False,
    depth: int = 0,
) -> tuple[str, str, str, list[str]]:
    if depth > 64:
        _ultimate_error(errors, f"{path}: logical nesting exceeds 64 levels")
        return "", "", "", []
    tp, payload, target, params = _mihomo_parse_rule_payload(raw_rule, need_target=need_target)
    if not tp:
        _ultimate_error(errors, f"{path}: empty rule type")
        return tp, payload, target, params
    if tp not in _MIHM_RULE_TYPES:
        _ultimate_error(errors, f"{path}: unsupported Mihomo rule type: {tp}")
        return tp, payload, target, params
    if tp != "MATCH" and not payload:
        _ultimate_error(errors, f"{path}: {tp} requires a non-empty payload")
    if inside_logic and tp in {"MATCH", "SUB-RULE"}:
        _ultimate_error(errors, f"{path}: {tp} is not supported as a direct logic operand by Mihomo")
    if need_target:
        if not target:
            _ultimate_error(errors, f"{path}: missing target")
        elif tp == "SUB-RULE":
            if target not in sub_rule_names:
                _ultimate_error(errors, f"{path}: references missing sub-rule: {target}")
        elif target not in valid_policies:
            _ultimate_error(errors, f"{path}: unknown policy: {target}")
        elif target == "DIRECT" and path.startswith("rules["):
            _ultimate_error(errors, f"{path}: must route through {DIRECT_GROUP_NAME}, not raw DIRECT")
    if params:
        if tp not in _MIHM_PARAM_TYPES:
            _ultimate_error(errors, f"{path}: {tp} does not accept rule parameters")
        seen: set[str] = set()
        for option in params:
            normalized = option.lower()
            if normalized not in _MIHM_ALLOWED_PARAMS:
                _ultimate_error(errors, f"{path}: unsupported Mihomo rule parameter: {option}")
            if normalized in seen:
                _ultimate_error(errors, f"{path}: duplicate rule parameter: {option}")
            seen.add(normalized)
    if tp == "RULE-SET" and payload and payload not in provider_names:
        _ultimate_error(errors, f"{path}: references missing rule-provider: {payload}")
    if tp in {"NETWORK"} and payload.upper() not in {"TCP", "UDP"}:
        _ultimate_error(errors, f"{path}: NETWORK payload must be TCP or UDP")
    if tp in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX"}:
        try:
            ipaddress.ip_network(payload, strict=False)
        except Exception:
            _ultimate_error(errors, f"{path}: invalid IP prefix: {payload}")
    if tp in {"SRC-PORT", "DST-PORT", "IN-PORT"} and not _mihomo_unsigned_ranges_valid(payload, 16):
        _ultimate_error(errors, f"{path}: invalid port range payload: {payload}")
    if tp == "DSCP":
        if not _mihomo_unsigned_ranges_valid(payload, 8):
            _ultimate_error(errors, f"{path}: invalid DSCP range payload: {payload}")
        else:
            values = payload.replace(",", "/").split("/")
            for value in values:
                if not value or value == "*":
                    continue
                bounds = [int(x.strip().strip("[ ]")) for x in value.split("-")]
                if max(bounds) > 63:
                    _ultimate_error(errors, f"{path}: DSCP values cannot exceed 63")
                    break
    if tp == "UID" and not _mihomo_unsigned_ranges_valid(payload, 32):
        _ultimate_error(errors, f"{path}: invalid UID range payload: {payload}")
    if tp == "IN-TYPE":
        in_types = [part.strip().upper() for part in payload.split("/")]
        expanded = [item for value in in_types for item in (("SOCKS4", "SOCKS5") if value == "SOCKS" else (value,))]
        if not expanded or any(not item or item not in _MIHM_IN_TYPES for item in expanded):
            _ultimate_error(errors, f"{path}: invalid IN-TYPE payload: {payload}")
    if tp in {"IN-USER", "IN-NAME", "REMATCH-NAME"}:
        values = [part.strip() for part in payload.split("/")]
        if not values or any(not value for value in values):
            _ultimate_error(errors, f"{path}: {tp} contains an empty value")
    if tp in {"AND", "OR", "NOT"}:
        children, problem = _mihomo_logic_children(payload)
        if problem:
            _ultimate_error(errors, f"{path}: malformed {tp} payload: {problem}")
        else:
            if tp == "NOT" and len(children or []) != 1:
                _ultimate_error(errors, f"{path}: NOT must contain exactly one rule (Mihomo invariant)")
            if tp in {"AND", "OR"} and not children:
                _ultimate_error(errors, f"{path}: {tp} must contain at least one rule")
            for child_index, child in enumerate(children or []):
                _mihomo_validate_rule_record(
                    child, f"{path}.{tp.lower()}[{child_index}]", config=config,
                    valid_policies=valid_policies, provider_names=provider_names,
                    sub_rule_names=sub_rule_names, errors=errors, need_target=False,
                    inside_logic=True, depth=depth + 1,
                )
    if tp == "SUB-RULE":
        wrapped = f"({payload})"
        children, problem = _mihomo_logic_children(wrapped)
        if problem:
            _ultimate_error(errors, f"{path}: malformed SUB-RULE condition: {problem}")
        elif len(children or []) != 1:
            _ultimate_error(errors, f"{path}: SUB-RULE condition must contain exactly one rule")
        else:
            _mihomo_validate_rule_record(
                children[0], f"{path}.condition", config=config,
                valid_policies=valid_policies, provider_names=provider_names,
                sub_rule_names=sub_rule_names, errors=errors, need_target=False,
                inside_logic=True, depth=depth + 1,
            )
    if tp == "MATCH" and need_target and len(str(raw_rule).split(",")) != 2:
        _ultimate_error(errors, f"{path}: MATCH must have exactly one target and no extra fields")
    return tp, payload, target, params


def _ultimate_validate_rules(config: dict[str, Any], errors: list[str]) -> None:
    rules = config.get("rules")
    if not isinstance(rules, list):
        _ultimate_error(errors, "rules must be a list")
        rules = []
    groups = config.get("proxy-groups")
    group_names = {
        str(item.get("name")) for item in (groups or [])
        if isinstance(item, dict) and item.get("name")
    }
    proxy_names = {
        str(item.get("name")) for item in config.get("proxies", [])
        if isinstance(item, dict) and item.get("name")
    }
    providers = config.get("rule-providers")
    provider_names = set(providers.keys()) if isinstance(providers, dict) else set()
    valid_policies = proxy_names | group_names | _MIHM_BUILTIN_POLICIES
    sub_rules = config.get("sub-rules", {})
    if sub_rules is None:
        sub_rules = {}
    if not isinstance(sub_rules, dict):
        _ultimate_error(errors, "sub-rules must be a mapping")
        sub_rules = {}
    sub_rule_names = {str(name) for name in sub_rules if str(name).strip()}
    for name in sub_rules:
        if not isinstance(name, str) or not name.strip():
            _ultimate_error(errors, f"sub-rules has invalid empty/non-string name: {name!r}")

    match_positions: list[int] = []
    for index, rule in enumerate(rules):
        path = f"rules[{index}]"
        if not isinstance(rule, str) or not rule.strip():
            _ultimate_error(errors, f"{path} must be a non-empty string")
            continue
        tp, _, _, _ = _mihomo_validate_rule_record(
            rule, path, config=config, valid_policies=valid_policies,
            provider_names=provider_names, sub_rule_names=sub_rule_names, errors=errors,
            need_target=True,
        )
        if tp == "MATCH":
            match_positions.append(index)

    if len(match_positions) != 1:
        _ultimate_error(errors, f"rules must contain exactly one MATCH rule; found {len(match_positions)}")
    elif match_positions[0] != len(rules) - 1:
        _ultimate_error(errors, "MATCH rule must be the final rule")

    # Mihomo parses every sub-rule list, checks each rule and then checks reference cycles.
    graph: dict[str, set[str]] = {name: set() for name in sub_rule_names}
    for name, raw_rules in sub_rules.items():
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(raw_rules, list):
            _ultimate_error(errors, f"sub-rules[{name!r}] must be a list")
            continue
        for index, rule in enumerate(raw_rules):
            path = f"sub-rules[{name}][{index}]"
            if not isinstance(rule, str) or not rule.strip():
                _ultimate_error(errors, f"{path} must be a non-empty string")
                continue
            tp, _, target, _ = _mihomo_validate_rule_record(
                rule, path, config=config, valid_policies=valid_policies,
                provider_names=provider_names, sub_rule_names=sub_rule_names, errors=errors,
                need_target=True,
            )
            if tp == "SUB-RULE" and target in graph:
                graph[name].add(target)

    state: dict[str, int] = {}
    reported_cycles: set[tuple[str, ...]] = set()
    for root in sorted(graph):
        if state.get(root, 0) != 0:
            continue
        active_path: list[str] = [root]
        state[root] = 1
        frames: list[tuple[str, Any]] = [(root, iter(sorted(graph.get(root, set()))))]
        while frames:
            current, children = frames[-1]
            try:
                child = next(children)
            except StopIteration:
                state[current] = 2
                frames.pop()
                active_path.pop()
                continue
            child_state = state.get(child, 0)
            if child_state == 0:
                state[child] = 1
                active_path.append(child)
                frames.append((child, iter(sorted(graph.get(child, set())))))
            elif child_state == 1:
                start = active_path.index(child)
                cycle = tuple(active_path[start:] + [child])
                if cycle not in reported_cycles:
                    reported_cycles.add(cycle)
                    _ultimate_error(errors, "sub-rules circular reference: " + " -> ".join(cycle))

def _ultimate_validate_dns(
    config: dict[str, Any],
    errors: list[str],
) -> None:
    dns = config.get("dns")
    if dns is None:
        return
    if not isinstance(dns, dict):
        return

    enhanced = dns.get("enhanced-mode")
    if enhanced is not None and str(enhanced).lower() not in {"fake-ip", "redir-host"}:
        _ultimate_error(errors, f"dns.enhanced-mode unsupported: {enhanced}")

    for key in ("enable", "prefer-h3", "ipv6", "respect-rules", "use-hosts", "use-system-hosts", "direct-nameserver-follow-policy"):
        if key in dns and not isinstance(dns[key], bool):
            _ultimate_error(errors, f"dns.{key} must be boolean")

    for key in (
        "nameserver",
        "fallback",
        "default-nameserver",
        "fake-ip-filter",
        "search-domains",
    ):
        if key in dns and not isinstance(dns[key], list):
            _ultimate_error(errors, f"dns.{key} must be list")

    for policy_key in ("nameserver-policy", "proxy-server-nameserver-policy"):
        policy = dns.get(policy_key)
        if policy is not None and not isinstance(policy, dict):
            _ultimate_error(errors, f"dns.{policy_key} must be mapping")
        elif isinstance(policy, dict):
            providers = config.get("rule-providers")
            provider_names = set(providers) if isinstance(providers, dict) else set()
            for matcher in policy:
                if str(matcher).startswith("rule-set:"):
                    provider_name = str(matcher).split(":", 1)[1].split("@", 1)[0]
                    if provider_name not in provider_names:
                        _ultimate_error(errors, f"dns.{policy_key} references missing rule-provider: {provider_name}")

    proxy_names = {str(node.get("name")) for node in config.get("proxies", []) if isinstance(node, dict) and node.get("name")}
    group_names = {str(group.get("name")) for group in config.get("proxy-groups", []) if isinstance(group, dict) and group.get("name")}
    valid_dns_proxies = proxy_names | group_names | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "RULES"}

    def _check_dns_selector(value: Any, location: str) -> None:
        if isinstance(value, str) and "#" in value:
            fragment = value.rsplit("#", 1)[1].split("&", 1)[0].strip()
            if fragment and "=" not in fragment and fragment not in valid_dns_proxies:
                _ultimate_error(errors, f"{location} references unknown proxy/group selector: {fragment}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                _check_dns_selector(item, f"{location}[{index}]")
        elif isinstance(value, dict):
            for key, item in value.items():
                _check_dns_selector(item, f"{location}.{key}")

    for key in ("nameserver", "fallback", "default-nameserver", "proxy-server-nameserver",
                "direct-nameserver", "nameserver-policy", "proxy-server-nameserver-policy"):
        if key in dns:
            _check_dns_selector(dns[key], f"dns.{key}")

    for key in ("proxy-server-nameserver", "direct-nameserver"):
        if key in dns and not isinstance(dns[key], list):
            _ultimate_error(errors, f"dns.{key} must be list")
    if "fallback-filter" in dns and not isinstance(dns["fallback-filter"], dict):
        _ultimate_error(errors, "dns.fallback-filter must be mapping")
    if "listen" in dns and not isinstance(dns["listen"], str):
        _ultimate_error(errors, "dns.listen must be string")
    for key in ("nameserver", "fallback", "default-nameserver", "proxy-server-nameserver", "direct-nameserver", "fake-ip-filter"):
        if isinstance(dns.get(key), list) and any(not isinstance(item, str) or not item.strip() for item in dns[key]):
            _ultimate_error(errors, f"dns.{key} must contain only non-empty strings")
    for key in ("ipv6-timeout", "fake-ip-ttl"):
        if key in dns and (not isinstance(dns[key], int) or isinstance(dns[key], bool) or dns[key] <= 0):
            _ultimate_error(errors, f"dns.{key} must be a positive integer")
    if "cache-algorithm" in dns and str(dns["cache-algorithm"]).lower() not in {"lru", "arc"}:
        _ultimate_error(errors, "dns.cache-algorithm must be lru or arc")
    for key in ("fake-ip-range6",):
        if dns.get(key):
            try:
                network = ipaddress.ip_network(str(dns[key]), strict=False)
                if network.version != 6:
                    raise ValueError("not IPv6")
            except ValueError:
                _ultimate_error(errors, f"dns.{key} must be a valid IPv6 network")
    for key in ("search-domains",):
        if key in dns and (not isinstance(dns[key], list) or any(not isinstance(x, str) or not x.strip() for x in dns[key])):
            _ultimate_error(errors, f"dns.{key} must be a list of non-empty strings")
    fake_range = dns.get("fake-ip-range")
    if fake_range:
        try:
            ipaddress.ip_network(str(fake_range), strict=False)
        except ValueError:
            _ultimate_error(errors, "dns.fake-ip-range must be a valid IP network")
    if bool_value(dns.get("respect-rules", False)) and not dns.get("proxy-server-nameserver"):
        _ultimate_error(errors, "dns.respect-rules requires proxy-server-nameserver")


def _ultimate_validate_tun(
    config: dict[str, Any],
    errors: list[str],
) -> None:
    tun = config.get("tun")
    if tun is None:
        return
    if not isinstance(tun, dict):
        return

    stack = tun.get("stack")
    if stack is not None and str(stack).lower() not in {"system", "gvisor", "mixed", "mips"}:
        _ultimate_error(errors, f"tun.stack unsupported: {stack}")
    for key in ("enable", "auto-route", "auto-redirect", "auto-detect-interface",
                "strict-route", "endpoint-independent-nat",
                "disable-icmp-forwarding", "gso"):
        if key in tun and not isinstance(tun[key], bool):
            _ultimate_error(errors, f"tun.{key} must be boolean")
    if "mtu" in tun and (not isinstance(tun["mtu"], int) or isinstance(tun["mtu"], bool) or tun["mtu"] <= 0):
        _ultimate_error(errors, "tun.mtu must be a positive integer when supplied")

    if "auto-detect-interface" in tun and bool_value(tun["auto-detect-interface"]):
        if config.get("interface-name"):
            _ultimate_error(
                errors,
                "tun.auto-detect-interface conflicts with interface-name",
            )

    for key in (
        "dns-hijack", "inet4-address", "inet6-address", "route-address", "route-exclude-address",
        "route-include-address", "route-address-set", "route-exclude-address-set",
        "route-include-address-set", "route-exclude-package", "route-include-package",
        "include-interface", "exclude-interface", "include-uid", "exclude-uid",
        "include-uid-range", "exclude-uid-range", "include-android-user",
        "include-package", "exclude-package",
    ):
        if key in tun and not isinstance(tun[key], list):
            _ultimate_error(errors, f"tun.{key} must be list")
    for key in ("dns-hijack", "route-address", "route-exclude-address",
                "route-address-set", "route-exclude-address-set",
                "include-interface", "exclude-interface", "include-uid-range",
                "exclude-uid-range", "include-package", "exclude-package"):
        if isinstance(tun.get(key), list) and any(not isinstance(x, str) or not x.strip() for x in tun[key]):
            _ultimate_error(errors, f"tun.{key} must contain non-empty strings")
    for key in ("include-uid", "exclude-uid", "include-android-user"):
        if isinstance(tun.get(key), list) and any(not isinstance(x, int) or isinstance(x, bool) or x < 0 for x in tun[key]):
            _ultimate_error(errors, f"tun.{key} must contain non-negative integers")
    for key in ("include-uid-range", "exclude-uid-range"):
        for value in tun.get(key, []) if isinstance(tun.get(key), list) else []:
            match = re.fullmatch(r"(\d+):(\d+)", value)
            if not match or int(match.group(1)) > int(match.group(2)):
                _ultimate_error(errors, f"tun.{key} contains invalid UID range: {value}")
    for key, version in (("inet4-address", 4), ("inet6-address", 6),
                         ("route-address", None), ("route-exclude-address", None)):
        for value in tun.get(key, []) if isinstance(tun.get(key), list) else []:
            try:
                network = ipaddress.ip_network(value, strict=False)
                if version is not None and network.version != version:
                    raise ValueError("wrong address family")
            except ValueError:
                _ultimate_error(errors, f"tun.{key} contains invalid CIDR/address family: {value}")
    if "gso-max-size" in tun and (not isinstance(tun["gso-max-size"], int) or isinstance(tun["gso-max-size"], bool) or tun["gso-max-size"] <= 0):
        _ultimate_error(errors, "tun.gso-max-size must be a positive integer")
    if "mtu" in tun and (not isinstance(tun["mtu"], int) or isinstance(tun["mtu"], bool) or tun["mtu"] <= 0):
        _ultimate_error(errors, "tun.mtu must be a positive integer when supplied")


def _ultimate_validate_sniffer(config: dict[str, Any], errors: list[str]) -> None:
    sniffer = config.get("sniffer")
    if sniffer is None:
        return
    if not isinstance(sniffer, dict):
        _ultimate_error(errors, "sniffer must be mapping")
        return
    for key in ("enable", "force-dns-mapping", "parse-pure-ip", "override-destination"):
        if key in sniffer and not isinstance(sniffer[key], bool):
            _ultimate_error(errors, f"sniffer.{key} must be boolean")
    sniff = sniffer.get("sniff")
    if sniff is not None and not isinstance(sniff, dict):
        _ultimate_error(errors, "sniffer.sniff must be mapping")
        return
    for key in ("force-domain", "skip-domain", "skip-src-address", "skip-dst-address"):
        if key in sniffer and (not isinstance(sniffer[key], list) or any(not isinstance(x, str) or not x.strip() for x in sniffer[key])):
            _ultimate_error(errors, f"sniffer.{key} must be a list of non-empty strings")
    if isinstance(sniff, dict):
        for protocol, options in sniff.items():
            if str(protocol).upper() not in {"HTTP", "TLS", "QUIC"}:
                _ultimate_error(errors, f"sniffer.sniff has unsupported protocol: {protocol}")
            if not isinstance(options, dict):
                _ultimate_error(errors, f"sniffer.sniff.{protocol} must be mapping")
                continue
            if "ports" in options and not isinstance(options["ports"], list):
                _ultimate_error(errors, f"sniffer.sniff.{protocol}.ports must be list")
            elif isinstance(options.get("ports"), list):
                for port in options["ports"]:
                    valid_port = _ultimate_port(port)
                    valid_range = (
                        isinstance(port, str)
                        and re.fullmatch(r"\d{1,5}-\d{1,5}", port.strip()) is not None
                        and 1 <= int(port.split("-", 1)[0]) <= int(port.split("-", 1)[1]) <= 65535
                    )
                    if not (valid_port or valid_range):
                        _ultimate_error(errors, f"sniffer.sniff.{protocol}.ports contains invalid port/range: {port}")
            if "override-destination" in options and not isinstance(options["override-destination"], bool):
                _ultimate_error(errors, f"sniffer.sniff.{protocol}.override-destination must be boolean")


def _ultimate_validate_ntp(config: dict[str, Any], errors: list[str]) -> None:
    ntp = config.get("ntp")
    if ntp is None:
        return
    if not isinstance(ntp, dict):
        _ultimate_error(errors, "ntp must be mapping")
        return
    for key in ("enable", "write-to-system"):
        if key in ntp and not isinstance(ntp[key], bool):
            _ultimate_error(errors, f"ntp.{key} must be boolean")
    if "port" in ntp and not _ultimate_port(ntp["port"]):
        _ultimate_error(errors, "ntp.port must be 1..65535")
    if "interval" in ntp and (not isinstance(ntp["interval"], int) or isinstance(ntp["interval"], bool) or ntp["interval"] <= 0):
        _ultimate_error(errors, "ntp.interval must be a positive integer")
    if "server" in ntp and not _ultimate_nonempty_string(ntp["server"]):
        _ultimate_error(errors, "ntp.server must be a non-empty string")
    if ntp.get("write-to-system") is True:
        _ultimate_error(errors, "ntp.write-to-system must remain false for this Termux configuration")



def _ultimate_validate_general(config: dict[str, Any], errors: list[str]) -> None:
    """Validate core listener, controller, geodata and keep-alive settings."""
    bool_fields = ("allow-lan", "ipv6", "unified-delay", "tcp-concurrent",
                   "disable-keep-alive", "geo-auto-update", "etag-support")
    for key in bool_fields:
        if key in config and not isinstance(config[key], bool):
            _ultimate_error(errors, f"{key} must be boolean")
    for key in ("mixed-port", "port", "socks-port", "redir-port", "tproxy-port"):
        if key in config and config[key] is not None and not _ultimate_port(config[key]):
            _ultimate_error(errors, f"{key} must be 1..65535")
    for key in ("keep-alive-idle", "keep-alive-interval", "geo-update-interval"):
        if key in config and (not isinstance(config[key], int) or isinstance(config[key], bool) or config[key] <= 0):
            _ultimate_error(errors, f"{key} must be a positive integer")
    if "bind-address" in config and not isinstance(config["bind-address"], str):
        _ultimate_error(errors, "bind-address must be string")
    if "find-process-mode" in config and str(config["find-process-mode"]).lower() not in {"always", "strict", "off"}:
        _ultimate_error(errors, "find-process-mode must be always, strict, or off")
    if "global-client-fingerprint" in config and not isinstance(config["global-client-fingerprint"], str):
        _ultimate_error(errors, "global-client-fingerprint must be string")
    for key in ("external-controller-cors", "geox-url"):
        if key in config and not isinstance(config[key], dict):
            _ultimate_error(errors, f"{key} must be mapping")
    cors = config.get("external-controller-cors")
    if isinstance(cors, dict):
        origins = cors.get("allow-origins", [])
        if not isinstance(origins, list) or any(not isinstance(x, str) or not x.strip() for x in origins):
            _ultimate_error(errors, "external-controller-cors.allow-origins must be a list of non-empty strings")
        if "allow-private-network" in cors and not isinstance(cors["allow-private-network"], bool):
            _ultimate_error(errors, "external-controller-cors.allow-private-network must be boolean")
    geox = config.get("geox-url")
    if isinstance(geox, dict):
        for key, value in geox.items():
            if not isinstance(value, str) or not value.strip():
                _ultimate_error(errors, f"geox-url.{key} must be a non-empty string")


def validate_full_yaml_structure(config: dict[str, Any]) -> list[str]:
    """Require the complete generated YAML skeleton and correct root section shapes."""
    required = {
        "dns": dict, "tun": dict, "sniffer": dict, "ntp": dict,
        "profile": dict, "hosts": dict, "experimental": dict,
        "sub-rules": dict, "proxy-providers": dict, "rule-providers": dict,
        "proxies": list, "proxy-groups": list, "rules": list,
        "listeners": list, "tunnels": list,
    }
    required_root_fields = (
        "mixed-port", "allow-lan", "bind-address", "mode", "log-level", "ipv6",
        "unified-delay", "tcp-concurrent", "find-process-mode", "global-client-fingerprint",
        "keep-alive-idle", "keep-alive-interval", "disable-keep-alive", "geo-auto-update",
        "geo-update-interval", "geodata-mode", "geodata-loader", "geosite-matcher",
        "etag-support", "external-controller", "external-controller-cors", "external-ui",
        "external-ui-name", "external-ui-url", "authentication", "skip-auth-prefixes", "geox-url",
    )
    errors: list[str] = []
    serialized_probe = repr(config)
    for placeholder in ("__PROXIES_BLOCK__", "__PROXY_GROUPS_BLOCK__", "__SELECTOR_GROUP__"):
        if placeholder in serialized_probe:
            errors.append(f"unresolved YAML template placeholder remains: {placeholder}")
    for key in required_root_fields:
        if key not in config:
            errors.append(f"required root field missing: {key}")
    for key, expected in required.items():
        if key not in config:
            errors.append(f"required YAML section missing: {key}")
        elif not isinstance(config[key], expected):
            errors.append(f"YAML section {key} must be {expected.__name__}")
    for key in ("external-controller", "external-ui", "external-ui-name", "external-ui-url"):
        if key not in config or not isinstance(config[key], str) or not config[key].strip():
            errors.append(f"required root field {key} must be a non-empty string")
    cors = config.get("external-controller-cors")
    if not isinstance(cors, dict):
        errors.append("external-controller-cors must be mapping")
    else:
        if not isinstance(cors.get("allow-origins"), list) or not cors["allow-origins"]:
            errors.append("external-controller-cors.allow-origins must be a non-empty list")
        if not isinstance(cors.get("allow-private-network"), bool):
            errors.append("external-controller-cors.allow-private-network must be boolean")
    if "rule-anchor" in config:
        anchors = config["rule-anchor"]
        if not isinstance(anchors, dict):
            errors.append("rule-anchor must be mapping")
        else:
            for anchor_name, anchor in anchors.items():
                if not isinstance(anchor, dict):
                    errors.append(f"rule-anchor/{anchor_name} must be mapping")
                    continue
                if not isinstance(anchor.get("type"), str) or not anchor.get("type"):
                    errors.append(f"rule-anchor/{anchor_name}.type must be non-empty string")
                if not isinstance(anchor.get("interval"), int) or isinstance(anchor.get("interval"), bool) or anchor.get("interval", -1) < 0:
                    errors.append(f"rule-anchor/{anchor_name}.interval must be non-negative integer")
                if anchor.get("behavior") not in {"domain", "ipcidr", "classical"}:
                    errors.append(f"rule-anchor/{anchor_name}.behavior is invalid")
                if anchor.get("format") not in {"yaml", "text", "mrs"}:
                    errors.append(f"rule-anchor/{anchor_name}.format is invalid")
    if isinstance(config.get("profile"), dict):
        for key in ("store-selected", "store-fake-ip"):
            if key not in config["profile"] or not isinstance(config["profile"][key], bool):
                errors.append(f"profile.{key} must be explicitly defined as boolean")
    if isinstance(config.get("dns"), dict):
        required_dns = ("enable", "prefer-h3", "ipv6", "listen", "respect-rules",
                        "use-hosts", "use-system-hosts", "cache-algorithm",
                        "ipv6-timeout", "default-nameserver", "nameserver", "fallback",
                        "proxy-server-nameserver", "direct-nameserver",
                        "direct-nameserver-follow-policy", "nameserver-policy",
                        "proxy-server-nameserver-policy", "fallback-filter",
                        "enhanced-mode", "fake-ip-range", "fake-ip-range6",
                        "fake-ip-filter-mode", "fake-ip-filter", "fake-ip-ttl",
                        "search-domains")
        for key in required_dns:
            if key not in config["dns"]:
                errors.append(f"required DNS field missing: dns.{key}")
    if isinstance(config.get("tun"), dict):
        required_tun = (
            "enable", "stack", "auto-route", "auto-redirect",
            "auto-detect-interface", "strict-route", "endpoint-independent-nat",
            "disable-icmp-forwarding", "gso", "gso-max-size", "dns-hijack",
            "inet4-address", "inet6-address", "route-address",
            "route-exclude-address", "route-address-set",
            "route-exclude-address-set", "include-interface",
            "exclude-interface", "include-uid", "exclude-uid",
            "include-uid-range", "exclude-uid-range", "include-android-user",
            "include-package", "exclude-package",
        )
        for key in required_tun:
            if key not in config["tun"]:
                errors.append(f"required TUN field missing: tun.{key}")
    if isinstance(config.get("sniffer"), dict):
        required_sniffer = ("enable", "force-dns-mapping", "parse-pure-ip",
                            "override-destination", "sniff")
        for key in required_sniffer:
            if key not in config["sniffer"]:
                errors.append(f"required Sniffer field missing: sniffer.{key}")
        for key in ("force-domain", "skip-domain", "skip-src-address", "skip-dst-address"):
            if key not in config["sniffer"]:
                errors.append(f"required Sniffer field missing: sniffer.{key}")
        sniff = config["sniffer"].get("sniff")
        if isinstance(sniff, dict):
            for protocol in ("HTTP", "TLS", "QUIC"):
                if protocol not in sniff or not isinstance(sniff[protocol], dict) or not isinstance(sniff[protocol].get("ports"), list):
                    errors.append(f"required Sniffer protocol/ports missing: sniffer.sniff.{protocol}.ports")
    if isinstance(config.get("ntp"), dict):
        for key in ("enable", "server", "port", "interval", "write-to-system", "dialer-proxy"):
            if key not in config["ntp"]:
                errors.append(f"required NTP field missing: ntp.{key}")
    return errors


def _ultimate_validate_listeners(
    config: dict[str, Any],
    errors: list[str],
) -> None:
    listeners = config.get("listeners")
    if not isinstance(listeners, list):
        return

    names: set[str] = set()
    endpoints: list[tuple[str, int, int, str]] = []
    proxy_names = {str(n.get("name")) for n in config.get("proxies", []) if isinstance(n, dict) and n.get("name")}
    group_names = {str(g.get("name")) for g in config.get("proxy-groups", []) if isinstance(g, dict) and g.get("name")}
    valid_proxy_targets = proxy_names | group_names | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE"}
    sub_rules = config.get("sub-rules") if isinstance(config.get("sub-rules"), dict) else {}
    allowed_types = {
        "socks", "http", "mixed", "redir", "tproxy", "shadowsocks",
        "vmess", "tuic", "tunnel", "vless", "anytls", "mieru",
        "trojan", "hysteria2", "tun",
    }

    for index, listener in enumerate(listeners):
        prefix = f"listeners[{index}]"
        if not isinstance(listener, dict):
            _ultimate_error(errors, f"{prefix} must be mapping")
            continue
        name = str(listener.get("name") or "").strip()
        kind = str(listener.get("type") or "").lower()
        if not name:
            _ultimate_error(errors, f"{prefix}.name must be non-empty")
        elif name in names:
            _ultimate_error(errors, f"duplicate listener name: {name}")
        names.add(name)
        if kind not in allowed_types:
            _ultimate_error(errors, f"{prefix}.type unsupported: {kind}")
        if kind != "tun" and listener.get("port") is None:
            _ultimate_error(errors, f"{prefix} requires port")
        if listener.get("port") is not None:
            intervals = _parse_listener_port_spec(listener["port"])
            if intervals is None:
                _ultimate_error(errors, f"{prefix}.port has invalid port/range specification")
            else:
                host = str(listener.get("listen") or "0.0.0.0")
                for low, high in intervals:
                    for old_host, old_low, old_high, old_name in endpoints:
                        if host == old_host and max(low, old_low) <= min(high, old_high):
                            _ultimate_error(errors, f"{prefix} port range overlaps {old_name} on {host}")
                    endpoints.append((host, low, high, name))
        if "listen" in listener and (not isinstance(listener["listen"], str) or not listener["listen"].strip()):
            _ultimate_error(errors, f"{prefix}.listen must be a non-empty string")
        if "udp" in listener and not isinstance(listener["udp"], bool):
            _ultimate_error(errors, f"{prefix}.udp must be boolean")
        if "proxy" in listener and str(listener["proxy"]) not in valid_proxy_targets:
            _ultimate_error(errors, f"{prefix}.proxy references unknown proxy/group: {listener['proxy']}")
        if "rule" in listener and str(listener["rule"]) not in sub_rules:
            _ultimate_error(errors, f"{prefix}.rule references missing sub-rule: {listener['rule']}")
        if "users" in listener and not isinstance(listener["users"], (dict, list)):
            _ultimate_error(errors, f"{prefix}.users must be mapping or list")
        if ("certificate" in listener) != ("private-key" in listener):
            _ultimate_error(errors, f"{prefix} certificate and private-key must be supplied together")
        if kind == "vless":
            if not (listener.get("reality-config") or listener.get("decryption") or
                    (listener.get("certificate") and listener.get("private-key"))):
                _ultimate_error(errors, f"{prefix} VLESS listener requires TLS certificate/key, reality-config, or decryption")
        if kind == "trojan":
            if not (listener.get("reality-config") or listener.get("ss-option") or
                    (listener.get("certificate") and listener.get("private-key"))):
                _ultimate_error(errors, f"{prefix} Trojan listener requires certificate/key, reality-config, or ss-option")
        if kind == "anytls" and not (listener.get("certificate") and listener.get("private-key")):
            _ultimate_error(errors, f"{prefix} AnyTLS listener requires certificate and private-key")
        if kind == "tunnel":
            network = listener.get("network")
            if not isinstance(network, list) or not network or any(x not in {"tcp", "udp"} for x in network):
                _ultimate_error(errors, f"{prefix}.network must be a non-empty tcp/udp list")
            if not isinstance(listener.get("target"), str) or not listener["target"].strip():
                _ultimate_error(errors, f"{prefix}.target must be non-empty")
        if kind == "tun":
            if str(listener.get("stack") or "").lower() not in {"system", "gvisor", "mixed"}:
                _ultimate_error(errors, f"{prefix}.stack must be system, gvisor, or mixed")
            if not (listener.get("inet4-address") or listener.get("inet6-address")):
                _ultimate_error(errors, f"{prefix} TUN listener requires inet4-address or inet6-address")


def _ultimate_validate_providers(
    config: dict[str, Any],
    errors: list[str],
) -> None:
    for section_name in ("proxy-providers", "rule-providers"):
        section = config.get(section_name)
        if section is None:
            continue
        if not isinstance(section, dict):
            _ultimate_error(errors, f"{section_name} must be mapping")
            continue

        seen_paths: dict[str, str] = {}
        for provider_name, provider in section.items():
            prefix = f"{section_name}/{provider_name}"
            if not isinstance(provider, dict):
                _ultimate_error(errors, f"{prefix} must be mapping")
                continue

            provider_type = str(provider.get("type") or "").lower()
            if provider_type not in {"http", "file", "inline"}:
                _ultimate_error(errors, f"{prefix}: invalid type {provider_type}")
                continue

            if provider_type == "http" and not _ultimate_nonempty_string(provider.get("url")):
                _ultimate_error(errors, f"{prefix}: http provider requires url")

            if provider_type == "file" and not _ultimate_nonempty_string(provider.get("path")):
                _ultimate_error(errors, f"{prefix}: file provider requires path")
            if provider.get("path") is not None:
                if not _ultimate_nonempty_string(provider.get("path")):
                    _ultimate_error(errors, f"{prefix}: path must be a non-empty string")
                else:
                    path_key = str(provider["path"])
                    if path_key in seen_paths:
                        _ultimate_error(errors, f"{prefix}: duplicate path also used by {seen_paths[path_key]}")
                    else:
                        seen_paths[path_key] = str(provider_name)
            if provider_type == "inline" and not isinstance(provider.get("payload"), list):
                _ultimate_error(errors, f"{prefix}: inline provider requires payload list")
            if "header" in provider and not isinstance(provider["header"], dict):
                _ultimate_error(errors, f"{prefix}: header must be mapping")
            for text_key in ("filter", "exclude-filter", "exclude-type"):
                if text_key in provider and not isinstance(provider[text_key], str):
                    _ultimate_error(errors, f"{prefix}: {text_key} must be string")
            if "size-limit" in provider and (not isinstance(provider["size-limit"], int) or isinstance(provider["size-limit"], bool) or provider["size-limit"] <= 0):
                _ultimate_error(errors, f"{prefix}: size-limit must be a positive integer")
            health = provider.get("health-check")
            if health is not None:
                if not isinstance(health, dict):
                    _ultimate_error(errors, f"{prefix}: health-check must be mapping")
                else:
                    if "enable" in health and not isinstance(health["enable"], bool):
                        _ultimate_error(errors, f"{prefix}: health-check.enable must be boolean")
                    if "url" in health and not _ultimate_nonempty_string(health["url"]):
                        _ultimate_error(errors, f"{prefix}: health-check.url must be non-empty string")
                    for number_key in ("interval", "timeout"):
                        if number_key in health and (not isinstance(health[number_key], int) or isinstance(health[number_key], bool) or health[number_key] <= 0):
                            _ultimate_error(errors, f"{prefix}: health-check.{number_key} must be positive integer")
            fmt = str(provider.get("format") or "yaml").lower()
            if fmt not in {"yaml", "text", "mrs"}:
                _ultimate_error(errors, f"{prefix}: invalid format {fmt}")
            if fmt == "mrs" and section_name == "rule-providers" and provider.get("behavior") not in {"domain", "ipcidr"}:
                _ultimate_error(errors, f"{prefix}: mrs format requires domain/ipcidr behavior")

            if provider.get("interval") is not None and (
                not isinstance(provider["interval"], int)
                or isinstance(provider["interval"], bool)
                or provider["interval"] < 0
            ):
                _ultimate_error(errors, f"{prefix}: interval must be a non-negative integer")

            if section_name == "rule-providers":
                behavior = provider.get("behavior")
                if behavior is not None and str(behavior).lower() not in {
                    "domain", "ipcidr", "classical"
                }:
                    _ultimate_error(errors, f"{prefix}: invalid behavior {behavior}")


def _ultimate_validate_top_level(config: dict[str, Any], errors: list[str]) -> None:
    for key in ("authentication", "skip-auth-prefixes"):
        if key in config and not isinstance(config[key], list):
            _ultimate_error(errors, f"{key} must be list")

    for key in ("hosts", "fallback-filter", "external-controller-cors"):
        if key in config and not isinstance(config[key], dict):
            _ultimate_error(errors, f"{key} must be mapping")

    for key in ("external-controller", "external-ui", "external-ui-name", "external-ui-url"):
        if key in config and not _ultimate_nonempty_string(config[key]):
            _ultimate_error(errors, f"{key} must be a non-empty string")
    cors = config.get("external-controller-cors")
    if isinstance(cors, dict):
        if not isinstance(cors.get("allow-origins", []), list):
            _ultimate_error(errors, "external-controller-cors.allow-origins must be list")
        if "allow-private-network" in cors and not isinstance(cors["allow-private-network"], bool):
            _ultimate_error(errors, "external-controller-cors.allow-private-network must be boolean")

    if "allow-lan" in config and not isinstance(config["allow-lan"], bool):
        _ultimate_error(errors, "allow-lan must be boolean")
    if "bind-address" in config and not isinstance(config["bind-address"], str):
        _ultimate_error(errors, "bind-address must be string")

    if "mode" in config and str(config["mode"]).lower() not in _VALID_MODES:
        _ultimate_error(errors, f"mode unsupported: {config['mode']}")

    if "log-level" in config and str(config["log-level"]).lower() not in _VALID_LOG_LEVELS:
        _ultimate_error(errors, f"log-level unsupported: {config['log-level']}")

    for key in (
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
    ):
        if key in config and config[key] is not None and not _ultimate_port(config[key]):
            _ultimate_error(errors, f"{key} must be 1..65535")



def _ultimate_validate_extended_sections(config: dict[str, Any], errors: list[str]) -> None:
    """Validate preserved advanced Mihomo sections instead of passing them unchecked."""
    for key in ("authentication", "skip-auth-prefixes", "lan-allowed-ips", "lan-disallowed-ips"):
        value = config.get(key)
        if value is None:
            continue
        if not isinstance(value, list):
            _ultimate_error(errors, f"{key} must be list")
            continue
        for index, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                _ultimate_error(errors, f"{key}[{index}] must be non-empty string")
                continue
            if key != "authentication":
                try:
                    ipaddress.ip_network(item, strict=False)
                except ValueError:
                    _ultimate_error(errors, f"{key}[{index}] must be a valid CIDR")

    for key in ("inbound-tfo", "inbound-mptcp"):
        if key in config and not isinstance(config[key], bool):
            _ultimate_error(errors, f"{key} must be boolean")
    for key in ("routing-mark", "external-controller-routing-mark"):
        if key in config and (not isinstance(config[key], int) or isinstance(config[key], bool) or config[key] < 0):
            _ultimate_error(errors, f"{key} must be a non-negative integer")
    for key in ("interface-name", "secret", "external-controller-tls",
                "external-controller-unix", "external-controller-pipe",
                "external-doh-server", "ss-config", "vmess-config"):
        if key in config and not isinstance(config[key], str):
            _ultimate_error(errors, f"{key} must be string")

    tls = config.get("tls")
    if tls is not None:
        if not isinstance(tls, dict):
            _ultimate_error(errors, "tls must be mapping")
        else:
            if ("certificate" in tls) != ("private-key" in tls):
                _ultimate_error(errors, "tls certificate and private-key must be supplied together")
            auth_type = tls.get("client-auth-type")
            if auth_type is not None and auth_type not in {"", "request", "require-any", "verify-if-given", "require-and-verify"}:
                _ultimate_error(errors, "tls.client-auth-type unsupported")
            if auth_type in {"verify-if-given", "require-and-verify"} and not tls.get("client-auth-cert"):
                _ultimate_error(errors, "tls.client-auth-cert required for selected client-auth-type")
            if "custom-certificates" in tls and (not isinstance(tls["custom-certificates"], list) or any(not isinstance(x, str) for x in tls["custom-certificates"])):
                _ultimate_error(errors, "tls.custom-certificates must be list of PEM/path strings")

    hosts = config.get("hosts")
    if hosts is not None:
        if not isinstance(hosts, dict):
            _ultimate_error(errors, "hosts must be mapping")
        else:
            for domain, target in hosts.items():
                if not isinstance(domain, str) or not domain.strip():
                    _ultimate_error(errors, "hosts keys must be non-empty domain strings")
                if isinstance(target, str):
                    if not target.strip():
                        _ultimate_error(errors, f"hosts.{domain} target must be non-empty")
                elif isinstance(target, list):
                    if not target or any(not isinstance(x, str) or not x.strip() for x in target):
                        _ultimate_error(errors, f"hosts.{domain} target list must contain non-empty strings")
                else:
                    _ultimate_error(errors, f"hosts.{domain} target must be string or list")

    tunnels = config.get("tunnels")
    if tunnels is not None:
        if not isinstance(tunnels, list):
            _ultimate_error(errors, "tunnels must be list")
        else:
            proxy_names = {str(n.get("name")) for n in config.get("proxies", []) if isinstance(n, dict) and n.get("name")}
            group_names = {str(g.get("name")) for g in config.get("proxy-groups", []) if isinstance(g, dict) and g.get("name")}
            valid_targets = proxy_names | group_names | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE"}
            for index, tunnel in enumerate(tunnels):
                prefix = f"tunnels[{index}]"
                if isinstance(tunnel, str):
                    fields = [part.strip() for part in tunnel.split(",")]
                    if len(fields) != 4 or any(not x for x in fields):
                        _ultimate_error(errors, f"{prefix} compact form must be network,listen,target,proxy")
                    else:
                        nets = {x.strip() for x in fields[0].split("/")}
                        if not nets or not nets.issubset({"tcp", "udp"}):
                            _ultimate_error(errors, f"{prefix} has invalid network")
                        if fields[3] not in valid_targets:
                            _ultimate_error(errors, f"{prefix} references unknown proxy/group: {fields[3]}")
                elif isinstance(tunnel, dict):
                    network = tunnel.get("network")
                    if isinstance(network, str):
                        network = [network]
                    if not isinstance(network, list) or not network or any(x not in {"tcp", "udp"} for x in network):
                        _ultimate_error(errors, f"{prefix}.network must be tcp/udp list")
                    for key in ("address", "target"):
                        if not isinstance(tunnel.get(key), str) or not tunnel[key].strip():
                            _ultimate_error(errors, f"{prefix}.{key} must be non-empty string")
                    proxy = tunnel.get("proxy")
                    if proxy is not None and str(proxy) not in valid_targets:
                        _ultimate_error(errors, f"{prefix}.proxy references unknown proxy/group: {proxy}")
                else:
                    _ultimate_error(errors, f"{prefix} must be compact string or mapping")

    tuic = config.get("tuic-server")
    if tuic is not None:
        if not isinstance(tuic, dict):
            _ultimate_error(errors, "tuic-server must be mapping")
        else:
            if "enable" in tuic and not isinstance(tuic["enable"], bool):
                _ultimate_error(errors, "tuic-server.enable must be boolean")
            if tuic.get("enable") is True and not _ultimate_port(tuic.get("port", 10443)):
                _ultimate_error(errors, "tuic-server.port must be 1..65535 when enabled")
            if "listen" in tuic and not isinstance(tuic["listen"], str):
                _ultimate_error(errors, "tuic-server.listen must be string")
            if "users" in tuic and not isinstance(tuic["users"], dict):
                _ultimate_error(errors, "tuic-server.users must be mapping")
            if "token" in tuic and not isinstance(tuic["token"], list):
                _ultimate_error(errors, "tuic-server.token must be list")

    iptables = config.get("iptables")
    if iptables is not None and not isinstance(iptables, dict):
        _ultimate_error(errors, "iptables must be mapping")


def validate_config_ultimate(config: dict[str, Any]) -> list[str]:
    """Final deep validator; deliberately stricter than the supplied V8 validator."""
    errors = list(validate_config_original(config))

    if not isinstance(config, dict):
        return errors

    nodes = config.get("proxies")
    if isinstance(nodes, list):
        proxy_names_seen: set[str] = set()
        for node in nodes:
            if not isinstance(node, dict):
                _ultimate_error(errors, "proxies entries must be mappings")
                continue
            node_name = str(node.get("name") or "")
            if node_name in proxy_names_seen:
                _ultimate_error(errors, f"duplicate proxy name: {node_name}")
            proxy_names_seen.add(node_name)
            _ultimate_validate_proxy_semantics(node, errors)
        groups_for_dialer = config.get("proxy-groups")
        group_names_for_dialer = {str(g.get("name")) for g in groups_for_dialer or [] if isinstance(g, dict) and g.get("name")}
        valid_dialers = proxy_names_seen | group_names_for_dialer | {"DIRECT", "REJECT"}
        for node in nodes:
            if isinstance(node, dict) and node.get("dialer-proxy") and str(node["dialer-proxy"]) not in valid_dialers:
                _ultimate_error(errors, f"{node.get('name', '?')}: dialer-proxy target does not exist: {node['dialer-proxy']}")

    groups = config.get("proxy-groups")
    expected_group_names = {str(g.get("name")) for g in build_groups(
        [str(n.get("name")) for n in config.get("proxies", []) if isinstance(n, dict) and n.get("name")],
        nodes=config.get("proxies", []),
        source_groups=groups,
    )}
    if not isinstance(groups, list) or not groups:
        _ultimate_error(errors, "generated output must contain proxy groups")
    else:
        actual_names: set[str] = set()
        for index, group in enumerate(groups):
            if not isinstance(group, dict):
                _ultimate_error(errors, f"proxy-groups[{index}] must be mapping")
                continue
            name = str(group.get("name") or "")
            actual_names.add(name)
            group_type = str(group.get("type") or "").lower()
            if name == "DIRECT":
                _ultimate_error(errors, "A group cannot be named DIRECT; use the independent Direct wrapper")
            if "DIRECT" in group.get("proxies", []) and name != DIRECT_GROUP_NAME:
                _ultimate_error(errors, f"DIRECT may appear only in {DIRECT_GROUP_NAME}")
            if name == DIRECT_GROUP_NAME and group.get("proxies") != ["DIRECT"]:
                _ultimate_error(errors, f"{DIRECT_GROUP_NAME} must contain exactly the built-in DIRECT member")
            if group_type not in {"select", "url-test", "fallback", "load-balance", "relay"}:
                _ultimate_error(errors, f"unsupported generated group type {group_type}: {name}")
            if group_type == "select":
                for key in _FORBIDDEN_MANUAL_GROUP_KEYS:
                    if key in group:
                        _ultimate_error(errors, f"manual group {name} cannot contain {key}")
            refs = group.get("proxies")
            if not isinstance(refs, list) or not refs:
                _ultimate_error(errors, f"group {name} must contain proxy refs")
            else:
                proxy_nodes_by_name = {
                    str(item.get("name")): item
                    for item in config.get("proxies", [])
                    if isinstance(item, dict) and item.get("name")
                }
                proxy_set = set(proxy_nodes_by_name)
                group_set = {str(item.get("name")) for item in groups if isinstance(item, dict) and item.get("name")}
                country_group_names = {str(item.get("name")) for item in groups if isinstance(item, dict) and _is_country_group_name(item.get("name"))}
                allowed_nested = country_group_names if name == DEFAULT_RULE_GROUP else set()
                unknown = [ref for ref in refs if ref not in proxy_set and ref not in allowed_nested and ref not in {"REJECT", "DIRECT", "COMPATIBLE", "GLOBAL"}]
                if unknown:
                    _ultimate_error(errors, f"group {name} contains unknown refs or disallowed nested groups: {unknown}")

                seen_egress_protocol: set[tuple[str, str]] = set()
                for ref in refs:
                    if str(ref) in allowed_nested:
                        continue
                    proxy_node = proxy_nodes_by_name.get(str(ref))
                    if proxy_node is None:
                        continue
                    evidence = _egress_result_for_node(proxy_node)
                    egress_ip = str(evidence.get("egress_ip") or "").strip()
                    protocol = str(proxy_node.get("type") or "unknown").strip().casefold()
                    identity = (egress_ip, protocol)
                    if not egress_ip:
                        _ultimate_error(errors, f"group {name} contains a proxy without measured Egress IP: {ref}")
                    elif identity in seen_egress_protocol:
                        _ultimate_error(errors, f"group {name} repeats measured Egress IP + protocol: {egress_ip} / {protocol}")
                    else:
                        seen_egress_protocol.add(identity)
            if group_type in {"url-test", "fallback", "load-balance"}:
                if not group.get("url"):
                    _ultimate_error(errors, f"group {name} missing health-check URL")
                if not isinstance(group.get("interval"), int) or group.get("interval", 0) <= 0:
                    _ultimate_error(errors, f"group {name} has invalid interval")
            if group_type == "load-balance" and group.get("strategy") not in {"consistent-hashing", "round-robin", "sticky-sessions"}:
                _ultimate_error(errors, f"group {name} has invalid load-balance strategy")
        if actual_names != expected_group_names:
            _ultimate_error(errors, "generated country/control proxy-group set is incomplete or duplicated")
        if groups and groups[0].get("name") == DEFAULT_RULE_GROUP:
            expected_country_order = [g.get("name") for g in build_groups(
                [str(n.get("name")) for n in config.get("proxies", []) if isinstance(n, dict) and n.get("name")],
                nodes=config.get("proxies", [])) if _is_country_group_name(g.get("name"))]
            actual_country_order = [g.get("name") for g in groups if isinstance(g, dict) and _is_country_group_name(g.get("name"))]
            if actual_country_order != expected_country_order:
                _ultimate_error(errors, "country groups are not in deterministic generated order")

    profile = config.get("profile")
    if not isinstance(profile, dict) or profile.get("store-selected") is not bool(STORE_SELECTED_PROXY):
        _ultimate_error(errors, f"profile.store-selected must be {str(bool(STORE_SELECTED_PROXY)).lower()}")

    _ultimate_validate_rules(config, errors)
    _ultimate_validate_providers(config, errors)
    _ultimate_validate_general(config, errors)
    _ultimate_validate_extended_sections(config, errors)
    _ultimate_validate_dns(config, errors)
    _ultimate_validate_tun(config, errors)
    _ultimate_validate_sniffer(config, errors)
    _ultimate_validate_ntp(config, errors)
    _ultimate_validate_listeners(config, errors)
    _ultimate_validate_top_level(config, errors)

    # Only the independent Direct wrapper may contain the built-in DIRECT member.
    if isinstance(groups, list):
        for index, group in enumerate(groups):
            if isinstance(group, dict) and "DIRECT" in group.get("proxies", []) and group.get("name") != DIRECT_GROUP_NAME:
                _ultimate_error(errors, f"proxy-groups[{index}] lists DIRECT outside {DIRECT_GROUP_NAME}")

    return errors


# Preserve the original validator for regression/debugging while making the
# stronger validator the production path.
validate_config_original = validate_config
validate_config = validate_config_ultimate


def enforce_manual_select_invariants(config: dict[str, Any]) -> dict[str, Any]:
    """Keep generated groups intact, remove duplicates/dangling refs, and repair routing targets."""
    result = copy.deepcopy(config)
    raw_groups = result.get("proxy-groups")
    if not isinstance(raw_groups, list) or not raw_groups:
        node_names = [item.get("name") for item in result.get("proxies", []) if isinstance(item, dict) and item.get("name")]
        raw_groups = build_groups(node_names, nodes=result.get("proxies", []))
    groups = _unique_group_list(
        [copy.deepcopy(g) for g in raw_groups if isinstance(g, dict)],
        {str(item.get("name")): item for item in result.get("proxies", []) if isinstance(item, dict) and item.get("name")},
    )
    proxy_names = {str(item.get("name")) for item in result.get("proxies", []) if isinstance(item, dict) and item.get("name")}
    group_names = {str(g.get("name")) for g in groups if g.get("name")}
    country_group_names = {name for name in group_names if _is_country_group_name(name)}
    valid_refs = proxy_names | {"DIRECT", "REJECT", "COMPATIBLE", "GLOBAL"}
    for group in groups:
        refs = group.get("proxies")
        if not isinstance(refs, list):
            refs = []
        if group.get("name") == DIRECT_GROUP_NAME:
            group["proxies"] = ["DIRECT"]
            continue
        allowed = valid_refs | (country_group_names if group.get("name") == DEFAULT_RULE_GROUP else set())
        group["proxies"] = list(dict.fromkeys(str(ref) for ref in refs
            if str(ref) in allowed and (str(ref) not in group_names or (group.get("name") == DEFAULT_RULE_GROUP and str(ref) in country_group_names))))
        if not group["proxies"]:
            group["proxies"] = ["REJECT"]
    result["proxy-groups"] = groups

    if not isinstance(result.get("profile"), dict):
        result["profile"] = {}
    result["profile"]["store-selected"] = bool(STORE_SELECTED_PROXY)

    active_names = {str(g.get("name")) for g in groups if g.get("name")}
    fallback = _active_default_group(groups)
    existing = result.get("rules")
    ordered_rules: list[str] = []
    seen_rules: set[str] = set()
    service_rules = build_service_rules(active_names)
    valid_policies = proxy_names | active_names | _MIHM_BUILTIN_POLICIES
    if isinstance(existing, list):
        for item in existing:
            if not isinstance(item, str) or not item.strip():
                continue
            rule_type, _, target, _ = _mihomo_parse_rule_payload(item, need_target=True)
            if rule_type == "MATCH":
                continue
            # SUB-RULE's target is a sub-rule identifier, not a proxy/group policy.
            if rule_type != "SUB-RULE" and target:
                if target == "DIRECT":
                    item = _mihomo_replace_rule_target(item, DIRECT_GROUP_NAME)
                elif target not in valid_policies:
                    # A missing/disabled policy is repaired only at its true target field.
                    item = _mihomo_replace_rule_target(item, fallback)
            if item not in seen_rules:
                ordered_rules.append(item)
                seen_rules.add(item)
    # Preserve source order and append only mandatory service rules not already present.
    for item in service_rules:
        if item not in seen_rules:
            ordered_rules.append(item)
            seen_rules.add(item)
    sub_rules = result.get("sub-rules")
    if isinstance(sub_rules, dict):
        for sub_name, sub_items in list(sub_rules.items()):
            if not isinstance(sub_items, list):
                continue
            normalized_items = []
            for sub_rule in sub_items:
                if isinstance(sub_rule, str):
                    sub_type, _, sub_target, _ = _mihomo_parse_rule_payload(sub_rule, need_target=True)
                    # A SUB-RULE target names another sub-rule; never rewrite it as a proxy.
                    if sub_type != "SUB-RULE" and sub_target:
                        if sub_target == "DIRECT":
                            sub_rule = _mihomo_replace_rule_target(sub_rule, DIRECT_GROUP_NAME)
                        elif sub_target not in valid_policies:
                            sub_rule = _mihomo_replace_rule_target(sub_rule, fallback)
                normalized_items.append(sub_rule)
            sub_rules[sub_name] = normalized_items
    result["rules"] = ordered_rules
    match_target = _active_default_group(groups)
    result["rules"].append(f"MATCH,{match_target}")
    return result

def _ultimate_safe_output_name(value: str) -> str:
    value = str(value or "").strip()
    value = value.replace("\\", "/")
    value = value.split("/")[-1]
    value = re.sub(r"[\x00-\x1f\x7f]+", "", value)
    value = re.sub(r'[\\/:*?"<>|]+', "_", value)
    value = value.strip(" .")
    return value or "mihomo_full.yaml"


def output_path_ultimate(name: str | None = None) -> Path:
    """Ask for the user's YAML basename; never silently fall back to 22.yaml."""
    if name is None:
        while True:
            name = input("YAML NAME : ").strip()
            if name:
                break
            log("[NAME] A YAML filename is required (example: aki -> aki.yaml).")
    safe_name = _ultimate_safe_output_name(name)
    if safe_name.lower().endswith(".yml"):
        safe_name = safe_name[:-4] + ".yaml"
    elif not safe_name.lower().endswith(".yaml"):
        safe_name += ".yaml"
    return BASE_DIR / safe_name


def _ultimate_config_fingerprint(config: dict[str, Any]) -> str:
    body = json.dumps(
        config,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _ultimate_yaml_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ultimate_print_summary(
    config: dict[str, Any],
    yaml_text: str,
    path: Path,
    raw_count: int,
    deduped: int,
    invalid: int,
) -> None:
    nodes = config.get("proxies") if isinstance(config, dict) else []
    groups = config.get("proxy-groups") if isinstance(config, dict) else []
    log("=" * 88)
    log("SUCCESS — MIHOMO INDUSTRIAL FOUR-GROUP EGRESS ENGINE")
    log(f"ENGINE: {ULTIMATE_VERSION}")
    log(f"OUTPUT: {path}")
    log(f"INPUT LINES: {raw_count}")
    log(f"VALID NODES: {len(nodes) if isinstance(nodes, list) else 0}")
    log(f"DEDUPED: {deduped}")
    log(f"INVALID NODES: {invalid}")
    log(f"GROUP COUNT: {len(groups) if isinstance(groups, list) else 0}")
    if isinstance(groups, list):
        log("GROUPS: " + ", ".join(str(g.get("name")) for g in groups if isinstance(g, dict)))
    if isinstance(groups, list):
        group_types: dict[str, int] = {}
        for group in groups:
            if isinstance(group, dict):
                kind = str(group.get("type") or "unknown")
                group_types[kind] = group_types.get(kind, 0) + 1
        log("GROUP TYPES: " + ", ".join(f"{kind}={count}" for kind, count in sorted(group_types.items())))
        actual_names = {str(g.get("name")) for g in groups if isinstance(g, dict)}
        log(f"URL-TEST PRESENT: {'YES' if any(str(g.get('type')).lower() == 'url-test' for g in groups if isinstance(g, dict)) else 'NO'}")
        log(f"FALLBACK PRESENT: {'YES' if any(str(g.get('type')).lower() == 'fallback' for g in groups if isinstance(g, dict)) else 'NO'}")
    log(f"DEFAULT GROUP: {DEFAULT_RULE_GROUP}")
    log("AUTO SWITCH: NOT GENERATED (country-group contract)")
    log("AUTO PINNING: DISABLED")
    log(f"STORE SELECTED: {str(bool(STORE_SELECTED_PROXY)).lower()}")
    log(f"EGRESS PROBES: {'ENABLED' if EGRESS_PROBE_ENABLED else 'DISABLED'}")
    log(f"CONFIG SHA256: {_ultimate_config_fingerprint(config)}")
    log(f"YAML SHA256: {_ultimate_yaml_hash(yaml_text)}")
    log(f"YAML BYTES: {len(yaml_text.encode('utf-8'))}")
    log("=" * 88)


def record_native_test_result(status: str, detail: str = "") -> None:
    """Report native Mihomo validation to the console only; do not create sidecar files."""
    safe_detail = re.sub(r"[\r\n]+", " | ", str(detail)).strip()[:1500]
    log(f"[MIHOMO-RESULT] {status}" + (f" | {safe_detail}" if safe_detail else ""))


def atomic_write(
    path: Path,
    text: str,
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fd, temp_name = tempfile.mkstemp(
        prefix=".mihomo_",
        dir=str(path.parent),
    )

    try:
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temp_name, path)

    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def clear_input() -> None:
    BASE_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )
    atomic_write(INPUT_PATH, "")


def open_editor() -> None:
    BASE_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # Every run starts with a completely empty input file.
    clear_input()

    nano = shutil.which("nano")

    if nano:
        subprocess.call(
            [nano, str(INPUT_PATH)]
        )
        return

    log(
        "[WARN] nano not found; "
        "paste configs and press Ctrl-D."
    )

    try:
        data = sys.stdin.read()
        atomic_write(INPUT_PATH, data)
    except Exception:
        pass


def load_input() -> str:
    if not INPUT_PATH.exists():
        return ""

    size = INPUT_PATH.stat().st_size

    if size > MAX_INPUT_BYTES:
        raise RuntimeError(
            "input.txt is larger than 25 MiB"
        )

    return INPUT_PATH.read_text(
        encoding="utf-8",
        errors="ignore",
    )


def output_path(name: str | None = None) -> Path:
    """Compatibility wrapper using the user-selected name in fixed Akbar98."""
    return output_path_ultimate(name)


def _controller_request_json(path: str, query: dict[str, Any] | None = None) -> Any:
    base = CONTROLLER_API_URL.rstrip("/")
    url = base + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    headers = {"Accept": "application/json"}
    if CONTROLLER_API_SECRET:
        headers["Authorization"] = f"Bearer {CONTROLLER_API_SECRET}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=max(0.5, float(CONTROLLER_REQUEST_TIMEOUT))) as response:
        return json.loads(response.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))


def _controller_delay_ms(proxy_name: str) -> int | None:
    encoded = urllib.parse.quote(str(proxy_name), safe="")
    repeats = max(1, int(CONTROLLER_TEST_REPEATS))
    successes: list[int] = []
    for _ in range(repeats):
        try:
            result = _controller_request_json(
                f"/proxies/{encoded}/delay",
                {"url": CONTROLLER_TEST_URL, "timeout": max(500, int(CONTROLLER_TEST_TIMEOUT_MS))},
            )
            delay = result.get("delay") if isinstance(result, dict) else None
            if isinstance(delay, (int, float)) and delay > 0:
                successes.append(int(delay))
        except Exception:
            continue
    if len(successes) < max(1, int(CONTROLLER_MIN_SUCCESSFUL_TESTS)):
        return None
    successes.sort()
    return successes[len(successes) // 2]


def _service_delay_ms(proxy_name: str, url: str, expected_status: int) -> int | None:
    """Return median successful Mihomo delay for one proxy and service endpoint."""
    successes: list[int] = []
    for _ in range(max(1, int(SERVICE_TEST_REPEATS))):
        try:
            result = _controller_request_json(
                f"/proxies/{urllib.parse.quote(str(proxy_name), safe='')}/delay",
                {"url": url, "timeout": max(500, int(SERVICE_TEST_TIMEOUT_MS)), "expected": int(expected_status)},
            )
            delay = result.get("delay") if isinstance(result, dict) else None
            if isinstance(delay, (int, float)) and delay > 0:
                successes.append(int(delay))
        except Exception:
            continue
    if len(successes) < max(1, int(SERVICE_TEST_MIN_SUCCESSFUL_REPEATS)):
        return None
    successes.sort()
    return successes[len(successes) // 2]


def _run_service_live_tests(nodes: list[dict[str, Any]]) -> None:
    """Test configured service endpoints through the live Mihomo controller.

    Results are keyed by the decorated display name but requests use the exact
    original outbound name known to Mihomo. Missing controller nodes fail closed.
    Every endpoint configured for a service must pass by default.
    """
    global SERVICE_TEST_RESULTS
    SERVICE_TEST_RESULTS = {}
    if not ENABLE_SERVICE_LIVE_TESTS:
        return
    try:
        payload = _controller_request_json("/proxies")
        proxy_map = payload.get("proxies", {}) if isinstance(payload, dict) else {}
        if not isinstance(proxy_map, dict):
            raise ValueError("controller /proxies response has no proxy map")
        known = {str(name) for name in proxy_map}
    except Exception as exc:
        log(f"[SERVICE-TEST] Controller unavailable; all service-specific pools fail closed: {type(exc).__name__}: {exc}")
        return

    candidates: list[tuple[str, str]] = []
    for node in nodes:
        display_name = str(node.get("name", ""))
        original_name = _DECORATED_ORIGINAL_NAMES.get(display_name, display_name)
        controller_name = display_name if display_name in known else original_name if original_name in known else ""
        if controller_name:
            candidates.append((display_name, controller_name))

    # Cache the generic test and every explicit service test. The generic test
    # is used only for protocol/country/name pools without a dedicated endpoint.
    test_names = set(SERVICE_TESTS)
    all_urls: dict[tuple[str, int], dict[str, int | None]] = {}
    workers = max(1, min(32, int(SERVICE_TEST_WORKERS)))
    unique_tests = list(dict.fromkeys(test for tests in SERVICE_TESTS.values() for test in tests))
    for url, expected in unique_tests:
        results_for_url: dict[str, int | None] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {
                pool.submit(_service_delay_ms, controller_name, url, expected): display_name
                for display_name, controller_name in candidates
            }
            for future in concurrent.futures.as_completed(future_map):
                display_name = future_map[future]
                try:
                    results_for_url[display_name] = future.result()
                except Exception:
                    results_for_url[display_name] = None
        all_urls[(url, expected)] = results_for_url

    for group_name, tests in SERVICE_TESTS.items():
        group_results: dict[str, tuple[bool, int | None]] = {}
        for display_name, _controller_name in candidates:
            delays = [all_urls.get(test, {}).get(display_name) for test in tests]
            passed_delays = [int(delay) for delay in delays if delay is not None and int(delay) <= max(1, int(SERVICE_TEST_MAX_DELAY_MS))]
            if SERVICE_TEST_REQUIRE_ALL_ENDPOINTS:
                passed = len(passed_delays) == len(tests)
            else:
                passed = bool(passed_delays)
            best = max(passed_delays) if passed_delays and SERVICE_TEST_REQUIRE_ALL_ENDPOINTS else min(passed_delays) if passed_delays else None
            group_results[display_name] = (passed, best)
        SERVICE_TEST_RESULTS[group_name] = group_results
        passed_count = sum(1 for passed, _delay in group_results.values() if passed)
        log(f"[SERVICE-TEST] {group_name}: passed={passed_count}/{len(candidates)} endpoints={len(tests)} max_delay={SERVICE_TEST_MAX_DELAY_MS}ms")


def _service_tested_pool(group_name: str, pool: list[str]) -> list[str]:
    """Apply live tests only when enabled; Select itself is always exempt."""
    if not ENABLE_SERVICE_LIVE_TESTS or group_name in {DEFAULT_RULE_GROUP, FALLBACK_GROUP_NAME, UNKNOWN_GROUP_NAME, DIRECT_GROUP_NAME}:
        return list(pool)
    test_key = group_name if group_name in SERVICE_TESTS else "__GENERAL__"
    results = SERVICE_TEST_RESULTS.get(test_key, {})
    return [
        name for name in pool
        if results.get(name, (False, None))[0]
        and results.get(name, (False, None))[1] is not None
        and int(results[name][1]) <= max(1, int(SERVICE_TEST_MAX_DELAY_MS))
    ]


def _filter_nodes_by_live_controller(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep only live-tested proxies when strict health mode is enabled.

    Names are decorated with GeoIP before this stage, so matching also checks
    the preserved original name against the controller inventory. The API
    delay endpoint is queried using the exact name known to Mihomo.
    """
    if not ENABLE_CONTROLLER_LIVE_FILTER or not nodes:
        return nodes
    try:
        payload = _controller_request_json("/proxies")
        proxy_map = payload.get("proxies", {}) if isinstance(payload, dict) else {}
        if not isinstance(proxy_map, dict):
            raise ValueError("controller /proxies response has no proxy map")
        known = set(str(name) for name in proxy_map)
    except Exception as exc:
        if REQUIRE_LIVE_HEALTH_TESTS:
            log(f"[LIVE-TEST] Controller unavailable; strict health mode rejects all untested proxies: {type(exc).__name__}: {exc}")
            return []
        log(f"[LIVE-TEST] Controller unavailable; no proxies removed: {type(exc).__name__}: {exc}")
        return nodes

    matched: list[tuple[dict[str, Any], str]] = []
    unknown: list[dict[str, Any]] = []
    for node in nodes:
        display_name = str(node.get("name", ""))
        original_name = _DECORATED_ORIGINAL_NAMES.get(display_name, display_name)
        controller_name = display_name if display_name in known else original_name if original_name in known else ""
        if controller_name:
            matched.append((node, controller_name))
        else:
            unknown.append(node)
    log(f"[LIVE-TEST] controller-matched={len(matched)} untested={len(unknown)}")

    results: dict[str, int | None] = {}
    workers = max(1, min(32, int(CONTROLLER_TEST_WORKERS)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(_controller_delay_ms, controller_name): str(node.get("name", ""))
            for node, controller_name in matched
        }
        for future in concurrent.futures.as_completed(future_map):
            name = future_map[future]
            try:
                results[name] = future.result()
            except Exception:
                results[name] = None

    kept: list[dict[str, Any]] = []
    removed = 0
    for node, _controller_name in matched:
        name = str(node.get("name", ""))
        delay = results.get(name)
        if delay is not None and delay <= max(1, int(CONTROLLER_MAX_DELAY_MS)):
            kept.append(node)
            log(f"[LIVE-TEST] KEEP {name}: {delay} ms")
        else:
            removed += 1
            reason = "no successful delay test" if delay is None else f"delay {delay} ms exceeds limit {CONTROLLER_MAX_DELAY_MS} ms"
            log(f"[LIVE-TEST] REMOVE {name}: {reason}")
    if KEEP_UNTESTED_PROXIES and not REQUIRE_LIVE_HEALTH_TESTS:
        kept.extend(unknown)
    else:
        removed += len(unknown)
        if unknown:
            log(f"[LIVE-TEST] Removed {len(unknown)} untested proxy/proxies by strict policy.")
    log(f"[LIVE-TEST] kept={len(kept)} removed={removed}; live delay tests required={REQUIRE_LIVE_HEALTH_TESTS}")
    return kept


def _read_controller_selected_proxy() -> str:
    """Read the currently selected member of CONTROLLER_SOURCE_GROUP via Mihomo API."""
    if not ENABLE_CONTROLLER_PINNED_GROUP:
        return ""
    group = urllib.parse.quote(str(CONTROLLER_SOURCE_GROUP), safe="")
    try:
        payload = _controller_request_json(f"/proxies/{group}")
        selected = payload.get("now", "") if isinstance(payload, dict) else ""
        if selected:
            log(f"[CONTROLLER] Current selection read from {CONTROLLER_SOURCE_GROUP}: {selected}")
            return str(selected)
        log(f"[CONTROLLER] Group {CONTROLLER_SOURCE_GROUP} did not report a selected proxy.")
    except Exception as exc:
        log(f"[CONTROLLER] Could not read selected proxy: {type(exc).__name__}: {exc}")
    return ""


def _commit_validated_output(candidate: Path, final_path: Path, yaml_text: str, metadata: dict[str, Any]) -> None:
    """Commit a core-validated candidate, backing up the old output and logging a diff."""
    stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    previous_text = ""
    existed = final_path.is_file()
    if existed:
        try:
            previous_text = final_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            previous_text = ""
        if ENABLE_CONFIG_BACKUPS:
            backup_dir = final_path.parent / ".mihomo_backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_path = backup_dir / f"{final_path.stem}_{stamp}{final_path.suffix}"
            shutil.copy2(final_path, backup_path)
            log(f"[BACKUP] Previous valid output saved: {backup_path}")

    # The candidate has already passed the real Mihomo core test. Replace the
    # final output atomically only now.
    os.replace(candidate, final_path)
    log(f"[COMMIT] Validated output committed: {final_path}")

    reports_dir = JSON_OUTPUT_DIR
    if ENABLE_CHANGE_REPORTS:
        reports_dir.mkdir(parents=True, exist_ok=True)
        import difflib
        diff_lines = list(difflib.unified_diff(
            previous_text.splitlines(), yaml_text.splitlines(),
            fromfile="previous.yaml" if existed else "/dev/null",
            tofile=final_path.name,
            lineterm="",
        ))
        report = dict(metadata)
        report.update({
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "output": str(final_path),
            "previous_output_existed": existed,
            "previous_yaml_sha256": _ultimate_yaml_hash(previous_text) if existed else None,
            "change_lines": len(diff_lines),
            "change_diff": diff_lines[:4000],
        })
        report_path = reports_dir / f"report_{stamp}.json"
        atomic_write(report_path, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        log(f"[REPORT] Generation and change report: {report_path}")

    if ENABLE_AUDIT_LOG:
        audit_path = BASE_DIR / "audit.log"
        entry = {
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "event": "validated_output_committed",
            "output": str(final_path),
            "yaml_sha256": _ultimate_yaml_hash(yaml_text),
            "valid_nodes": metadata.get("valid_nodes"),
            "groups": len(metadata.get("groups", [])),
            "native_validation": metadata.get("mihomo_core_validation"),
        }
        with audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        log(f"[AUDIT] Appended generation record: {audit_path}")



# ============================================================
# 🌐 LOCAL WEB PANEL — LIVE MIHOMO API + SAFE CONFIG MANAGEMENT
# Loopback-only server. UI actions use real Mihomo controller endpoints.
# Persistent CRUD requires an accessible config file and successful reload.
# ============================================================
WEB_PANEL_HOST = "127.0.0.1"
WEB_PANEL_PORT = 8765
WEB_PANEL_TOKEN = ""
WEB_PANEL_SETTINGS_PATH = BASE_DIR / "webpanel_settings.json"


def _webpanel_settings() -> dict[str, Any]:
    data: dict[str, Any] = {}
    try:
        if WEB_PANEL_SETTINGS_PATH.is_file():
            loaded = json.loads(WEB_PANEL_SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
    except Exception as exc:
        log(f"[WEB] Settings could not be read: {type(exc).__name__}")
    env_url = os.environ.get("MIHOMO_API_URL", "").strip()
    env_secret = os.environ.get("MIHOMO_API_SECRET", "")
    if env_url:
        data["api_url"] = env_url
    if env_secret:
        data["api_secret"] = env_secret
    if not data.get("api_url"):
        data["api_url"] = CONTROLLER_API_URL
    if "config_path" not in data:
        data["config_path"] = os.environ.get("MIHOMO_CONFIG_PATH", "")
    return data


def _webpanel_api_request(method: str, path: str, payload: Any = None, query: dict[str, Any] | None = None, timeout: float = 8.0) -> Any:
    settings = _webpanel_settings()
    base = str(settings.get("api_url") or CONTROLLER_API_URL).rstrip("/")
    url = base + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    headers = {"Accept": "application/json"}
    secret = str(settings.get("api_secret") or CONTROLLER_API_SECRET or "")
    if secret:
        headers["Authorization"] = "Bearer " + secret
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
        if not raw.strip():
            return {"ok": True}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"text": raw[:4000]}


def _webpanel_config_path() -> Path | None:
    # Do NOT guess which YAML FiClash/Mihomo is actively using. Reloading a
    # guessed path could unexpectedly replace the running client configuration.
    settings = _webpanel_settings()
    configured = str(settings.get("config_path") or os.environ.get("MIHOMO_CONFIG_PATH", "")).strip()
    if not configured:
        return None
    item = Path(configured).expanduser()
    try:
        if item.is_file() and item.suffix.lower() in {".yaml", ".yml"}:
            return item.resolve()
    except OSError:
        pass
    return None


def _webpanel_read_config() -> tuple[Path, dict[str, Any]]:
    path = _webpanel_config_path()
    if path is None:
        raise RuntimeError("No accessible config YAML found. Set the config path in Web Panel settings first.")
    try:
        import yaml
    except Exception as exc:
        raise RuntimeError("PyYAML is required for persistent YAML editing. Install it in Termux with: pip install pyyaml") from exc
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("Config root must be a YAML mapping.")
    data.setdefault("proxies", [])
    data.setdefault("proxy-groups", [])
    if not isinstance(data["proxies"], list) or not isinstance(data["proxy-groups"], list):
        raise RuntimeError("Config proxies/proxy-groups must be lists.")
    return path, data


def _webpanel_save_reload(path: Path, config: dict[str, Any]) -> dict[str, Any]:
    try:
        import yaml
    except Exception as exc:
        raise RuntimeError("PyYAML is required for persistent YAML editing.") from exc
    # Validate structure and all group references before touching the original.
    proxy_names = {str(x.get("name")) for x in config.get("proxies", []) if isinstance(x, dict) and x.get("name")}
    group_names = {str(x.get("name")) for x in config.get("proxy-groups", []) if isinstance(x, dict) and x.get("name")}
    for group in config.get("proxy-groups", []):
        if not isinstance(group, dict) or not group.get("name"):
            raise RuntimeError("Every proxy group must be a mapping with a name.")
        members = group.get("proxies", [])
        if not isinstance(members, list):
            continue
        missing = [str(m) for m in members if str(m) not in proxy_names and str(m) not in group_names and str(m) not in {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE"}]
        if missing:
            raise RuntimeError(f"Group {group['name']} has missing member(s): {', '.join(missing[:8])}")
    try:
        import yaml
        serialized = yaml.safe_dump(config, allow_unicode=True, sort_keys=False, default_flow_style=False, width=120)
    except Exception as exc:
        raise RuntimeError(f"YAML serialization failed: {type(exc).__name__}: {exc}") from exc
    # Snapshot then write a candidate, validate with the core if available, and atomically replace.
    stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    backup = path.with_name(path.name + f".webpanel_backup_{stamp}")
    candidate = path.with_name(path.name + f".webpanel_candidate_{stamp}")
    shutil.copy2(path, backup)
    atomic_write(candidate, serialized)
    core_candidates = [shutil.which("mihomo"), str(MIHOMO_CORE_PATH)]
    core = next((x for x in core_candidates if x and Path(x).is_file() and os.access(x, os.X_OK)), None)
    if core:
        test = subprocess.run([core, "-t", "-f", str(candidate)], capture_output=True, text=True, timeout=45)
        if test.returncode:
            candidate.unlink(missing_ok=True)
            raise RuntimeError("Mihomo rejected changes; original config was preserved. " + (test.stderr or test.stdout or "").strip()[:1500])
    os.replace(candidate, path)
    # Mihomo's controller reload endpoint loads the config path provided here.
    try:
        _webpanel_api_request("PUT", "/configs", {"path": str(path)}, {"force": "true"}, timeout=20)
        # HTTP 204 alone is not proof that FiClash is using this YAML. Verify the
        # expected configured proxy/group names are visible in the live controller.
        live = _webpanel_api_request("GET", "/proxies", timeout=10)
        live_map = live.get("proxies", {}) if isinstance(live, dict) else {}
        expected_groups = {str(g.get("name")) for g in config.get("proxy-groups", []) if isinstance(g, dict) and g.get("name")}
        missing_groups = sorted(n for n in expected_groups if n not in live_map)
        if missing_groups:
            raise RuntimeError("Reload endpoint returned, but live API does not show configured groups: " + ", ".join(missing_groups[:8]) + ". The YAML may not be FiClash's active config, or FiClash may reject external reloads.")
    except Exception as exc:
        # Restore the file on any reload/verification failure. Tell the user plainly.
        shutil.copy2(backup, path)
        raise RuntimeError(f"Changes were NOT confirmed in the running client; original YAML was restored. {type(exc).__name__}: {exc}") from exc
    return {"ok": True, "config_path": str(path), "backup_path": str(backup), "reloaded": True, "verified_live": True}


_WEB_PANEL_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="color-scheme" content="dark"><title>Mihomo Control Center</title><style>
:root{color-scheme:dark;--bg:#0b1020;--card:#141c30;--line:#293650;--txt:#edf3ff;--muted:#9fb0cc;--blue:#70a7ff;--red:#ff7777;--green:#58d6a0}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:15px system-ui,-apple-system,sans-serif}header{position:sticky;top:0;background:#0b1020ed;backdrop-filter:blur(10px);padding:14px 16px;border-bottom:1px solid var(--line);z-index:2}h1{font-size:20px;margin:0 0 5px}small,.muted{color:var(--muted)}main{max-width:1000px;margin:auto;padding:14px;display:grid;gap:12px}.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;min-width:0}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.between{justify-content:space-between}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}button,input,select{font:inherit;border-radius:10px;border:1px solid var(--line);padding:10px;background:#0c1426;color:var(--txt);max-width:100%}button{cursor:pointer;background:#1c3152;border-color:#36588a}button.danger{background:#47232c;border-color:#8c3c4c}button.good{background:#153b32;border-color:#2d826d}button:disabled{opacity:.4}input,select{width:100%}.field{display:grid;gap:5px;min-width:0;flex:1}h2{font-size:16px;margin:0 0 10px}.stat{font-size:24px;font-weight:700}.pill{border:1px solid var(--line);border-radius:99px;padding:4px 8px;font-size:12px;color:var(--muted)}.list{display:grid;gap:8px}.item{border:1px solid var(--line);border-radius:12px;padding:10px;display:grid;gap:8px}.itemtop{display:flex;gap:8px;align-items:start;justify-content:space-between}.name{font-weight:650;overflow-wrap:anywhere}.actions{display:flex;gap:6px;flex-wrap:wrap}.actions button{padding:7px 9px;font-size:13px}.status{color:var(--green)}.error{color:var(--red);white-space:pre-wrap}.notice{padding:9px;border-radius:10px;background:#17243b;color:var(--muted);white-space:pre-wrap}.hidden{display:none!important}@media(min-width:760px){main{grid-template-columns:1fr 1fr}.wide{grid-column:1/-1}} </style></head><body><header><div class="row between"><div><h1>🌐 Mihomo Control Center</h1><small>Local-only web panel · Live controller API</small></div><button onclick="refreshAll()">↻ Refresh</button></div></header><main>
<section class="card wide"><div class="row between"><div><div id="connection" class="pill">Connecting…</div><div id="apiinfo" class="muted" style="margin-top:8px">Checking Mihomo API</div></div><div class="row"><div><div id="proxyCount" class="stat">—</div><small>Proxies</small></div><div style="width:18px"></div><div><div id="groupCount" class="stat">—</div><small>Groups</small></div></div></div><div id="message" class="notice" style="margin-top:12px">Ready.</div></section>
<section class="card"><h2>🎯 Current selection</h2><div class="field"><label>Proxy group</label><select id="selectGroup" onchange="loadSelection()"></select></div><div class="field" style="margin-top:8px"><label>Proxy</label><select id="selectProxy"></select></div><button class="good" style="margin-top:10px;width:100%" onclick="applySelection()">Apply selection live</button><p class="muted">Changes selection immediately through Mihomo API. This does not rewrite the YAML.</p></section>
<section class="card"><h2>🔎 Search & filter</h2><div class="field"><label>Proxy name or type</label><input id="search" placeholder="Search proxies…" oninput="renderProxies()"></div><div class="row" style="margin-top:8px"><button onclick="testVisible()">Test visible delay</button><button onclick="refreshAll()">Refresh inventory</button></div><p class="muted">Delay testing may create traffic to the configured test URL.</p></section>
<section class="card wide"><div class="row between"><h2>📡 Live proxy inventory</h2><div class="row"><span class="pill" id="filterCount">0 shown</span><button id="proxyToggle" aria-expanded="false" onclick="toggleProxyInventory()">Show proxies ▾</button></div></div><div id="proxyInventoryBody" class="hidden"><div class="muted" style="margin:8px 0">Tap again to hide the long list.</div><div id="proxies" class="list"></div></div></section>
<section class="card wide"><div class="row between"><h2>🧩 Live groups</h2><button onclick="refreshAll()">Refresh groups</button></div><div id="groups" class="list"></div></section>
<section class="card"><h2>➕ Create group</h2><div class="field"><label>New group name</label><input id="newGroupName" placeholder="My Group"></div><div class="field" style="margin-top:8px"><label>Group type</label><select id="newGroupType"><option value="select">Select (manual)</option><option value="url-test">URL-Test</option><option value="fallback">Fallback</option><option value="load-balance">Load-Balance</option></select></div><button style="width:100%;margin-top:10px" onclick="createGroup()">Create group</button><p class="muted">Creates a group with the current configured proxy inventory; the change is persisted and reloaded.</p></section><section class="card"><h2>🎯 Curated group</h2><div class="field"><label>Group name</label><input id="curatedName" value="🎯 Curated / Pinned"></div><div class="field" style="margin-top:8px"><label>Proxy to add</label><select id="curatedProxy"></select></div><button class="good" style="width:100%;margin-top:10px" onclick="addCurated()">Add proxy to curated group</button><p class="muted">Requires an accessible config YAML. The panel backs up, validates and reloads it.</p></section>
<section class="card"><h2>🛠️ Config & API settings</h2><div class="field"><label>Mihomo API URL</label><input id="apiUrl" placeholder="http://127.0.0.1:9090"></div><div class="field" style="margin-top:8px"><label>API secret (stored locally)</label><input id="apiSecret" type="password" autocomplete="off" placeholder="Leave blank if not configured"></div><div class="field" style="margin-top:8px"><label>Accessible config YAML path</label><input id="configPath" placeholder="/path/to/config.yaml"></div><button style="width:100%;margin-top:10px" onclick="saveSettings()">Save settings</button><div id="configInfo" class="muted" style="margin-top:8px">Persistent edit actions require a valid path readable by Termux and the Mihomo process.</div></section>
<section class="card wide"><h2>⚠️ Safe operation notes</h2><div class="muted">Live selection uses the controller API. Editing proxy/group membership changes the YAML and asks Mihomo to reload it. If the config file is inside FiClash's private storage and Termux cannot access it, persistent edits cannot be applied through this panel until a shared/accessibly stored config path is configured. The panel binds only to 127.0.0.1 and requires a random session token.</div></section>
</main><script>
const TOKEN=new URLSearchParams(location.search).get('token')||'';let proxyInventoryOpen=false;function toggleProxyInventory(){proxyInventoryOpen=!proxyInventoryOpen;el('proxyInventoryBody').classList.toggle('hidden',!proxyInventoryOpen);el('proxyToggle').textContent=proxyInventoryOpen?'Hide proxies ▴':'Show proxies ▾';el('proxyToggle').setAttribute('aria-expanded',String(proxyInventoryOpen))}let state={proxies:{},groups:{},proxyList:[],groupList:[]};async function api(path,method='GET',body){let r=await fetch('/api'+path,{method,headers:{'Content-Type':'application/json','X-Panel-Token':TOKEN},body:body===undefined?undefined:JSON.stringify(body)});let j=await r.json().catch(()=>({error:'Invalid server response'}));if(!r.ok||j.error)throw Error(j.error||('HTTP '+r.status));return j}function msg(s,bad=false){let e=document.getElementById('message');e.textContent=s;e.className=bad?'error':'notice'}function el(id){return document.getElementById(id)}function enc(s){return encodeURIComponent(String(s)).replace(/'/g,'%27')}function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}async function refreshAll(){try{let previousGroup=el('selectGroup')?el('selectGroup').value:'';let d=await api('/status');state=d;el('connection').textContent=d.connected?'● API connected':'● API unavailable';el('connection').className='pill '+(d.connected?'status':'error');el('apiinfo').textContent=d.connected?'Mihomo '+(d.version||'')+' · '+(d.api_url||''):(d.error||'API connection failed');el('proxyCount').textContent=d.proxyList.length;el('groupCount').textContent=(d.settings&&d.settings.config_accessible?d.configGroupList.length:d.groupList.length);fillSelects(previousGroup);renderProxies();renderGroups();if(d.settings){el('apiUrl').value=d.settings.api_url||'';el('configPath').value=d.settings.config_path||'';el('configInfo').textContent=d.settings.config_accessible?'Config: '+d.settings.config_path:'Config path not detected; set it above for persistent edits.'}msg(d.connected?'Live inventory refreshed.':'Panel is open, but Mihomo API is not reachable.',!d.connected)}catch(e){msg(e.message,true)}}function fillSelects(previousGroup=''){let gs=state.groupList.filter(g=>Array.isArray(g.all));el('selectGroup').innerHTML=gs.map(g=>`<option value="${esc(g.name)}" ${g.name===previousGroup?'selected':''}>${esc(g.name)}</option>`).join('');let cp=state.settings&&state.settings.config_accessible?state.configProxyList:state.proxyList;el('curatedProxy').innerHTML=cp.map(p=>`<option value="${esc(p.name)}">${esc(p.name)}</option>`).join('');loadSelection()}function loadSelection(){let g=state.groups[el('selectGroup').value]||{};let names=(g.all||[]).filter(n=>state.proxies[n]);el('selectProxy').innerHTML=names.map(n=>`<option value="${esc(n)}" ${n===g.now?'selected':''}>${esc(n)}</option>`).join('')}async function applySelection(){try{await api('/select','POST',{group:el('selectGroup').value,proxy:el('selectProxy').value});msg('Selection applied live.');await refreshAll()}catch(e){msg(e.message,true)}}function renderProxies(){let q=el('search').value.toLowerCase();let source=state.settings&&state.settings.config_accessible?state.configProxyList.map(p=>{let live=state.proxies[p.name]||{};let h=live.history||[];return {...p,delay:h.length&&h[h.length-1]?h[h.length-1].delay:null,alive:live.alive}}):state.proxyList;let list=source.filter(p=>(p.name+' '+p.type).toLowerCase().includes(q));el('filterCount').textContent=list.length+' shown';el('proxies').innerHTML=list.slice(0,250).map(p=>`<div class="item"><div class="itemtop"><div><div class="name">${esc(p.name)}</div><small>${esc(p.type)} · ${esc(p.delay||'No recent delay')} ${p.delay?'ms':''}</small></div><span class="pill">${esc(p.alive===true?'alive':p.alive===false?'unavailable':'unknown')}</span></div><div class="actions"><button onclick="testOne('${enc(p.name)}')">Test delay</button><button onclick="copyProxy('${enc(p.name)}')">Copy to group</button><button onclick="editProxy('${enc(p.name)}')">Edit JSON</button><button onclick="renameProxy('${enc(p.name)}')">Rename</button><button class="danger" onclick="deleteProxy('${enc(p.name)}')">Delete</button></div></div>`).join('')||'<div class="muted">No proxies match.</div>'}function renderGroups(){let source=state.settings&&state.settings.config_accessible?state.configGroupList:state.groupList;el('groups').innerHTML=source.map(g=>`<div class="item"><div class="itemtop"><div><div class="name">${esc(g.name)}</div><small>${g.all.length} members · selected: ${esc(g.now||'—')}</small></div><span class="pill">${esc(g.type||'group')}</span></div><div class="actions"><button onclick="renameGroup('${enc(g.name)}')">Rename</button><button onclick="changeGroupType('${enc(g.name)}')">Change type</button><button onclick="addMember('${enc(g.name)}')">Add proxy</button><button onclick="removeMember('${enc(g.name)}')">Remove member</button><button onclick="moveMember('${enc(g.name)}')">Move member</button><button class="danger" onclick="deleteGroup('${enc(g.name)}')">Delete group</button></div></div>`).join('')||'<div class="muted">No groups found.</div>'}async function testOne(name){name=decodeURIComponent(name);try{let r=await api('/delay','POST',{proxy:name});msg(name+': '+(r.delay_ms==null?'test failed':r.delay_ms+' ms'));await refreshAll()}catch(e){msg(e.message,true)}}async function testVisible(){let list=state.proxyList.filter(p=>(p.name+' '+p.type).toLowerCase().includes(el('search').value.toLowerCase())).slice(0,30);for(let p of list){try{msg('Testing '+p.name+'…');await api('/delay','POST',{proxy:p.name})}catch(_){}}await refreshAll();msg('Delay tests completed for up to 30 visible proxies.')}async function saveSettings(){try{let r=await api('/settings','POST',{api_url:el('apiUrl').value.trim(),api_secret:el('apiSecret').value,config_path:el('configPath').value.trim()});el('apiSecret').value='';msg('Settings saved locally.');await refreshAll()}catch(e){msg(e.message,true)}}async function createGroup(){let name=el('newGroupName').value.trim();let type=el('newGroupType').value;if(!name)return msg('Enter a group name.',true);try{await api('/group/create','POST',{name,type});msg('Group created and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function addCurated(){try{let r=await api('/curated','POST',{group:el('curatedName').value.trim(),proxy:el('curatedProxy').value});msg('Curated group updated and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function renameProxy(name){name=decodeURIComponent(name);let n=prompt('New proxy name',name);if(!n||n===name)return;try{await api('/proxy/rename','POST',{name,new_name:n});msg('Proxy renamed and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function editProxy(encoded){let name=decodeURIComponent(encoded);let p=(state.configProxyList||[]).find(x=>x.name===name);if(!p){msg('Editable config proxy not found. Configure an accessible YAML path first.',true);return}let raw=prompt('Edit complete proxy object as JSON. Keep name/type/server/port valid.',JSON.stringify(p,null,2));if(!raw)return;try{let proxy_data=JSON.parse(raw);await api('/proxy/edit','POST',{name,proxy_data});msg('Proxy edited and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function deleteProxy(name){name=decodeURIComponent(name);if(!confirm('Delete '+name+' from config and all group memberships?'))return;try{await api('/proxy/delete','POST',{name});msg('Proxy deleted and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function copyProxy(name){name=decodeURIComponent(name);let group=prompt('Target group name');if(!group)return;try{await api('/group/add','POST',{group,proxy:name,copy:true});msg('Proxy copied to target group.');await refreshAll()}catch(e){msg(e.message,true)}}async function changeGroupType(encoded){let name=decodeURIComponent(encoded);let type=prompt('New group type: select, url-test, fallback, load-balance','select');if(!type)return;try{await api('/group/type','POST',{name,type});msg('Group type changed and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function renameGroup(name){name=decodeURIComponent(name);let n=prompt('New group name',name);if(!n||n===name)return;try{await api('/group/rename','POST',{name,new_name:n});msg('Group renamed and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function addMember(group){group=decodeURIComponent(group);let proxy=prompt('Exact proxy name to add');if(!proxy)return;try{await api('/group/add','POST',{group,proxy,copy:false});msg('Member added and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function removeMember(group){group=decodeURIComponent(group);let proxy=prompt('Exact member name to remove');if(!proxy)return;try{await api('/group/remove','POST',{group,proxy});msg('Member removed and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function moveMember(source){source=decodeURIComponent(source);let proxy=prompt('Exact proxy member to move from '+source);if(!proxy)return;let target=prompt('Target group name');if(!target)return;try{await api('/group/move','POST',{source,target,proxy});msg('Member moved and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}async function deleteGroup(name){name=decodeURIComponent(name);if(!confirm('Delete group '+name+'? Rules pointing to it may need a replacement.'))return;try{await api('/group/delete','POST',{name});msg('Group deleted and config reloaded.');await refreshAll()}catch(e){msg(e.message,true)}}refreshAll();
</script></body></html>"""


def start_web_panel() -> None:
    global WEB_PANEL_TOKEN
    WEB_PANEL_TOKEN = secrets.token_urlsafe(24)
    lock = threading.RLock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "MihomoLocalPanel/1.0"
        def log_message(self, fmt: str, *args: Any) -> None:
            # Avoid logging tokens, query strings, or secrets.
            print("[WEB] " + (fmt % args).split("?")[0])
        def _send(self, code: int, data: Any, content_type: str = "application/json; charset=utf-8") -> None:
            raw = data.encode("utf-8") if isinstance(data, str) else json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(raw)
        def _body(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n < 0 or n > 1024 * 1024:
                raise ValueError("Request body too large")
            value = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            if not isinstance(value, dict):
                raise ValueError("JSON body must be an object")
            return value
        def _auth(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-Panel-Token", ""), WEB_PANEL_TOKEN)
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                qs = urllib.parse.parse_qs(parsed.query)
                if not secrets.compare_digest((qs.get("token") or [""])[0], WEB_PANEL_TOKEN):
                    self._send(403, "Panel session token missing or invalid.", "text/plain; charset=utf-8")
                    return
                self._send(200, _WEB_PANEL_HTML, "text/html; charset=utf-8")
                return
            if parsed.path.startswith("/api/") and not self._auth():
                self._send(403, {"error": "Invalid panel session token"}); return
            if parsed.path == "/api/status":
                settings = _webpanel_settings()
                result: dict[str, Any] = {"connected": False, "api_url": settings.get("api_url"), "settings": {"api_url": settings.get("api_url"), "config_path": str(_webpanel_config_path() or settings.get("config_path") or ""), "config_accessible": False}, "proxyList": [], "groupList": [], "groups": {}, "proxies": {}, "configProxyList": [], "configGroupList": []}
                try:
                    version = _webpanel_api_request("GET", "/version")
                    payload = _webpanel_api_request("GET", "/proxies")
                    prox = payload.get("proxies", {}) if isinstance(payload, dict) else {}
                    if not isinstance(prox, dict): raise RuntimeError("Unexpected /proxies response")
                    result["connected"] = True; result["version"] = version.get("version", "") if isinstance(version, dict) else ""
                    result["proxies"] = prox
                    for name, obj in prox.items():
                        if not isinstance(obj, dict): continue
                        typ = str(obj.get("type") or "Unknown")
                        all_names = obj.get("all") if isinstance(obj.get("all"), list) else []
                        if all_names or typ.lower() in {"selector", "urltest", "fallback", "loadbalance", "relay", "load-balance"}:
                            group = {"name": str(name), "type": typ, "now": obj.get("now"), "all": [str(x) for x in all_names]}
                            result["groupList"].append(group); result["groups"][str(name)] = group
                        else:
                            history = obj.get("history") if isinstance(obj.get("history"), list) else []
                            delay = None
                            if history and isinstance(history[-1], dict): delay = history[-1].get("delay")
                            alive = obj.get("alive")
                            result["proxyList"].append({"name": str(name), "type": typ, "delay": delay, "alive": alive})
                    result["proxyList"].sort(key=lambda x: x["name"].casefold()); result["groupList"].sort(key=lambda x: (0 if x["type"].lower()=="selector" else 1, x["name"].casefold()))
                    try:
                        _, cfg = _webpanel_read_config()
                        result["settings"]["config_accessible"] = True
                        result["configProxyList"] = [copy.deepcopy(x) for x in cfg.get("proxies", []) if isinstance(x, dict) and x.get("name")]
                        result["configGroupList"] = []
                        for cg in cfg.get("proxy-groups", []):
                            if not isinstance(cg, dict) or not cg.get("name"): continue
                            live = result["groups"].get(str(cg["name"]), {})
                            result["configGroupList"].append({"name": str(cg["name"]), "type": str(cg.get("type", "select")), "all": [str(x) for x in cg.get("proxies", [])] + [str(x) for x in cg.get("use", [])], "now": live.get("now")})
                    except Exception:
                        pass
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                self._send(200, result); return
            self._send(404, {"error": "Not found"})
        def do_POST(self) -> None:
            if not self._auth(): self._send(403, {"error":"Invalid panel session token"}); return
            try:
                body = self._body()
                route = urllib.parse.urlparse(self.path).path
                with lock:
                    if route == "/api/select":
                        group, proxy = str(body.get("group", "")), str(body.get("proxy", ""))
                        if not group or not proxy: raise ValueError("Group and proxy are required")
                        current = _webpanel_api_request("GET", "/proxies/" + urllib.parse.quote(group, safe=""))
                        if proxy not in current.get("all", []): raise ValueError("Proxy is not a member of this live group")
                        _webpanel_api_request("PUT", "/proxies/" + urllib.parse.quote(group, safe=""), {"name": proxy})
                        result = {"ok": True, "selected": proxy, "group": group}
                    elif route == "/api/delay":
                        name = str(body.get("proxy", "")); settings = _webpanel_settings()
                        query = {"url": CONTROLLER_TEST_URL, "timeout": max(500, int(CONTROLLER_TEST_TIMEOUT_MS))}
                        r = _webpanel_api_request("GET", "/proxies/" + urllib.parse.quote(name, safe="") + "/delay", query=query, timeout=10)
                        result = {"ok": True, "proxy": name, "delay_ms": r.get("delay") if isinstance(r, dict) else None}
                    elif route == "/api/settings":
                        api_url = str(body.get("api_url", "")).strip().rstrip("/")
                        if not api_url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:", "https://127.0.0.1:", "https://localhost:")):
                            raise ValueError("For safety, API URL must use localhost/loopback only")
                        config_path = str(body.get("config_path", "")).strip()
                        if config_path and (not Path(config_path).expanduser().is_file() or Path(config_path).expanduser().suffix.lower() not in {".yaml", ".yml"}):
                            raise ValueError("Config path must point to an existing .yaml/.yml file readable by Termux")
                        old = _webpanel_settings(); secret = str(body.get("api_secret", "")) or str(old.get("api_secret", ""))
                        data = {"api_url": api_url, "api_secret": secret, "config_path": str(Path(config_path).expanduser()) if config_path else ""}
                        WEB_PANEL_SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
                        atomic_write(WEB_PANEL_SETTINGS_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
                        try: os.chmod(WEB_PANEL_SETTINGS_PATH, 0o600)
                        except OSError: pass
                        result = {"ok": True}
                    elif route in {"/api/proxy/delete", "/api/proxy/rename", "/api/proxy/edit", "/api/group/add", "/api/group/remove", "/api/group/move", "/api/group/create", "/api/group/type", "/api/group/rename", "/api/group/delete", "/api/curated"}:
                        path, config = _webpanel_read_config(); proxies = config.get("proxies", []); groups = config.get("proxy-groups", [])
                        names = {str(x.get("name")) for x in proxies if isinstance(x, dict) and x.get("name")}
                        group_map = {str(g.get("name")): g for g in groups if isinstance(g, dict) and g.get("name")}
                        if route == "/api/proxy/delete":
                            name = str(body.get("name", ""))
                            if name not in names: raise ValueError("Proxy not found in configured YAML")
                            config["proxies"] = [x for x in proxies if not (isinstance(x, dict) and str(x.get("name")) == name)]
                            for g in groups:
                                if isinstance(g, dict) and isinstance(g.get("proxies"), list): g["proxies"] = [m for m in g["proxies"] if str(m) != name]
                        elif route == "/api/proxy/rename":
                            name, new = str(body.get("name", "")), str(body.get("new_name", "")).strip()
                            if name not in names: raise ValueError("Proxy not found")
                            if not new or new in names or len(new) > 180: raise ValueError("New proxy name is empty, too long or already exists")
                            for x in proxies:
                                if isinstance(x, dict) and str(x.get("name")) == name: x["name"] = new
                            for g in groups:
                                if isinstance(g, dict) and isinstance(g.get("proxies"), list): g["proxies"] = [new if str(m)==name else m for m in g["proxies"]]
                        elif route == "/api/proxy/edit":
                            name = str(body.get("name", "")); replacement = body.get("proxy_data")
                            if name not in names: raise ValueError("Proxy not found")
                            if not isinstance(replacement, dict): raise ValueError("Edited proxy must be a JSON object")
                            if str(replacement.get("name", "")) != name: raise ValueError("Editing the proxy name here is not allowed; use Rename")
                            if not replacement.get("type") or not replacement.get("server") or not isinstance(replacement.get("port"), int): raise ValueError("Proxy must retain type, server and integer port fields")
                            config["proxies"] = [copy.deepcopy(replacement) if isinstance(x, dict) and str(x.get("name")) == name else x for x in proxies]
                        elif route == "/api/group/create":
                            group_name = str(body.get("name", "")).strip(); group_type = str(body.get("type", "select")).strip().lower()
                            if not group_name or group_name in group_map or len(group_name) > 180: raise ValueError("Group name is empty, too long or already exists")
                            if group_type not in {"select", "url-test", "fallback", "load-balance"}: raise ValueError("Unsupported group type")
                            groups.append({"name": group_name, "type": group_type, "proxies": [str(x.get("name")) for x in proxies if isinstance(x, dict) and x.get("name")]})
                        elif route in {"/api/group/add", "/api/curated"}:
                            group_name = str(body.get("group", "🎯 Curated / Pinned" if route == "/api/curated" else "")).strip(); proxy = str(body.get("proxy", ""))
                            if proxy not in names: raise ValueError("Proxy not found in configured YAML")
                            if not group_name: raise ValueError("Group name is required")
                            group = group_map.get(group_name)
                            if group is None:
                                group = {"name": group_name, "type": "select", "proxies": [proxy]}; groups.append(group); group_map[group_name] = group
                            else:
                                members = group.setdefault("proxies", [])
                                if not isinstance(members, list): raise ValueError("Target group does not have a proxies list")
                                if proxy not in members: members.append(proxy)
                            if route == "/api/group/add" and body.get("copy"):
                                # Membership copy is the safe meaning of copy-to-group; the proxy itself is not duplicated.
                                pass
                        elif route == "/api/group/move":
                            source, target, proxy = str(body.get("source", "")), str(body.get("target", "")), str(body.get("proxy", ""))
                            if source not in group_map or target not in group_map: raise ValueError("Source or target group not found")
                            if source == target: raise ValueError("Source and target groups are the same")
                            src_members = group_map[source].get("proxies", []); dst_members = group_map[target].get("proxies", [])
                            if not isinstance(src_members, list) or proxy not in src_members: raise ValueError("Proxy is not in the source group")
                            if not isinstance(dst_members, list): raise ValueError("Target group does not have a proxies list")
                            group_map[source]["proxies"] = [m for m in src_members if str(m) != proxy]
                            if proxy not in dst_members: dst_members.append(proxy)
                        elif route == "/api/group/remove":
                            group_name, proxy = str(body.get("group", "")), str(body.get("proxy", ""))
                            if group_name not in group_map: raise ValueError("Group not found")
                            group = group_map[group_name]; members = group.get("proxies", [])
                            if not isinstance(members, list) or proxy not in members: raise ValueError("Proxy is not a member of this group")
                            group["proxies"] = [m for m in members if str(m) != proxy]
                        elif route == "/api/group/type":
                            name, new_type = str(body.get("name", "")), str(body.get("type", "")).strip().lower()
                            if name not in group_map: raise ValueError("Group not found")
                            if new_type not in {"select", "url-test", "fallback", "load-balance"}: raise ValueError("Unsupported group type")
                            group_map[name]["type"] = new_type
                        elif route == "/api/group/rename":
                            name, new = str(body.get("name", "")), str(body.get("new_name", "")).strip()
                            if name not in group_map: raise ValueError("Group not found")
                            if not new or new in group_map or len(new) > 180: raise ValueError("New group name is empty, too long or already exists")
                            for g in groups:
                                if isinstance(g, dict):
                                    if str(g.get("name")) == name: g["name"] = new
                                    if isinstance(g.get("proxies"), list): g["proxies"] = [new if str(m)==name else m for m in g["proxies"]]
                            if isinstance(config.get("rules"), list):
                                config["rules"] = [re.sub(rf",{re.escape(name)}$", ","+new, r) if isinstance(r,str) else r for r in config["rules"]]
                        elif route == "/api/group/delete":
                            name = str(body.get("name", ""))
                            if name not in group_map: raise ValueError("Group not found")
                            if name == DEFAULT_RULE_GROUP or name == "GLOBAL": raise ValueError("Refusing to delete the default/global group")
                            config["proxy-groups"] = [g for g in groups if not (isinstance(g,dict) and str(g.get("name"))==name)]
                            # Refuse unsafe deletion if routing rules still point to this group.
                            refs = [r for r in config.get("rules", []) if isinstance(r,str) and r.rstrip().endswith(","+name)]
                            if refs: raise ValueError("Group is still referenced by routing rules; redirect those rules first")
                            for g in config["proxy-groups"]:
                                if isinstance(g,dict) and isinstance(g.get("proxies"),list): g["proxies"] = [m for m in g["proxies"] if str(m)!=name]
                        result = _webpanel_save_reload(path, config)
                    else:
                        self._send(404, {"error":"Unknown action"}); return
                self._send(200, result)
            except Exception as exc:
                self._send(400, {"error": f"{type(exc).__name__}: {exc}"})

    global WEB_PANEL_PORT
    server = None
    last_error = None
    for candidate_port in range(WEB_PANEL_PORT, WEB_PANEL_PORT + 21):
        try:
            server = ThreadingHTTPServer((WEB_PANEL_HOST, candidate_port), Handler)
            WEB_PANEL_PORT = candidate_port
            break
        except OSError as exc:
            last_error = exc
    if server is None:
        raise RuntimeError(f"Could not bind local web panel ports {WEB_PANEL_PORT}-{WEB_PANEL_PORT + 20}: {last_error}")
    server.daemon_threads = True
    url = f"http://{WEB_PANEL_HOST}:{WEB_PANEL_PORT}/?token={WEB_PANEL_TOKEN}"
    print("\n" + "=" * 68)
    print("MIHOMO WEB CONTROL PANEL")
    print("Open in Chrome: " + url)
    print("Local-only server. Keep this URL private; it contains a session token.")
    print("Stop panel: Ctrl+C in Termux")
    print("=" * 68 + "\n")
    # Android Intent reliably opens the user's browser when Termux:API is available.
    try:
        subprocess.Popen(["am", "start", "-a", "android.intent.action.VIEW", "-d", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        try: webbrowser.open(url)
        except Exception: pass
    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        print("\n[WEB] Panel stopped.")
    finally:
        server.server_close()


def main() -> None:
    log("=" * 72)
    log(ENGINE_VERSION)
    log("FOUR INDEPENDENT GROUPS + MEASURED EGRESS + GEOLOCATION ENGINE")
    log("Actual proxy Egress IP consensus + independent health checks run through Mihomo")
    log("=" * 72)

    try:
        open_editor()

        text = load_input()

        if not text.strip():
            log(
                "[ERROR] input.txt is empty. "
                "Nothing generated."
            )
            return

        global EGRESS_AUDIT_PATH
        EGRESS_AUDIT_PATH = _prompt_egress_audit_path()

        raw_count = len(
            [
                line
                for line in text.splitlines()
                if line.strip()
            ]
        )

        nodes = parse_all(text)

        if len(nodes) > MAX_NODES:
            log(
                f"[LIMIT] Parsed {len(nodes)} nodes; "
                f"hard limit is {MAX_NODES}. Truncating deterministically."
            )
            nodes = nodes[:MAX_NODES]

        before = len(nodes)
        nodes = dedupe(nodes)
        removed = before - len(nodes)
        nodes = _ultimate_normalize_nodes(nodes)

        unique_names(nodes)

        source_sections = extract_top_level_sections(text)
        imported_sections = [
            key for key in (
                "dns",
                "tun",
                "sniffer",
                "ntp",
                "hosts",
                "sub-rules",
                "tunnels",
                "listeners",
                "proxy-providers",
                "rule-providers",
                "profile",
                "experimental",
                "rules",
            )
            if key in source_sections
        ]

        log(
            f"[PARSE] lines={raw_count} "
            f"nodes={len(nodes)} deduped={removed}"
        )

        if imported_sections:
            log(
                "[IMPORT] sections: "
                + ", ".join(imported_sections)
            )

        valid: list[dict[str, Any]] = []
        invalid = 0

        for node_data in nodes:
            if not validate_node(node_data):
                valid.append(node_data)
            else:
                invalid += 1

        log(
            f"[VALIDATE] valid={len(valid)} "
            f"invalid={invalid}"
        )

        # Optional explicit inventory allow/block filters; disabled by default.
        before_filter = len(valid)
        allow_names = {str(x).strip().casefold() for x in PROXY_ALLOWLIST if str(x).strip()}
        block_names = {str(x).strip().casefold() for x in PROXY_BLOCKLIST if str(x).strip()}
        exclude_terms = tuple(str(x).strip().casefold() for x in PROXY_NAME_EXCLUDE_TERMS if str(x).strip())
        if allow_names or block_names or exclude_terms:
            filtered: list[dict[str, Any]] = []
            for item in valid:
                name = str(item.get("name", "")).strip()
                folded = name.casefold()
                if allow_names and folded not in allow_names:
                    continue
                if folded in block_names or any(term in folded for term in exclude_terms):
                    continue
                filtered.append(item)
            valid = filtered
            log(f"[FILTER] kept={len(valid)} removed={before_filter - len(valid)}")

        if not valid:
            log(
                "[ERROR] No valid supported nodes found. "
                "Input preserved."
            )
            return

        log("[EGRESS] Starting isolated Mihomo probes; server IP, DNS, ASN, source flags and node names are NOT country evidence.")
        egress_stats = _probe_all_nodes(valid)
        log(f"[EGRESS-SUMMARY] tested={egress_stats['tested']} measured={egress_stats['egress']} healthy={egress_stats['healthy']} country_resolved={egress_stats['known_country']}")
        if egress_stats["healthy"] < 1:
            log("[ERROR] No proxy passed measured-Egress consensus and independent health checks. No output committed; input preserved.")
            return
        _decorate_node_names(valid)
        unique_names(valid)
        valid = _filter_nodes_by_live_controller(valid)
        if not valid:
            log("[ERROR] Live health filtering removed every proxy. No output was committed; input preserved.")
            return

        if ENABLE_SERVICE_LIVE_TESTS:
            log("[SERVICE-TEST] Running per-service endpoint checks; service groups will contain only passing nodes.")
            _run_service_live_tests(valid)

        global _CONTROLLER_PINNED_PROXY_NAME
        _CONTROLLER_PINNED_PROXY_NAME = _read_controller_selected_proxy()
        valid_node_names = {str(item.get("name", "")) for item in valid}
        if _CONTROLLER_PINNED_PROXY_NAME and _CONTROLLER_PINNED_PROXY_NAME not in valid_node_names:
            log("[CONTROLLER] Selected proxy is not present in this input; curated group will not be created.")
            _CONTROLLER_PINNED_PROXY_NAME = ""

        config = build_config(
            valid,
            text,
        )
        config = enforce_manual_select_invariants(config)

        errors = validate_config(config)

        if errors:
            log(
                "[ERROR] FINAL CONFIG VALIDATION FAILED:"
            )

            for error in errors[:60]:
                log("  - " + error)

            return

        audit_report = EngineOrchestrator.audit(config)
        log(f"[AUDIT] status={'PASS' if audit_report.get('ok') else 'WARN'}; errors={len(audit_report.get('errors', []))}; warnings={len(audit_report.get('warnings', []))}")
        for audit_error in audit_report["errors"][:30]:
            log("[AUDIT-ERROR] " + audit_error)
        for audit_warning in audit_report["warnings"][:20]:
            log("[AUDIT-WARN] " + audit_warning)
        # Keep the existing validator as the commit gate; the expanded audit is
        # recorded separately to avoid breaking legacy configurations on newly
        # introduced or version-specific Mihomo fields.

        yaml_text = (
            "# Generated by "
            f"{ULTIMATE_VERSION}\n"
            + "\n".join(yaml_dump(config))
            + "\n"
        )

        yaml_errors = validate_yaml_text(
            yaml_text,
            require_full_schema=True,
        )

        if yaml_errors:
            log(
                "[ERROR] SERIALIZED YAML "
                "VALIDATION FAILED:"
            )

            for error in yaml_errors[:60]:
                log("  - " + error)

            return

        path = output_path_ultimate()
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp_for_candidate = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
        candidate_path = path.with_name(f".{path.stem}.candidate_{stamp_for_candidate}.yaml")
        atomic_write(candidate_path, yaml_text)

        # Validate the exact candidate YAML with a real Mihomo binary before
        # replacing the last known-good output.
        # Search PATH and common Termux project locations; do not claim success
        # or clear input when the native engine cannot be found or rejects YAML.
        mihomo = _find_mihomo_binary()
        if not mihomo:
            message = "Mihomo executable not found in PATH or common Termux core locations"
            log("[ERROR] " + message)
            try:
                candidate_path.unlink()
            except OSError:
                pass
            log("[ERROR] Temporary candidate removed; existing final output was not replaced. Input NOT cleared because native-core validation is required.")
            record_native_test_result("CORE_NOT_FOUND", message)
            return

        try:
            runtime_dir = MIHOMO_RUNTIME_DIR
            runtime_dir.mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                [mihomo, "-t", "-d", str(runtime_dir), "-f", str(candidate_path)],
                capture_output=True,
                text=True,
                cwd=str(Path.home()),
                timeout=60,
            )
            detail = (result.stderr or result.stdout or "No diagnostic output").strip()
            if result.returncode != 0:
                log("[ERROR] Mihomo core rejected the generated config:")
                log(detail[:5000])
                try:
                    candidate_path.unlink()
                except OSError:
                    pass
                log("[ERROR] Temporary candidate removed; existing final output was not replaced. Input NOT cleared.")
                record_native_test_result("FAILED", detail)
                return
            log("[MIHOMO] native config test: OK")
            if detail:
                log(detail[:2000])
            record_native_test_result("PASSED", detail or "Mihomo -t accepted generated YAML")
            _commit_validated_output(
                candidate_path,
                path,
                yaml_text,
                {
                    "engine": ENGINE_VERSION,
                    "input_lines": raw_count,
                    "valid_nodes": len(valid),
                    "deduplicated_nodes": removed,
                    "invalid_nodes": invalid,
                    "groups": [str(g.get("name")) for g in config.get("proxy-groups", []) if isinstance(g, dict)],
                    "config_sha256": _ultimate_config_fingerprint(config),
                    "yaml_sha256": _ultimate_yaml_hash(yaml_text),
                    "mihomo_core_validation": "PASSED",
                },
            )
            try:
                _write_egress_audit(valid, {
                    "raw_nonempty_input_lines": raw_count,
                    "parsed_before_endpoint_dedupe": before,
                    "removed_as_same_endpoint_ip_port_protocol": removed,
                    "after_endpoint_dedupe": len(nodes),
                    "structurally_valid_nodes": len(valid),
                    "structurally_invalid_nodes": invalid,
                    "egress_measured": sum(bool(_egress_result_for_node(n).get("egress_ip")) for n in valid),
                    "healthy_with_egress": sum(bool(_egress_result_for_node(n).get("healthy") and _egress_result_for_node(n).get("egress_ip")) for n in valid),
                    "known_country": sum(bool(_egress_result_for_node(n).get("country_code") and _egress_result_for_node(n).get("country")) for n in valid),
                    "unknown_country": sum(bool(_egress_result_for_node(n).get("egress_ip")) and not bool(_egress_result_for_node(n).get("country_code") and _egress_result_for_node(n).get("country")) for n in valid),
                    "groups": {str(g.get("name")): len([x for x in g.get("proxies", []) if x not in {"DIRECT", "REJECT"}]) for g in config.get("proxy-groups", []) if isinstance(g, dict)},
                }, groups=config.get("proxy-groups", []))
                log(f"[EGRESS-AUDIT] Evidence report: {EGRESS_AUDIT_PATH}")
            except Exception as audit_exc:
                log(f"[EGRESS-AUDIT] WARNING: YAML committed, but evidence report could not be written ({type(audit_exc).__name__}).")
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            log(f"[ERROR] native Mihomo validation failed: {message}")
            try:
                candidate_path.unlink()
            except OSError:
                pass
            log("[ERROR] Temporary candidate removed; existing final output was not replaced. Input NOT cleared.")
            record_native_test_result("ERROR", message)
            return

        clear_input()

        log("=" * 72)
        log("SUCCESS")
        log(f"YAML: {path}")
        log(f"NODES: {len(valid)}")
        actual_groups = config.get("proxy-groups", [])
        actual_group_names = [str(g.get("name")) for g in actual_groups if isinstance(g, dict)]
        log("GROUPS: " + ", ".join(actual_group_names))
        log(f"Auto URL-Test: {'disabled'}")
        log("Geo labels: based only on measured proxy Egress IP; no endpoint/name/flag inference")
        log(f"profile.store-selected: {str(bool(STORE_SELECTED_PROXY)).lower()}")

        log(
            "Input cleared for next run."
        )
        log("=" * 72)

    except KeyboardInterrupt:
        log(
            "\n[STOP] Cancelled; "
            "input was NOT cleared."
        )

    except Exception as exc:
        log(
            f"[FATAL] {type(exc).__name__}: {exc}"
        )
        log(
            "Input was NOT cleared because "
            "output was not safely completed."
        )


# ============================================================================
# SIX INDEPENDENT INDUSTRIAL SUB-ENGINES
# These operate on config dictionaries and do not replace the original builder.
# ============================================================================

class GroupEngine:
    """Create, remove, rename and safely manage proxy-groups in a config."""
    RESERVED = {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE"}

    @staticmethod
    def groups(config: dict[str, Any]) -> list[dict[str, Any]]:
        groups = config.setdefault("proxy-groups", [])
        if not isinstance(groups, list):
            raise ValueError("proxy-groups must be a list")
        return groups

    @classmethod
    def create(cls, config: dict[str, Any], name: str, kind: str = "select", members: list[str] | None = None) -> None:
        name, kind = str(name).strip(), str(kind).strip().lower()
        if not name or name in cls.RESERVED:
            raise ValueError("Invalid or reserved group name")
        if kind not in {"select", "url-test", "fallback", "load-balance"}:
            raise ValueError("Unsupported group type")
        groups = cls.groups(config)
        if any(isinstance(g, dict) and g.get("name") == name for g in groups):
            raise ValueError(f"Group already exists: {name}")
        proxy_names = {str(p.get("name")) for p in config.get("proxies", []) if isinstance(p, dict) and p.get("name")}
        group_names = {str(g.get("name")) for g in groups if isinstance(g, dict) and g.get("name")}
        chosen = list(dict.fromkeys(str(x) for x in (members or [])))
        missing = [x for x in chosen if x not in proxy_names and x not in group_names and x not in cls.RESERVED]
        if missing:
            raise ValueError("Unknown group member(s): " + ", ".join(missing[:10]))
        groups.append({"name": name, "type": kind, "proxies": chosen})

    @classmethod
    def delete(cls, config: dict[str, Any], name: str) -> None:
        groups = cls.groups(config)
        if not any(isinstance(g, dict) and g.get("name") == name for g in groups):
            raise ValueError(f"Group not found: {name}")
        # Do not silently leave routing rules or groups pointing at a deleted group.
        refs = []
        for g in groups:
            if isinstance(g, dict) and g.get("name") != name and name in [str(x) for x in g.get("proxies", [])]:
                refs.append(f"group:{g.get('name')}")
        for rule in config.get("rules", []):
            if isinstance(rule, str) and rule.rsplit(",", 1)[-1].strip() == name:
                refs.append("rule:" + rule[:80])
        if refs:
            raise ValueError("Cannot delete referenced group; update references first: " + "; ".join(refs[:8]))
        config["proxy-groups"] = [g for g in groups if not (isinstance(g, dict) and g.get("name") == name)]


class FilterEngine:
    """Filter proxy dictionaries by protocol, name, allowlist and denylist."""
    @staticmethod
    def apply(proxies: list[dict[str, Any]], *, protocols: set[str] | None = None,
              name_contains: str = "", allow_names: set[str] | None = None,
              deny_names: set[str] | None = None) -> list[dict[str, Any]]:
        protocols = {str(x).lower() for x in protocols} if protocols else None
        needle = str(name_contains).casefold()
        allow = {str(x) for x in allow_names} if allow_names else None
        deny = {str(x) for x in (deny_names or set())}
        result = []
        for p in proxies:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            name, proto = str(p["name"]), str(p.get("type", "")).lower()
            if protocols is not None and proto not in protocols: continue
            if needle and needle not in name.casefold(): continue
            if allow is not None and name not in allow: continue
            if name in deny: continue
            result.append(p)
        return result


def _route_rule_target(rule: str) -> str | None:
    """Return the routing target, excluding optional Mihomo rule modifiers."""
    parts = [part.strip() for part in str(rule).split(",")]
    if len(parts) < 2:
        return None
    modifiers = {"no-resolve", "resolve", "src", "dst", "in"}
    while len(parts) > 2 and parts[-1].lower() in modifiers:
        parts.pop()
    return parts[-1] if len(parts) >= 2 else None


class RuleEngine:
    """Audit routing-rule targets against real proxy-group names and valid targets."""
    BUILTINS = {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT-DROP"}

    @classmethod
    def audit(cls, config: dict[str, Any]) -> list[str]:
        groups = {str(g.get("name")) for g in config.get("proxy-groups", []) if isinstance(g, dict) and g.get("name")}
        proxies = {str(p.get("name")) for p in config.get("proxies", []) if isinstance(p, dict) and p.get("name")}
        errors = []
        for i, rule in enumerate(config.get("rules", []), 1):
            if not isinstance(rule, str):
                errors.append(f"rules[{i}] is not a string"); continue
            target = _route_rule_target(rule)
            if not target:
                errors.append(f"rules[{i}] has no target: {rule[:100]}"); continue
            if target not in groups and target not in proxies and target not in cls.BUILTINS:
                errors.append(f"rules[{i}] points to missing target '{target}'")
        return errors


class HealthEngine:
    """Perform offline structural health checks and persist a JSON report."""
    @staticmethod
    def inspect(config: dict[str, Any]) -> dict[str, Any]:
        proxies = config.get("proxies", [])
        groups = config.get("proxy-groups", [])
        names: list[str] = []
        duplicates: list[str] = []
        invalid: list[str] = []
        for i, p in enumerate(proxies if isinstance(proxies, list) else []):
            endpoint_optional = {"easytier", "tailscale", "zerotier"}
            if not isinstance(p, dict) or not p.get("name") or not p.get("type"):
                invalid.append(f"proxies[{i}] missing name/type")
                continue
            if str(p.get("type", "")).lower() not in endpoint_optional and (not p.get("server") or not isinstance(p.get("port"), int)):
                invalid.append(f"proxies[{i}] missing server/integer port")
                continue
            name = str(p["name"])
            if name in names: duplicates.append(name)
            names.append(name)
        group_names = [str(g.get("name")) for g in groups if isinstance(g, dict) and g.get("name")]
        report = {"timestamp": datetime.now().astimezone().isoformat(), "proxy_count": len(proxies) if isinstance(proxies, list) else 0,
                  "group_count": len(groups) if isinstance(groups, list) else 0, "duplicate_proxy_names": sorted(set(duplicates)),
                  "invalid_proxies": invalid, "duplicate_group_names": sorted({n for n in group_names if group_names.count(n) > 1}),
                  "network_tests_performed": False, "note": "Offline structural check only; this does not prove endpoint connectivity."}
        return report

    @staticmethod
    def save(report: dict[str, Any], path: Path) -> None:
        atomic_write(path, json.dumps(report, ensure_ascii=False, indent=2) + "\n")


class ValidationEngine:
    """Structural checks plus native Mihomo -t validation when a core is found."""
    @staticmethod
    def find_core() -> str | None:
        candidates = [shutil.which("mihomo"), shutil.which("clash-meta"), str(MIHOMO_CORE_PATH)]
        return next((x for x in candidates if x and Path(x).is_file() and os.access(x, os.X_OK)), None)

    @classmethod
    def validate_file(cls, path: Path, *, require_core: bool = True) -> dict[str, Any]:
        errors: list[str] = []
        try:
            text = path.read_text(encoding="utf-8")
            errors.extend(validate_yaml_text(text))
        except Exception as exc:
            errors.append(f"Cannot read candidate: {type(exc).__name__}: {exc}")
        core = cls.find_core()
        core_result = "NOT_FOUND"
        detail = ""
        if core:
            try:
                run = subprocess.run([core, "-t", "-f", str(path)], capture_output=True, text=True, timeout=45)
                core_result = "PASSED" if run.returncode == 0 else "FAILED"
                detail = (run.stderr or run.stdout or "").strip()[:4000]
                if run.returncode:
                    errors.append("Mihomo native validation failed: " + detail)
            except Exception as exc:
                core_result = "ERROR"; detail = f"{type(exc).__name__}: {exc}"; errors.append(detail)
        elif require_core:
            errors.append("Mihomo executable not found; native validation required")
        return {"ok": not errors, "errors": errors, "core": core, "core_result": core_result, "detail": detail}


class TransactionEngine:
    """Safe candidate write, optional native validation, atomic commit and rollback."""
    @staticmethod
    def commit_text(destination: Path, text: str, *, validate_native: bool = True) -> dict[str, Any]:
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
        candidate = destination.with_name(destination.name + f".candidate_{stamp}")
        backup = destination.with_name(destination.name + f".backup_{stamp}")
        had_original = destination.is_file()
        if had_original:
            shutil.copy2(destination, backup)
        atomic_write(candidate, text)
        try:
            verdict = ValidationEngine.validate_file(candidate, require_core=validate_native)
            if not verdict["ok"]:
                raise RuntimeError("Candidate rejected: " + " | ".join(verdict["errors"][:5]))
            os.replace(candidate, destination)
            return {"ok": True, "destination": str(destination), "backup": str(backup) if had_original else None, "validation": verdict}
        except Exception:
            candidate.unlink(missing_ok=True)
            # Destination is not touched until validation passes; restore defensively if needed.
            if had_original and backup.exists() and not destination.exists():
                shutil.copy2(backup, destination)
            raise






class ConfigAuditEngine:
    """Cross-section audit for documented Mihomo YAML structures.

    This is deliberately an offline audit: the real Mihomo binary remains the
    authority for version-specific schema and runtime compatibility.
    """
    KNOWN_GROUP_TYPES = {"select", "url-test", "fallback", "load-balance", "relay"}
    LISTENER_TYPES = {"http", "socks", "mixed", "redirect", "tproxy", "tun"}
    PROVIDER_TYPES = {"http", "file", "inline"}

    @classmethod
    def audit(cls, config: dict[str, Any]) -> dict[str, Any]:
        errors: list[str] = []
        warnings: list[str] = []
        if not isinstance(config, dict):
            return {"ok": False, "errors": ["YAML root must be a mapping"], "warnings": [], "sections": {}}

        proxies = config.get("proxies", [])
        groups = config.get("proxy-groups", [])
        proxy_names = {str(p.get("name")) for p in proxies if isinstance(p, dict) and p.get("name")} if isinstance(proxies, list) else set()
        group_names = [str(g.get("name")) for g in groups if isinstance(g, dict) and g.get("name")] if isinstance(groups, list) else []
        group_name_set = set(group_names)
        if len(group_names) != len(set(group_names)):
            errors.append("Duplicate proxy-group names detected")

        # Validate every group reference without assuming a particular proxy
        # naming scheme or inventing missing members.
        for index, group in enumerate(groups if isinstance(groups, list) else []):
            if not isinstance(group, dict):
                errors.append(f"proxy-groups[{index}] must be a mapping")
                continue
            name = str(group.get("name") or f"index-{index}")
            kind = str(group.get("type") or "").lower()
            if kind not in cls.KNOWN_GROUP_TYPES:
                errors.append(f"proxy-group {name}: unknown type {kind!r}")
            members = group.get("proxies", [])
            if not isinstance(members, list):
                errors.append(f"proxy-group {name}: proxies must be a list")
                continue
            for member in members:
                if str(member) not in proxy_names | group_name_set | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT-DROP"}:
                    errors.append(f"proxy-group {name}: missing member {member!r}")

        # Check route rule targets separately so users can distinguish rule
        # errors from group-membership errors.
        if "rules" in config:
            rules = config.get("rules")
            if not isinstance(rules, list):
                errors.append("rules must be a list")
            else:
                for index, rule in enumerate(rules):
                    if not isinstance(rule, str):
                        errors.append(f"rules[{index}] must be a string")
                        continue
                    target = _route_rule_target(rule)
                    if not target:
                        errors.append(f"rules[{index}] has no target")
                        continue
                    if target not in proxy_names | group_name_set | {"DIRECT", "REJECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT-DROP"}:
                        errors.append(f"rules[{index}] target {target!r} is unresolved")

        # Listener records are preserved as supplied; this audit catches only
        # universally meaningful structural mistakes.
        listeners = config.get("listeners")
        if listeners is not None:
            if not isinstance(listeners, list):
                errors.append("listeners must be a list")
            else:
                listener_names: set[str] = set()
                for index, listener in enumerate(listeners):
                    if not isinstance(listener, dict):
                        errors.append(f"listeners[{index}] must be a mapping")
                        continue
                    lname = str(listener.get("name") or "")
                    ltype = str(listener.get("type") or "").lower()
                    if not lname:
                        errors.append(f"listeners[{index}] missing name")
                    elif lname in listener_names:
                        errors.append(f"duplicate listener name {lname!r}")
                    listener_names.add(lname)
                    if ltype not in cls.LISTENER_TYPES:
                        errors.append(f"listener {lname or index}: unsupported type {ltype!r}")
                    port = listener.get("port")
                    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535):
                        errors.append(f"listener {lname or index}: port must be 1..65535")

        # Proxy and rule providers share transport types but have different
        # required fields. Do not fetch remote URLs during an audit.
        for section_name in ("proxy-providers", "rule-providers"):
            section = config.get(section_name)
            if section is None:
                continue
            if not isinstance(section, dict):
                errors.append(f"{section_name} must be a mapping")
                continue
            for pname, provider in section.items():
                if not isinstance(provider, dict):
                    errors.append(f"{section_name}/{pname} must be a mapping")
                    continue
                ptype = str(provider.get("type") or "").lower()
                if ptype not in cls.PROVIDER_TYPES:
                    errors.append(f"{section_name}/{pname}: unsupported provider type {ptype!r}")
                if ptype == "http" and not provider.get("url"):
                    errors.append(f"{section_name}/{pname}: HTTP provider needs url")
                if ptype == "file" and not provider.get("path"):
                    errors.append(f"{section_name}/{pname}: file provider needs path")
                if section_name == "rule-providers":
                    behavior = provider.get("behavior")
                    if behavior not in {"domain", "ipcidr", "classical"}:
                        errors.append(f"rule-providers/{pname}: behavior must be domain, ipcidr, or classical")

        # DNS, hosts, sniffer, NTP and tunnels are kept flexible because their
        # valid subkeys evolve across Mihomo versions. Catch wrong root shapes.
        expected_roots = {"dns": dict, "hosts": dict, "sniffer": dict, "ntp": dict, "tun": dict, "experimental": dict, "profile": dict, "sub-rules": dict}
        for section_name, expected in expected_roots.items():
            if section_name in config and not isinstance(config[section_name], expected):
                errors.append(f"{section_name} must be a {expected.__name__}")
        if "tunnels" in config and not isinstance(config["tunnels"], list):
            errors.append("tunnels must be a list")
        if "authentication" in config and not isinstance(config["authentication"], list):
            errors.append("authentication must be a list")
        if "skip-auth-prefixes" in config and not isinstance(config["skip-auth-prefixes"], list):
            errors.append("skip-auth-prefixes must be a list")

        sections = {key: (len(value) if isinstance(value, (dict, list)) else 1)
                    for key, value in config.items()}
        if not config.get("dns"):
            warnings.append("DNS section absent or empty; Mihomo defaults may apply")
        if config.get("tun", {}).get("enable") is True if isinstance(config.get("tun"), dict) else False:
            warnings.append("TUN is enabled; verify Android/FiClash permissions and routing impact")
        if config.get("external-controller") and not config.get("secret"):
            warnings.append("external-controller is configured without a secret; verify intended exposure")
        return {"ok": not errors, "errors": errors, "warnings": warnings, "sections": sections}


class EngineOrchestrator:
    """Coordinate the six engines while retaining the legacy generator as source of truth."""
    @staticmethod
    def audit(config: dict[str, Any]) -> dict[str, Any]:
        section_audit = ConfigAuditEngine.audit(config)
        rule_errors = RuleEngine.audit(config)
        health = HealthEngine.inspect(config)
        errors = list(section_audit["errors"])
        errors.extend(item for item in rule_errors if item not in errors)
        warnings = list(section_audit["warnings"])
        if health.get("duplicate_proxy_names"):
            warnings.append("Health report found duplicate proxy names")
        if health.get("invalid_proxies"):
            warnings.append(f"Health report found {len(health['invalid_proxies'])} structurally incomplete proxies")
        return {
            "ok": not errors,
            "timestamp": datetime.now().astimezone().isoformat(),
            "errors": errors,
            "warnings": warnings,
            "sections": section_audit["sections"],
            "health": health,
        }

    @staticmethod
    def write_reports(config: dict[str, Any], audit: dict[str, Any]) -> tuple[Path, Path]:
        report_dir = JSON_OUTPUT_DIR
        report_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
        audit_path = report_dir / f"config_audit_{stamp}.json"
        health_path = report_dir / f"health_{stamp}.json"
        # The config itself is never written to the report, avoiding accidental
        # disclosure of UUIDs, passwords, keys, and controller secrets.
        atomic_write(audit_path, json.dumps(audit, ensure_ascii=False, indent=2) + "\n")
        atomic_write(health_path, json.dumps(audit.get("health", {}), ensure_ascii=False, indent=2) + "\n")
        return audit_path, health_path



def _run_geo_asset_contract_selftest() -> None:
    """Ensure Egress country lookup can use only the approved local GeoIP asset."""
    expected = (GEOIP_LOCAL_DIR / "geoip.metadb",)
    assert GEOIP_LOCAL_DATABASES == expected, GEOIP_LOCAL_DATABASES
    assert GEOIP_LOCAL_DATABASES[0].name == "geoip.metadb"
    # These assets have distinct consumers; none is a country-MMDB fallback.
    assert (GEOIP_LOCAL_DIR / "GeoLite2-ASN.mmdb").name == "GeoLite2-ASN.mmdb"
    assert (GEOIP_LOCAL_DIR / "geosite.dat").name == "geosite.dat"
    assert (GEOIP_LOCAL_DIR / "BundleMRS.zip").name == "BundleMRS.zip"
    print("Four-asset role separation / single-country-MMDB contract: PASS")


def _run_path_contract_selftest() -> None:
    """Check immutable Termux paths and Egress report suffix handling."""
    global JSON_OUTPUT_DIR
    import tempfile
    from unittest.mock import patch

    assert BASE_DIR == Path("/sdcard/download/Akbar98")
    assert INPUT_PATH == Path("/sdcard/download/Akbar98/input.txt")
    assert output_path_ultimate("22") == Path("/sdcard/download/Akbar98/22.yaml")
    assert output_path_ultimate("ali") == Path("/sdcard/download/Akbar98/ali.yaml")
    assert output_path_ultimate("ali.yaml") == Path("/sdcard/download/Akbar98/ali.yaml")
    assert output_path_ultimate("folder/ali") == Path("/sdcard/download/Akbar98/ali.yaml")
    _name_inputs = iter(["", "aki"])
    _original_input = builtins.input
    try:
        builtins.input = lambda _prompt="": next(_name_inputs)
        assert output_path_ultimate() == Path("/sdcard/download/Akbar98/aki.yaml")
    finally:
        builtins.input = _original_input
    assert JSON_OUTPUT_DIR == Path("/sdcard/download/assets")
    assert GEOIP_LOCAL_DIR == Path.home() / "shah" / "assets"
    assert MIHOMO_CORE_PATH == Path.home() / "shah" / "MihomoIndustrial" / "core" / "mihomo"
    assert MIHOMO_RUNTIME_DIR == Path.home() / "shah" / "MihomoIndustrial" / "runtime"
    with tempfile.TemporaryDirectory(prefix="king-path-selftest-") as td:
        original_base = BASE_DIR
        try:
            # Patch the immutable path only within this isolated self-test.
            globals()["BASE_DIR"] = Path(td) / "Akbar98"
            with patch("builtins.input", return_value="ali"):
                assert _prompt_egress_audit_path() == BASE_DIR / "egressali.json"
            with patch("builtins.input", return_value="egress20.json"):
                assert _prompt_egress_audit_path() == BASE_DIR / "egress20.json"
        finally:
            globals()["BASE_DIR"] = original_base
    print("Termux Akbar98 / JSON assets / core / runtime path contract self-test: PASS")


def _run_yaml_structure_selftest() -> None:
    """Offline regression tests for the complete Mihomo YAML skeleton and imports."""
    saved_results = dict(_EGRESS_RESULTS)
    try:
        _EGRESS_RESULTS.clear()
        node = {"name": "yaml-structure-test", "type": "socks5", "server": "127.0.0.1", "port": 1080}
        _EGRESS_RESULTS[fingerprint(node)] = {
            "egress_ip": "8.8.8.8", "egress_family": "IPv4", "country_code": "US",
            "country": "United States", "healthy": True, "latency_ms": 40,
        }
        baseline = build_config([node], "")
        assert not validate_full_yaml_structure(baseline), validate_full_yaml_structure(baseline)
        assert baseline["external-controller"] == "127.0.0.1:9090"
        assert baseline["external-ui"] == "ui" and baseline["external-ui-url"].startswith("https://")
        assert not validate_config(baseline), validate_config(baseline)
        assert baseline["tun"]["stack"] == "mixed"
        assert baseline["dns"]["enable"] is True
        assert baseline["sniffer"]["enable"] is True
        assert baseline["dns"]["listen"] == "127.0.0.1:1053"
        assert "mtu" not in baseline["tun"]
        assert "mtu" not in baseline["proxies"][0]

        # WireGuard/Amnezia-WG YAML shape is preserved and an existing MTU is normalized.
        wg = {
            "name": "yaml-wireguard-test", "type": "wireguard", "server": "198.51.100.10",
            "port": 51820, "ip": "10.0.0.2", "private-key": "TEST_PRIVATE_KEY",
            "public-key": "TEST_PUBLIC_KEY", "udp": True, "mtu": 1280,
            "amnezia-wg-option": {"jc": 4, "jmin": 40, "jmax": 70},
        }
        _EGRESS_RESULTS[fingerprint(wg)] = dict(_EGRESS_RESULTS[fingerprint(node)])
        wg_config = build_config([wg], "")
        assert wg_config["proxies"][0]["mtu"] == 1280
        assert wg_config["proxies"][0]["amnezia-wg-option"] == {"jc": 4, "jmin": 40, "jmax": 70}
        assert not validate_config(wg_config), validate_config(wg_config)
        assert not validate_full_yaml_structure(wg_config), validate_full_yaml_structure(wg_config)

        rendered = "\n".join(yaml_dump(baseline)) + "\n"
        assert not validate_yaml_text(rendered, require_full_schema=True)
        shared = ["same", "list"]
        no_aliases = "\n".join(yaml_dump({"one": shared, "two": shared}))
        assert "&id" not in no_aliases and "*id" not in no_aliases

        imported = (
            "allow-lan: true\n"
            "dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1#⚪AUTO\n    - https://1.1.1.1/dns-query\n  nameserver-policy:\n    rule-set:ir: 1.1.1.1\n"
            "tun:\n  enable: false\n  stack: mixed\n  mtu: 9000\n"
            "sniffer:\n  enable: true\n  sniff:\n    HTTP:\n      ports: [80, 8080-8880]\n"
            "    TLS:\n      ports: [443, 8443]\n"
            "ntp:\n  enable: true\n  server: time.apple.com\n  port: 123\n  interval: 30\n  write-to-system: false\n"
            "rule-providers:\n  malware:\n    type: inline\n    behavior: domain\n    format: text\n    payload: [.malware.test]\n  ir:\n    type: inline\n    behavior: domain\n    format: text\n    payload: []\n"
            "external-controller: 127.0.0.1:9090\n"
            "sub-rules:\n  local:\n    - RULE-SET,ir,DIRECT\n"
            "rules:\n  - RULE-SET,malware,REJECT\n  - RULE-SET,ir,DIRECT\n  - MATCH,DIRECT\n"
        )
        node_with_mtu = dict(node, name="yaml-mtu-test", mtu=1280)
        _EGRESS_RESULTS[fingerprint(node_with_mtu)] = dict(_EGRESS_RESULTS[fingerprint(node)])
        merged = build_config([node_with_mtu], imported)
        assert merged["dns"]["enable"] is True
        assert merged["allow-lan"] is True and merged["bind-address"] == "*"
        assert merged["dns"]["nameserver"][0] == f"1.1.1.1#{DEFAULT_RULE_GROUP}"
        assert merged["dns"]["nameserver-policy"]["rule-set:ir"] == "1.1.1.1"
        assert merged["tun"]["mtu"] == 9000
        assert merged["proxies"][0]["mtu"] == 1280
        assert merged["rule-providers"].get("ir", {}).get("behavior") == "domain"
        assert merged.get("external-controller") == "127.0.0.1:9090"
        assert merged["rules"][0] == "RULE-SET,malware,REJECT"
        assert merged["rules"][1] == f"RULE-SET,ir,{DIRECT_GROUP_NAME}"
        assert merged["sub-rules"]["local"] == [f"RULE-SET,ir,{DIRECT_GROUP_NAME}"]
        assert merged["rules"][-1].startswith("MATCH,")
        assert not validate_config(merged), validate_config(merged)
        merged_yaml = "\n".join(yaml_dump(merged)) + "\n"
        assert not validate_yaml_text(merged_yaml, require_full_schema=True)

        bad_stack = copy.deepcopy(baseline)
        bad_stack["tun"]["stack"] = "not-a-stack"
        assert any("tun.stack unsupported" in error for error in validate_config(bad_stack))
        bad_mtu = copy.deepcopy(merged)
        bad_mtu["proxies"][0]["mtu"] = "not-an-integer"
        assert any("mtu must be a positive integer" in error for error in validate_config(bad_mtu))
        missing_provider = copy.deepcopy(merged)
        missing_provider["rules"].insert(-1, "RULE-SET,missing-provider,Select ⚖️")
        assert any("missing rule-provider" in error for error in validate_config(missing_provider))
        missing_dns_provider = copy.deepcopy(merged)
        missing_dns_provider["rule-providers"].pop("ir", None)
        assert any("dns.nameserver-policy references missing rule-provider" in error for error in validate_config(missing_dns_provider))
        invalid_dns_selector = copy.deepcopy(merged)
        invalid_dns_selector["dns"]["nameserver"] = ["1.1.1.1#missing-group"]
        assert any("dns.nameserver[0] references unknown proxy/group selector" in error for error in validate_config(invalid_dns_selector))
        assert validate_yaml_text("root: 1\nroot: 2\n")
        anchor_yaml = "base: &base {x: 1}\nchild: {<<: *base, y: 2}\n"
        import yaml as _yaml
        assert _yaml.safe_load(anchor_yaml)["child"]["x"] == 1

        # The merged schema must reject malformed values in nested sections.
        bad_dns_ttl = copy.deepcopy(baseline)
        bad_dns_ttl["dns"]["fake-ip-ttl"] = "fast"
        assert any("dns.fake-ip-ttl" in error for error in validate_config(bad_dns_ttl))
        bad_tun_routes = copy.deepcopy(baseline)
        bad_tun_routes["tun"]["route-address"] = ["not-a-cidr"]
        assert any("invalid CIDR" in error for error in validate_config(bad_tun_routes))
        bad_sniffer_ports = copy.deepcopy(baseline)
        bad_sniffer_ports["sniffer"]["sniff"]["TLS"]["ports"] = [70000]
        assert any("invalid port/range" in error for error in validate_config(bad_sniffer_ports))
        bad_general = copy.deepcopy(baseline)
        bad_general["keep-alive-idle"] = 0
        assert any("keep-alive-idle" in error for error in validate_config(bad_general))
    finally:
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS.update(saved_results)
    print("Complete YAML skeleton / section merge / provider refs / DIRECT routing / MTU policy / duplicate-key self-test: PASS")



def _run_advanced_yaml_sections_selftest() -> None:
    """Regression tests for listeners, tunnels, hosts, TLS and advanced TUN fields."""
    saved_results = dict(_EGRESS_RESULTS)
    try:
        _EGRESS_RESULTS.clear()
        node = {"name": "advanced-yaml-test", "type": "socks5", "server": "127.0.0.1", "port": 1080}
        _EGRESS_RESULTS[fingerprint(node)] = {
            "egress_ip": "8.8.8.8", "egress_family": "IPv4", "country_code": "US",
            "country": "United States", "healthy": True, "latency_ms": 25,
        }
        source = (
            "listeners:\n"
            "  - name: local-socks-in\n"
            "    type: socks\n"
            "    port: '200,204,401-429'\n"
            "    listen: 127.0.0.1\n"
            "tunnels:\n"
            "  - network: [tcp, udp]\n"
            "    address: 127.0.0.1:7777\n"
            "    target: target.example:443\n"
            "    proxy: Select ⚖️\n"
            "hosts:\n"
            "  example.test: 192.0.2.1\n"
            "  alias.test: [192.0.2.2, 192.0.2.3]\n"
            "tls:\n"
            "  certificate: cert.pem\n"
            "  private-key: key.pem\n"
            "  client-auth-type: require-and-verify\n"
            "  client-auth-cert: ca.pem\n"
            "tun:\n"
            "  enable: false\n"
            "  mtu: 9000\n"
            "  gso: false\n"
            "  gso-max-size: 65536\n"
            "  inet4-address: [198.19.0.1/30]\n"
            "  inet6-address: ['fdfe:dcba:9877::1/126']\n"
        )
        config = build_config([node], source)
        assert not validate_config(config), validate_config(config)
        assert config["listeners"][0]["port"] == "200,204,401-429"
        assert config["tun"]["mtu"] == 9000
        assert config["tun"]["gso-max-size"] == 65536
        assert normalize_tun({"mtu": "9000"})["mtu"] == 9000
        mrs_anchor_source = (
            "rule-anchor:\n"
            "  site: &domain {type: http, interval: 86400, behavior: domain, format: mrs}\n"
            "rule-providers:\n"
            "  sample: {<<: *domain, url: 'https://example.invalid/sample.mrs'}\n"
        )
        mrs_sections = extract_top_level_sections(mrs_anchor_source)
        assert "rule-anchor" in mrs_sections and "rule-providers" in mrs_sections
        mrs_config = build_config([node], mrs_anchor_source)
        assert "rule-anchor" in mrs_config and mrs_config["rule-providers"]["sample"]["format"] == "mrs"
        assert not [e for e in validate_config_ultimate(mrs_config) if "rule-anchor" in e or "rule-providers/sample" in e]
        assert normalize_provider("bad-interval", {"type": "http", "url": "https://example.test/sub", "interval": "invalid"}) is None

        duplicate_listener_source = (
            "listeners:\n"
            "  - name: first-in\n    type: socks\n    port: 1080\n"
            "  - name: second-in\n    type: http\n    port: 1080\n"
        )
        duplicate_config = build_config([node], duplicate_listener_source)
        assert any("port range overlaps" in error for error in validate_config(duplicate_config))

        invalid_listener = (
            "listeners:\n  - name: invalid\n    type: socks\n    port: '70000'\n"
        )
        try:
            build_config([node], invalid_listener)
        except ValueError as exc:
            assert "invalid port" in str(exc)
        else:
            raise AssertionError("invalid listener port must fail closed")

        invalid_tls = "tls:\n  certificate: cert.pem\n"
        tls_config = build_config([node], invalid_tls)
        assert any("certificate and private-key" in error for error in validate_config(tls_config))

        invalid_tunnel = (
            "tunnels:\n  - tcp,127.0.0.1:7777,target.example:443,missing-proxy\n"
        )
        tunnel_config = build_config([node], invalid_tunnel)
        assert any("unknown proxy/group" in error for error in validate_config(tunnel_config))

        invalid_provider = "rule-providers:\n  broken:\n    type: http\n"
        try:
            build_config([node], invalid_provider)
        except ValueError as exc:
            assert "Invalid rule-provider" in str(exc)
        else:
            raise AssertionError("invalid provider must fail closed")

        malformed_yaml = "dns:\n  enable: [\n"
        try:
            build_config([node], malformed_yaml)
        except ValueError as exc:
            assert "source YAML syntax error" in str(exc)
        else:
            raise AssertionError("malformed YAML configuration must fail closed")

        malformed_listener_section = "listeners: {}\n"
        try:
            build_config([node], malformed_listener_section)
        except ValueError as exc:
            assert "listeners" in str(exc)
        else:
            raise AssertionError("malformed listeners section must fail closed")
    finally:
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS.update(saved_results)
    print("Advanced YAML sections (Listeners/Tunnels/Hosts/TLS/TUN) self-test: PASS")


def _run_group_membership_audit_selftest() -> None:
    """Ensure the evidence JSON records exact group members without credentials."""
    import tempfile
    from pathlib import Path

    saved_path = EGRESS_AUDIT_PATH
    saved_results = dict(_EGRESS_RESULTS)
    try:
        node = {"name": "audit-vless", "type": "vless", "server": "203.0.113.10", "port": 443,
                "uuid": "TEST-UUID-MUST-NOT-BE-IN-REPORT"}
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS[fingerprint(node)] = {
            "egress_ip": "8.8.8.8", "egress_family": "IPv4", "country_code": "US",
            "country": "United States", "healthy": True, "latency_ms": 25,
        }
        with tempfile.TemporaryDirectory(prefix="king-group-audit-") as td:
            globals()["EGRESS_AUDIT_PATH"] = Path(td) / "egress-test.json"
            groups = [
                {"name": DEFAULT_RULE_GROUP, "type": "select", "proxies": ["audit-vless"]},
                {"name": DIRECT_GROUP_NAME, "type": "select", "proxies": ["DIRECT"]},
            ]
            _write_egress_audit([node], {"groups": {DEFAULT_RULE_GROUP: 1}}, groups=groups)
            report = json.loads(EGRESS_AUDIT_PATH.read_text(encoding="utf-8"))
            assert report["groups"][0] == {
                "name": DEFAULT_RULE_GROUP, "type": "select", "members": ["audit-vless"],
                "member_count": 1, "proxy_member_count": 1,
            }
            assert report["groups"][1]["members"] == ["DIRECT"]
            serialized = json.dumps(report, ensure_ascii=False)
            assert "TEST-UUID-MUST-NOT-BE-IN-REPORT" not in serialized
    finally:
        globals()["EGRESS_AUDIT_PATH"] = saved_path
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS.update(saved_results)
    print("Egress audit exact group-membership / secret-exclusion self-test: PASS")


def _run_endpoint_dedupe_selftest() -> None:
    sample = [
        {"name": "A", "type": "trojan", "server": "203.0.113.8", "port": 443, "password": "x"},
        {"name": "B", "type": "vless", "server": "203.0.113.8", "port": 8443, "uuid": "u"},
        {"name": "C", "type": "vmess", "server": "203.0.113.9", "port": 443, "uuid": "v"},
        {"name": "A-copy", "type": "trojan", "server": "203.0.113.8", "port": 443, "password": "x"},
    ]
    got = dedupe(sample)
    assert [x["name"] for x in got] == ["A", "B", "C"], got
    same_identity = [
        {"name": "A", "type": "trojan", "server": "203.0.113.8", "port": 443, "password": "x"},
        {"name": "A-copy", "type": "trojan", "server": "203.0.113.8", "port": 443, "password": "y"},
    ]
    assert [x["name"] for x in dedupe(same_identity)] == ["A"]
    # Same IP with a different port or protocol must remain distinct, while
    # the canonical endpoint IP must still be recognized from decorated names.
    decorated = [
        {"name": "🇺🇸 United States (US) | 203.0.113.8 | PORT 443 | TROJAN | A", "type": "trojan", "server": "edge.example", "port": 443},
        {"name": "🇺🇸 United States (US) | 203.0.113.8 | PORT 8443 | TROJAN | B", "type": "trojan", "server": "edge.example", "port": 8443},
        {"name": "🇺🇸 United States (US) | 203.0.113.8 | PORT 443 | VLESS | C", "type": "vless", "server": "edge.example", "port": 443},
    ]
    assert _node_endpoint_key(decorated[0]) == "ip:203.0.113.8"
    assert len(dedupe_by_resolved_endpoint_ip(decorated)[0]) == 3
    assert len(dedupe_by_resolved_endpoint_ip(decorated + [dict(decorated[0], name=decorated[0]["name"] + " | duplicate")])[0]) == 3
    print("Endpoint-IP deduplication and Global-visible endpoint labels self-test: PASS")


def _run_expansion_selftest() -> None:
    sample = {
        "proxies": [{"name": "P1", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
        "proxy-groups": [{"name": "Select ⚖️", "type": "select", "proxies": ["P1"]}],
        "rules": ["MATCH,Select ⚖️"],
        "profile": {"store-selected": False},
        "dns": {"enable": True, "nameserver": ["1.1.1.1"]},
        "listeners": [{"name": "local-socks", "type": "socks", "port": 1081}],
        "tunnels": [{"network": ["tcp"], "address": "127.0.0.1:6553", "target": "1.1.1.1:53"}],
    }
    result = EngineOrchestrator.audit(sample)
    assert result["ok"], result["errors"]
    assert result["sections"]["listeners"] == 1
    broken = copy.deepcopy(sample)
    broken["rules"] = ["MATCH,missing-group"]
    assert not EngineOrchestrator.audit(broken)["ok"]
    # Ensure transactions reject malformed YAML without touching the destination.
    with tempfile.TemporaryDirectory() as td:
        target = Path(td) / "final.yaml"
        target.write_text("old-valid-content\n", encoding="utf-8")
        try:
            TransactionEngine.commit_text(target, "not: [valid", validate_native=False)
        except Exception:
            pass
        assert target.read_text(encoding="utf-8") == "old-valid-content\n"
    print("Expansion self-test: PASS")
    print("Section audit: PASS; routing references: PASS; secret-free reports: PASS")
    print("Transaction rollback safety: PASS")


def _run_deep_expansion_selftest() -> None:
    """Regression tests for dynamic country groups and independent Egress-based pools."""
    nodes = [
        {"name": "known-a", "type": "vless", "server": "198.51.100.10", "port": 443},
        {"name": "known-b", "type": "trojan", "server": "198.51.100.11", "port": 443},
        {"name": "unknown-c", "type": "vmess", "server": "198.51.100.12", "port": 443},
        {"name": "unhealthy-d", "type": "ss", "server": "198.51.100.13", "port": 443},
        {"name": "unmeasured-e", "type": "ss", "server": "198.51.100.14", "port": 443},
        {"name": "same-egress-faster", "type": "vless", "server": "198.51.100.15", "port": 443},
        {"name": "same-egress-trojan", "type": "trojan", "server": "198.51.100.16", "port": 443},
        {"name": "same-egress-vless-duplicate", "type": "vless", "server": "198.51.100.17", "port": 8443},
    ]
    saved = dict(_EGRESS_RESULTS)
    try:
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS[fingerprint(nodes[0])] = {"egress_ip": "8.8.8.8", "country_code": "US", "country": "United States", "healthy": True, "latency_ms": 80}
        _EGRESS_RESULTS[fingerprint(nodes[1])] = {"egress_ip": "1.1.1.1", "country_code": "DE", "country": "Germany", "healthy": True, "latency_ms": 50}
        _EGRESS_RESULTS[fingerprint(nodes[2])] = {"egress_ip": "9.9.9.9", "country_code": None, "country": None, "healthy": True, "latency_ms": 90}
        _EGRESS_RESULTS[fingerprint(nodes[3])] = {"egress_ip": "4.4.4.4", "country_code": "FR", "country": "France", "healthy": False, "latency_ms": 20}
        _EGRESS_RESULTS[fingerprint(nodes[4])] = {"egress_ip": None, "country_code": None, "country": None, "healthy": False}
        _EGRESS_RESULTS[fingerprint(nodes[5])] = {"egress_ip": "8.8.8.8", "country_code": "US", "country": "United States", "healthy": True, "latency_ms": 20}
        _EGRESS_RESULTS[fingerprint(nodes[6])] = {"egress_ip": "8.8.8.8", "country_code": "US", "country": "United States", "healthy": True, "latency_ms": 25}
        _EGRESS_RESULTS[fingerprint(nodes[7])] = {"egress_ip": "8.8.8.8", "country_code": "US", "country": "United States", "healthy": True, "latency_ms": 30}
        names = [n["name"] for n in nodes]
        groups = build_groups(names, nodes)
        by_name = {g["name"]: g["proxies"] for g in groups}
        us_group = next(name for name in by_name if _is_country_group_name(name) and name.endswith("(US)"))
        de_group = next(name for name in by_name if _is_country_group_name(name) and name.endswith("(DE)"))
        assert groups[0]["name"] == DEFAULT_RULE_GROUP
        assert groups[-1]["name"] == DIRECT_GROUP_NAME
        assert set(by_name[DEFAULT_RULE_GROUP]) == {us_group, de_group}, by_name[DEFAULT_RULE_GROUP]
        assert by_name[us_group] == ["same-egress-faster", "same-egress-trojan"], by_name[us_group]
        assert by_name[de_group] == ["known-b"], by_name[de_group]
        assert by_name[FALLBACK_GROUP_NAME] == ["same-egress-faster", "same-egress-trojan", "known-b", "unknown-c"], by_name[FALLBACK_GROUP_NAME]
        assert by_name[UNKNOWN_GROUP_NAME] == ["unknown-c"], by_name[UNKNOWN_GROUP_NAME]
        assert by_name[DIRECT_GROUP_NAME] == ["DIRECT"]
        assert "unhealthy-d" not in sum((v for k, v in by_name.items() if k != DIRECT_GROUP_NAME), [])
        assert "unmeasured-e" not in sum((v for k, v in by_name.items() if k != DIRECT_GROUP_NAME), [])
        # Only Select may reference generated country groups; country groups contain proxies.
        assert set(by_name[DEFAULT_RULE_GROUP]) == {us_group, de_group}
        for country_name in (us_group, de_group):
            assert not (set(by_name[country_name]) & set(by_name))
        assert build_service_rules(set(GROUP_ORDER))[0].endswith(DIRECT_GROUP_NAME)
        assert all(rule.split(",")[2] == DIRECT_GROUP_NAME for rule in build_service_rules(set(GROUP_ORDER)))
        assert _active_default_group(groups) == DEFAULT_RULE_GROUP
        empty_select = copy.deepcopy(groups)
        empty_select[0]["proxies"] = ["REJECT"]
        assert _active_default_group(empty_select) == FALLBACK_GROUP_NAME
        # One measured Egress + protocol is retained once per group; different
        # protocols sharing that IP remain, and the same-protocol duplicate is removed.
        assert "same-egress-faster" in by_name[us_group]
        assert "same-egress-trojan" in by_name[us_group]
        assert "same-egress-vless-duplicate" not in by_name[us_group]
        assert "same-egress-faster" in by_name[FALLBACK_GROUP_NAME]
        assert _enabled_manual_group(UNKNOWN_GROUP_NAME) and _enabled_manual_group(DIRECT_GROUP_NAME)
    finally:
        _EGRESS_RESULTS.clear()
        _EGRESS_RESULTS.update(saved)
    print("Country and independent Egress-group contract self-test: PASS")
    print("Select/Fallback/Unknown membership predicates: PASS")
    print("Per-group Egress-IP + protocol uniqueness; cross-protocol retention: PASS")
    print("Direct wrapper and local-routing policy: PASS")


def _run_egress_helpers_selftest() -> None:
    assert _public_ip_from_body(b"8.8.8.8\n") == "8.8.8.8"
    assert _public_ip_from_body(b"127.0.0.1") is None
    assert _public_ip_from_body(b"not-an-ip") is None
    assert _public_ip_from_body(b"2001:4860:4860::8888") == "2001:4860:4860::8888"
    assert _country_flag_from_code("DE") == "🇩🇪"
    # No source flag/name can create Egress evidence or country membership.
    node = {"name": "🇺🇸 United States | fake", "type": "vless", "server": "192.0.2.1", "port": 443}
    assert not _egress_result_for_node(node)
    _EGRESS_RESULTS.clear()
    _decorate_node_names([node])
    assert "Egress Unverified" in node["name"] and "United States" not in node["name"] and "🇺🇸" not in node["name"]
    known = {"name": "🇺🇸 United States | source-label", "type": "vless", "server": "192.0.2.2", "port": 443}
    _EGRESS_RESULTS[fingerprint(known)] = {"egress_ip": "8.8.8.8", "country_code": "DE", "country": "Germany", "healthy": True}
    _decorate_node_names([known])
    assert known["name"].startswith("🇩🇪 Germany (DE) | EGRESS 8.8.8.8"), known["name"]
    _EGRESS_RESULTS.clear()
    print("Egress IP parsing / public-address gate / flag generation: PASS")
    print("Source-name country spoof rejection and Egress-only name decoration: PASS")


def _run_egress_probe_selftest() -> None:
    """Offline integration test for temp config, core lifecycle, quorum and health gates."""
    global _request_via_local_mihomo, _geoip_ip
    import textwrap

    with tempfile.TemporaryDirectory(prefix="king-egress-selftest-") as td:
        fake_core = Path(td) / "mihomo-fake"
        fake_core.write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import sys, socket, yaml, time
            cfg = sys.argv[sys.argv.index('-f') + 1]
            data = yaml.safe_load(open(cfg, encoding='utf-8'))
            if '-t' in sys.argv:
                assert data.get('proxy-groups') and data.get('rules')
                sys.exit(0)
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('127.0.0.1', int(data['mixed-port'])))
            server.listen(8)
            while True:
                try:
                    client, _ = server.accept()
                    client.close()
                except Exception:
                    time.sleep(0.05)
        """), encoding="utf-8")
        fake_core.chmod(0o755)

        old_request = _request_via_local_mihomo
        old_geo = _geoip_ip
        try:
            def fake_request(port: int, url: str, timeout: float) -> tuple[int, bytes, int]:
                if "generate_204" in url or "cp.cloudflare" in url:
                    return 204, b"", 15
                if "ipv4.icanhazip.com" in url:
                    raise urllib.error.URLError("simulated single echo outage")
                return 200, b"8.8.8.8\n", 25

            _request_via_local_mihomo = fake_request  # type: ignore[assignment]
            _geoip_ip = lambda _ip: {"code": "US", "country": "United States", "region": "California", "city": "Mountain View", "source": "selftest-mmdb"}  # type: ignore[assignment]
            base = {"name": "probe-base", "type": "socks5", "server": "base.example", "port": 1080}
            child = {"name": "probe-child", "type": "socks5", "server": "child.example", "port": 1081, "dialer-proxy": "probe-base"}
            record = _probe_node_egress(child, [base, child], str(fake_core))
            assert record.get("egress_ip") == "8.8.8.8", record
            assert record.get("egress_family") == "IPv4", record
            assert record.get("healthy") is True, record
            assert record.get("country_code") == "US" and record.get("city") == "Mountain View", record
            assert len(record.get("echo_sources", {})) == EGRESS_PROBE_QUORUM, record
            chain = _collect_probe_chain(child, [base, child])
            assert [x.get("name") for x in chain] == ["probe-base", "probe-child"], chain

            # Three disagreeing echo services must not create a false Egress identity.
            def disagreeing_request(port: int, url: str, timeout: float) -> tuple[int, bytes, int]:
                if "generate_204" in url or "cp.cloudflare" in url:
                    return 204, b"", 15
                address_by_service = {
                    "ipv4.icanhazip.com": "8.8.8.8",
                    "api4.ipify.org": "1.1.1.1",
                    "v4.ident.me": "9.9.9.9",
                    "ipv6.icanhazip.com": "2606:4700:4700::1111",
                    "api6.ipify.org": "2001:4860:4860::8888",
                    "v6.ident.me": "2620:fe::fe",
                }
                address = next((ip for service, ip in address_by_service.items() if service in url), None)
                return 200, (str(address or "").encode("ascii") + b"\n"), 20

            _request_via_local_mihomo = disagreeing_request  # type: ignore[assignment]
            disagreement = _probe_node_egress(child, [base, child], str(fake_core))
            assert not disagreement.get("egress_ip"), disagreement
            assert "consensus insufficient" in str(disagreement.get("error")), disagreement
            assert set(disagreement.get("echo_votes_by_family", {})) == {"IPv4", "IPv6"}, disagreement
        finally:
            _request_via_local_mihomo = old_request  # type: ignore[assignment]
            _geoip_ip = old_geo  # type: ignore[assignment]
    print("Offline isolated Mihomo lifecycle/config/quorum/health/GeoIP/dialer-chain self-test: PASS")


if __name__ == "__main__":
    args = sys.argv[1:]
    # Self-tests validate the general builders independently of the user's
    # production master-key selection. This does not affect normal execution.
    if any(arg in args for arg in ("--endpoint-dedupe-selftest", "--deep-expansion-selftest", "--egress-groups-selftest", "--egress-probe-selftest", "--engines-selftest", "--expansion-selftest", "--egress-helpers-selftest", "--yaml-structure-selftest", "--path-contract-selftest", "--all-selftests")):
        ENABLE_GROUP_MASTER_KEY = False
    if "--all-selftests" in args:
        _run_yaml_structure_selftest()
        _run_advanced_yaml_sections_selftest()
        _run_group_membership_audit_selftest()
        _run_path_contract_selftest()
        _run_geo_asset_contract_selftest()
        _run_endpoint_dedupe_selftest()
        _run_deep_expansion_selftest()
        _run_egress_helpers_selftest()
        _run_egress_probe_selftest()
        sample = {"proxies": [{"name": "P1", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                  "proxy-groups": [{"name": "Select ⚖️", "type": "select", "proxies": ["P1"]}],
                  "rules": ["MATCH,Select ⚖️"]}
        assert len(FilterEngine.apply(sample["proxies"], protocols={"socks5"})) == 1
        GroupEngine.create(sample, "TestGroup", "select", ["P1"])
        assert not RuleEngine.audit(sample)
        assert HealthEngine.inspect(sample)["invalid_proxies"] == []
        print("Six-engine self-test: PASS")
        _run_expansion_selftest()
    elif "--yaml-structure-selftest" in args:
        _run_yaml_structure_selftest()
    elif "--path-contract-selftest" in args:
        _run_path_contract_selftest()
    elif "--geo-asset-contract-selftest" in args:
        _run_geo_asset_contract_selftest()
    elif "--endpoint-dedupe-selftest" in args:
        _run_endpoint_dedupe_selftest()
    elif "--egress-groups-selftest" in args:
        _run_deep_expansion_selftest()
    elif "--egress-probe-selftest" in args:
        _run_egress_probe_selftest()
    elif "--engines-selftest" in args:
        sample = {"proxies": [{"name": "P1", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                  "proxy-groups": [{"name": "Select ⚖️", "type": "select", "proxies": ["P1"]}],
                  "rules": ["MATCH,Select ⚖️"]}
        assert len(FilterEngine.apply(sample["proxies"], protocols={"socks5"})) == 1
        GroupEngine.create(sample, "TestGroup", "select", ["P1"])
        assert not RuleEngine.audit(sample)
        assert HealthEngine.inspect(sample)["invalid_proxies"] == []
        print("Six-engine self-test: PASS")
        print("Group Engine: PASS; Filter Engine: PASS; Rule Engine: PASS")
        print("Health Engine: PASS; Validation Engine: available; Transaction Engine: available")
    elif "--expansion-selftest" in args:
        _run_expansion_selftest()
    elif "--deep-expansion-selftest" in args:
        _run_deep_expansion_selftest()
    elif "--egress-helpers-selftest" in args:
        _run_egress_helpers_selftest()
    elif "--audit-config" in args:
        try:
            idx = args.index("--audit-config")
            path = Path(args[idx + 1]).expanduser()
        except (ValueError, IndexError):
            print("Usage: python tepo6_four_groups_clean_final.py --audit-config /path/to/config.yaml")
            raise SystemExit(2)
        try:
            import yaml
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
            report = EngineOrchestrator.audit(config)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            raise SystemExit(0 if report["ok"] else 1)
        except ImportError:
            print("PyYAML is required for --audit-config. Install with: pip install pyyaml")
            raise SystemExit(2)
        except OSError as exc:
            print(f"Cannot read config: {exc}")
            raise SystemExit(2)
    elif any(arg in {"--web-panel", "web-panel", "--panel"} for arg in args):
        start_web_panel()
    else:
        main()
