#!/usr/bin/env python3
import os
import shutil
import subprocess

# ==========================
# COLORS
# ==========================
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
RED = "\033[1;31m"
RESET = "\033[0m"

# ==========================
# SUBSCRIPTION CONFIGS
# ==========================
MENUS = {
    "Subscription & Configs": [
        ("Amber App", "https://amber-app-zin7ps.pages.dev/sub?token=4487f093f958bdb607aedb2deddfb651"),
        ("adge2", "https://gold-app-yui839.pages.dev/sub?token=9cb51cc1a0c52eae7fb25bb7ba2c97e5"),
        ("zuse1", "https://efzzpxeru4js.ro0tsmjz-6oqxh8.workers.dev/feed/395I3X1O"),
        ("zuse2", "https://efzzpxeru4js.ro0tsmjz-6oqxh8.workers.dev/feed/DD3UCJ7F"),
        ("BPB SUB", "https://9w8w3pdlppmhflb7mrs.pages.dev/2Ou0V5LNju3mu/sub/raw?app=xray#%F0%9F%92%A6%20BPB%20Raw"),
        ("patterniha", "https://raw.githubusercontent.com/patterniha/Free-Configs/refs/heads/main/configs_base64.txt"),
    ],

    # ==========================
    # PROXY IP & IP CHECK
    # ==========================
    "ProxyIP & IP Check": [
        ("ProxyIP Check", "https://check.proxyip.cmliussss.net/"),
        ("Check-Host IP Info", "https://check-host.net/ip-info"),
        ("ProxyIP Dynamic Multi Location", "https://github.com/NiREvil/vless/blob/main/sub/ProxyIP.md#dynamic--multi-location-proxies"),
        ("NiREvil VLESS", "https://github.com/NiREvil/vless/tree/main"),
        ("ProxyIP Pages", "https://9w8w3pdlppmhflb7mrs.pages.dev/2Ou0V5LNju3mu/proxy-ip"),
        ("VictoriaCross ProxyIP", "https://proxyip.victoriacross.workers.dev/"),
    ],

    # ==========================
    # PANELS & WORKERS
    # ==========================
    "Panels & Workers": [
        ("Odyssey Panel Cloudflare", "https://github.com/tepo18/Odyssey-Panel-Cloudflare/tree/main"),
        ("BPB Worker Panel", "https://github.com/bia-pain-bache/BPB-Worker-Panel/tree/main"),
        ("Z-E-U-S Panel", "https://github.com/panel-zeus/Z-E-U-S"),
        ("Cloudflare Panel", "https://9w8w3pdlppmhflb7mrs.pages.dev/2Ou0V5LNju3mu/panel"),
        ("Edge Panel Wizard", "https://edge-panel-wizard.soroush.my.id/"),
        ("CF Workers Docker", "https://github.com/Gato1383/CF-Workers-docker.io"),
        ("Serverless for Iran", "https://github.com/patterniha/Serverless-for-Iran"),
        ("Bia Pain Bache", "https://github.com/bia-pain-bache"),
        ("NiREvil Bia Pain Bache", "https://github.com/NiREvil/bia-pain-bache"),
    ],

    # ==========================
    # CLIENTS & APPLICATIONS
    # ==========================
    "Clients & Applications": [
        ("Harmony", "https://github.com/NiREvil/Harmony"),
        ("v2rayNG", "https://github.com/2dust/v2rayNG"),
        ("ClashX Meta", "https://github.com/MetaCubeX/ClashX.Meta"),
        ("PattNG", "https://github.com/patterniha/PattNG"),
        ("Bettbox", "https://github.com/appshubcc/Bettbox"),
        ("Bettbox Main", "https://github.com/appshubcc/Bettbox/tree/main"),
        ("ArasClient", "https://github.com/ArasTey/ArasClient"),
        ("Sparkle", "https://github.com/xishang0128/sparkle"),
        ("FlClash", "https://github.com/Vialibrex/FlClash"),
    ],

    # ==========================
    # MIHOMO & YAML TOOLS
    # ==========================
    "Mihomo & YAML Tools": [
        ("Mihomo Constructor", "https://github.com/raywari/mihomo-constructor"),
        ("Mihomo", "https://github.com/MetaCubeX/mihomo"),
        ("Meta Rules Converter", "https://github.com/MetaCubeX/meta-rules-converter"),
        ("Meta Rules Dat", "https://github.com/MetaCubeX/meta-rules-dat"),
        ("V2Ray Config Modifier", "https://github.com/seramo/v2ray-config-modifier"),
    ],

    # ==========================
    # RULES & GEODATA
    # ==========================
    "Rules & GeoData": [
        ("Bett Rules", "https://github.com/appshubcc/bett-rules"),
        ("Loyalsoldier V2Ray Rules", "https://github.com/Loyalsoldier/v2ray-rules-dat"),
    ],

    # ==========================
    # SECURITY & SNI TOOLS
    # ==========================
    "Security & SNI Tools": [
        ("SNI Spoofing", "https://github.com/patterniha/SNI-Spoofing"),
        ("MITM Domain Fronting", "https://github.com/patterniha/MITM-DomainFronting"),
        ("SSL Certificate Generator", "https://regery.com/en/security/ssl-tools/self-signed-certificate-generator"),
    ],

    # ==========================
    # OTHER TOOLS
    # ==========================
    "Other Tools": [
        ("Qure Style SVG", "https://github.com/Gato1383/Qure_Style_SVG"),
        ("DNS Speed Test", "https://dnsspeedtest.online/"),
        ("Tado Assistant", "https://github.com/BrainicHQ/tado-assistant"),
    ],
}


# ==========================
# OPEN LINK
# ==========================
def open_link(url):
    print(f"\n{GREEN}Opening link...{RESET}")
    
    try:
        if shutil.which("am"):
            result = subprocess.run(
                [
                    "am", "start",
                    "-a", "android.intent.action.VIEW",
                    "-d", url
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            if result.returncode == 0:
                print(f"{GREEN}Link opened.{RESET}")
                return

        if shutil.which("termux-open-url"):
            subprocess.run(["termux-open-url", url], check=True)
            print(f"{GREEN}Link opened.{RESET}")
            return

        print(f"{RED}Android open command not found.{RESET}")

    except Exception as error:
        print(f"{RED}Open error: {error}{RESET}")


# ==========================
# SUBMENU
# ==========================
def show_submenu(name, links):

    while True:
        print(f"\n{GREEN}====== {name} ======{RESET}")

        for idx, (title, _) in enumerate(links, 1):
            print(f"{CYAN}{idx}. {YELLOW}{title}{RESET}")

        print(f"{CYAN}0. {YELLOW}Back{RESET}")

        choice = input(
            f"\n{GREEN}Enter your choice: {RESET}"
        ).strip()

        if choice == "0":
            return

        try:
            idx = int(choice) - 1

            if 0 <= idx < len(links):
                title, url = links[idx]

                print(f"\n{YELLOW}{title}{RESET}")
                open_link(url)

            else:
                print(f"{RED}Invalid input.{RESET}")

        except ValueError:
            print(f"{RED}Invalid input.{RESET}")


# ==========================
# MAIN MENU
# ==========================
def main():

    categories = list(MENUS.items())

    while True:
        print(f"\n{GREEN}====== MAIN MENU ======{RESET}")

        for idx, (name, _) in enumerate(categories, 1):
            print(f"{CYAN}{idx}. {YELLOW}{name}{RESET}")

        print(f"{CYAN}0. {YELLOW}Exit{RESET}")

        choice = input(
            f"\n{GREEN}Enter your choice: {RESET}"
        ).strip()

        if choice == "0":
            print(f"{YELLOW}Exiting...{RESET}")
            break

        try:
            idx = int(choice) - 1

            if 0 <= idx < len(categories):
                name, links = categories[idx]
                show_submenu(name, links)

            else:
                print(f"{RED}Invalid input.{RESET}")

        except ValueError:
            print(f"{RED}Invalid input.{RESET}")


# ==========================
# START
# ==========================
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Program stopped.{RESET}")
