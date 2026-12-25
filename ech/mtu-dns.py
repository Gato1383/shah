#!/data/data/com.termux/files/usr/bin/python
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

URL = "https://raw.githubusercontent.com/NiREvil/vless/refs/heads/main/edge/SCAN/MTU.sh"

def main():
    prefix = os.environ.get("PREFIX")
    if not prefix:
        print("[ERROR] این اسکریپت باید داخل Termux اجرا شود.")
        return 1

    prefix_path = Path(prefix)
    bin_dir = prefix_path / "bin"
    app_dir = prefix_path / "share" / "mtu"
    saved_script = app_dir / "MTU.sh"
    launcher = bin_dir / "mtu"

    if shutil.which("curl") is None:
        print("[ERROR] curl نصب نیست. ابتدا در Termux دستور pkg install curl را اجرا کن.")
        return 1

    app_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    fd, temp_name = tempfile.mkstemp(prefix="MTU-", suffix=".sh", dir=str(app_dir))
    os.close(fd)
    temp_script = Path(temp_name)

    try:
        print("[1/3] دریافت اسکریپت اصلی MTU & DNS Analyzer از GitHub ...")
        with temp_script.open("wb") as output:
            result = subprocess.run(
                ["curl", "-fLsS", URL],
                stdout=output,
                check=False
            )
        if result.returncode != 0 or temp_script.stat().st_size == 0:
            print("[ERROR] دریافت اسکریپت ناموفق بود؛ نسخه قبلی لانچر تغییر نکرد.")
            return 1

        print("[2/3] اجرای اسکریپت اصلی؛ پس از پایان، لانچر ساخته می‌شود.")
        run_result = subprocess.run(["bash", str(temp_script)], check=False)

        # Save the exact downloaded script for later offline/local launches.
        os.replace(temp_script, saved_script)
        saved_script.chmod(0o755)

        launcher_text = (
            "#!/data/data/com.termux/files/usr/bin/bash\n"
            'exec bash "$PREFIX/share/mtu/MTU.sh" "$@"\n'
        )
        launcher.write_text(launcher_text, encoding="utf-8")
        launcher.chmod(0o755)

        # Refresh command lookup in shells where possible.
        print("[3/3] لانچر نصب شد.")
        print("اکنون برای اجرای دوباره فقط این دستور را بزن:")
        print("    mtu")
        print(f"فایل اصلی ذخیره‌شده: {saved_script}")
        if run_result.returncode != 0:
            print(f"[WARNING] اجرای اولیه با کد خروج {run_result.returncode} تمام شد؛ لانچر با این حال ساخته شد.")
        return 0

    finally:
        if temp_script.exists():
            temp_script.unlink()

if __name__ == "__main__":
    sys.exit(main())
