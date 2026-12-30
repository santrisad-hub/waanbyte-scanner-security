
#!/usr/bin/env python3

import argparse
import subprocess
import shutil
import os
import re
import json
from datetime import datetime
from urllib.parse import urlparse

VERSION = "1.0"
HOME = os.path.expanduser("~")
BASE = os.path.join(HOME, "WaanByteScanner")
REPORTS = os.path.join(BASE, "reports")


def banner():
    print(r"""
 __        __                  ____        _ _
 \ \      / /_ _  __ _ _ __  | __ ) _   _| |_ ___
  \ \ /\ / / _` |/ _` | '_ \ |  _ \| | | | __/ _ \
   \ V  V / (_| | (_| | | | || |_) | |_| | ||  __/
    \_/\_/ \__,_|\__,_|_| |_||____/ \__,_|\__\___|

             SECURITY SCANNER
    """)


def normalize_target(value):
    value = value.strip()

    if not value.startswith(("http://", "https://")):
        value = "https://" + value

    parsed = urlparse(value)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Protocol tidak didukung")

    if not parsed.hostname:
        raise ValueError("Target tidak valid")

    if parsed.username or parsed.password:
        raise ValueError("URL dengan kredensial tidak diperbolehkan")

    if parsed.port and not (1 <= parsed.port <= 65535):
        raise ValueError("Port tidak valid")

    if not re.fullmatch(
        r"[a-zA-Z0-9.-]+",
        parsed.hostname
    ):
        raise ValueError("Hostname tidak valid")

    return value.rstrip("/"), parsed.hostname.lower()


def run_command(command, timeout=180):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.returncode, result.stdout, result.stderr

    except subprocess.TimeoutExpired:
        return 124, "", "Pemeriksaan timeout"

    except Exception as error:
        return 1, "", str(error)


def main():
    parser = argparse.ArgumentParser(
        description="WaanByte Security Scanner"
    )

    parser.add_argument(
        "-target",
        required=True,
        help="Website target yang diizinkan"
    )

    parser.add_argument(
        "--active-web-tests",
        action="store_true",
        help="Aktifkan template pemeriksaan XSS/SQLi"
    )

    args = parser.parse_args()

    banner()

    try:
        target, hostname = normalize_target(args.target)
    except ValueError as error:
        print("[ERROR]", error)
        return

    print("[TARGET]", target)
    print("[MODE]", "Active web tests" if args.active_web_tests else "Passive/low-impact")
    print()

    print("[!] Pastikan lo memiliki izin eksplisit untuk menguji target ini.")
    confirmation = input("Ketik AUTHORIZED untuk melanjutkan: ")

    if confirmation != "AUTHORIZED":
        print("[BLOCKED] Pengujian dibatalkan.")
        return

    if not shutil.which("nuclei"):
        print("[ERROR] Nuclei belum terinstall.")
        return

    os.makedirs(REPORTS, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = re.sub(r"[^a-zA-Z0-9.-]", "_", hostname)

    json_report = os.path.join(
        REPORTS, f"{safe_name}_{stamp}.jsonl"
    )

    text_report = os.path.join(
        REPORTS, f"{safe_name}_{stamp}.txt"
    )

    print("\n[1/3] HTTP CONNECTIVITY")

    code, stdout, stderr = run_command([
        "curl",
        "-sS",
        "-I",
        "--max-time", "15",
        target
    ], timeout=20)

    http_output = stdout if stdout else stderr

    print(http_output[:2500] or "Tidak ada respons HTTP.")

    with open(text_report, "w") as report:
        report.write("WAANBYTE SECURITY SCANNER\n")
        report.write(f"Version: {VERSION}\n")
        report.write(f"Target: {target}\n")
        report.write(f"Time: {stamp}\n\n")
        report.write("HTTP CONNECTIVITY\n")
        report.write(http_output + "\n")

    print("\n[2/3] NUCLEI SCAN")
    print("[*] Rate limit: 2 requests/second")
    print("[*] Concurrency: 1")
    print("[*] Retries: 0")

    command = [
        "nuclei",
        "-u", target,
        "-rl", "2",
        "-c", "1",
        "-bs", "1",
        "-timeout", "8",
        "-retries", "0",
        "-silent",
        "-jsonl",
        "-o", json_report
    ]

    if args.active_web_tests:
        print("[!] Active XSS/SQLi template checks enabled.")
        command += ["-tags", "xss,sqli"]
    else:
        command += ["-tags", "misconfig,exposure"]

    code, stdout, stderr = run_command(command, timeout=900)

    print(stdout or "Tidak ada temuan yang dicetak.")

    if stderr:
        print("[NUCLEI]", stderr[:1500])

    print("\n[3/3] REPORT SUMMARY")

    findings = []

    if os.path.exists(json_report):
        with open(json_report, errors="replace") as file:
            for line in file:
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    for item in findings:
        info = item.get("info", {})
        severity = info.get("severity", "unknown").lower()

        if severity in counts:
            counts[severity] += 1

    print("Total template matches:", len(findings))

    for severity, count in counts.items():
        print(f"{severity.upper():8}: {count}")

    with open(text_report, "a") as report:
        report.write("\nNUCLEI SUMMARY\n")
        report.write(f"Total matches: {len(findings)}\n")

        for severity, count in counts.items():
            report.write(f"{severity}: {count}\n")

        report.write("\nJSON report: " + json_report + "\n")

    print("\n[+] SCAN COMPLETED")
    print("[+] TXT:", text_report)
    print("[+] JSONL:", json_report)
    print("[!] Temuan adalah indikasi, bukan otomatis vulnerability terkonfirmasi.")


if __name__ == "__main__":
    main()
