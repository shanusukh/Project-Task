"""Simple SIEM-style script to find suspicious IPs."""

import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

ALERTOUTPUT = "malicious_ips.json"
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parseAuthLog(filePath: str, threshold: int) -> dict[str, int]:
    """Read auth log and count failed login IPs."""
    failCount: dict[str, int] = defaultdict(int)

    try:
        with open(filePath, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                if "Failed password" in line:
                    allIps = IPV4.findall(line)
                    for ip in allIps:
                        failCount[ip] += 1
    except FileNotFoundError:
        print(f"[ERROR] Log file not found: '{filePath}'")
        sys.exit(1)
    except PermissionError:
        print(f"[ERROR] Permission denied when reading: '{filePath}'")
        sys.exit(1)
    except OSError as err:
        print(f"[ERROR] Could not read log file: {err}")
        sys.exit(1)

    return {ip: count for ip, count in failCount.items() if count >= threshold}


def parseCsvLog(filePath: str, threshold: int) -> dict[str, int]:
    """Read traffic CSV and count packets by source IP."""
    packetCount: dict[str, int] = defaultdict(int)

    try:
        with open(filePath, "r", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                srcIp = row.get("src_ip", "").strip()
                if not IPV4.fullmatch(srcIp):
                    continue
                try:
                    packetCount[srcIp] += int(row.get("packets", 1))
                except ValueError:
                    packetCount[srcIp] += 1
    except FileNotFoundError:
        print(f"[ERROR] CSV file not found: '{filePath}'")
        sys.exit(1)
    except PermissionError:
        print(f"[ERROR] Permission denied when reading: '{filePath}'")
        sys.exit(1)
    except OSError as err:
        print(f"[ERROR] Could not read CSV file: {err}")
        sys.exit(1)

    return {ip: count for ip, count in packetCount.items() if count >= threshold}


def exportAlerts(badIps: dict[str, int], outputFile: str = ALERTOUTPUT) -> None:
    """Save alert result to JSON."""
    report = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "totalMaliciousIps": len(badIps),
        "firewallBlockList": [
            {"ip": ip, "eventCount": count}
            for ip, count in sorted(badIps.items(), key=lambda item: item[1], reverse=True)
        ],
    }

    try:
        with open(outputFile, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)
        print(f"[EXPORTED] Alert report written to '{outputFile}'")
    except OSError as err:
        print(f"[ERROR] Could not write alert report: {err}")
        sys.exit(1)


def main() -> None:
    if len(sys.argv) < 3:
        print("Usage:")
        print("  python task2_siem_lite.py <auth.log> <threshold>")
        print("  python task2_siem_lite.py <traffic.csv> <threshold> --csv")
        sys.exit(1)

    logFile = sys.argv[1]

    try:
        threshold = int(sys.argv[2])
        if threshold < 1:
            raise ValueError("Threshold must be a positive integer.")
    except ValueError as err:
        print(f"[ERROR] Invalid threshold value: {err}")
        sys.exit(1)

    useCsv = "--csv" in sys.argv

    print("=" * 50)
    print("  SIEM Lite Tool")
    print("=" * 50)
    print(f"  File      : {logFile}")
    print(f"  Mode      : {'Network CSV' if useCsv else 'auth.log'}")
    print(f"  Threshold : {threshold} events")
    print("=" * 50)

    if useCsv:
        badIps = parseCsvLog(logFile, threshold)
    else:
        badIps = parseAuthLog(logFile, threshold)

    if badIps:
        print(f"\n[!] ALERT - {len(badIps)} suspicious IP(s) found:\n")
        print(f"  {'IP Address':<18}  {'Event Count':>12}")
        print(f"  {'-' * 18}  {'-' * 12}")
        for ip, count in sorted(badIps.items(), key=lambda item: item[1], reverse=True):
            print(f"  {ip:<18}  {count:>12}")
        print()
        exportAlerts(badIps)
    else:
        print(f"\n[OK] No IPs crossed the threshold of {threshold} event(s).")


if __name__ == "__main__":
    main()
