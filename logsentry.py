import argparse
import csv
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

THRESHOLD = 3
WINDOW_MINUTES = 2
SPRAY_THRESHOLD = 3


def parse_simple_line(clean_line):
    log_pattern = re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+"
        r"user=(?P<username>\S+)\s+"
        r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"status=(?P<status>SUCCESS|FAILED)$"
    )
    match = log_pattern.match(clean_line)
    if match:
        record = match.groupdict()
        record["timestamp"] = datetime.strptime(
            record["timestamp"], "%Y-%m-%d %H:%M:%S"
        )
        return record
    return None


def parse_auth_line(clean_line):
    auth_pattern = re.compile(
        r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
        r"(?P<status>Failed|Accepted)\s+password\s+for\s+(?:invalid\s+user\s+)?"
        r"(?P<username>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    )
    match = auth_pattern.match(clean_line)
    if match:
        record = match.groupdict()
        record["status"] = "FAILED" if record["status"] == "Failed" else "SUCCESS"
        current_year = datetime.now().year
        record["timestamp"] = datetime.strptime(
            f"{current_year} {record['timestamp']}", "%Y %b %d %H:%M:%S"
        )
        return record
    return None


def parse_logs(file_path, log_format="auth"):
    if not os.path.exists(file_path) and os.path.exists(f"{file_path}.txt"):
        file_path = f"{file_path}.txt"

    parsed_records = []
    total_lines = 0
    invalid_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

            if not lines:
                print(f"[Warning] File '{file_path}' is empty.")
                return [], 0, 0

            for line in lines:
                clean_line = line.strip()
                if not clean_line:
                    continue

                total_lines += 1
                if log_format == "auth":
                    record = parse_auth_line(clean_line)
                else:
                    record = parse_simple_line(clean_line)

                if record:
                    parsed_records.append(record)
                else:
                    invalid_lines += 1

    except FileNotFoundError:
        print(f"[Error] File '{file_path}' not found. Please check the file path.")
        return None
    except PermissionError:
        print(f"[Error] Permission denied when trying to read '{file_path}'.")
        return None
    except UnicodeDecodeError:
        print(f"[Error] File '{file_path}' is corrupted or unreadable.")
        return None

    return parsed_records, total_lines, invalid_lines


def detect_brute_force(records, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    failed_records_by_ip = defaultdict(list)
    for r in records:
        if r["status"] == "FAILED":
            failed_records_by_ip[r["ip"]].append(r)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip, recs in failed_records_by_ip.items():
        recs.sort(key=lambda x: x["timestamp"])
        for i in range(len(recs) - threshold + 1):
            if recs[i + threshold - 1]["timestamp"] - recs[i]["timestamp"] <= window:
                alerts.append({
                    "timestamp": recs[-1]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": recs[-1]["username"],
                    "count": len(recs),
                    "rule": "Brute Force Attempt",
                })
                break

    return alerts


def detect_password_spraying(records, user_threshold=SPRAY_THRESHOLD):
    failed_records_by_ip = defaultdict(list)
    for r in records:
        if r["status"] == "FAILED":
            failed_records_by_ip[r["ip"]].append(r)

    alerts = []
    for ip, recs in failed_records_by_ip.items():
        unique_users = {r["username"] for r in recs}
        if len(unique_users) >= user_threshold:
            recs.sort(key=lambda x: x["timestamp"])
            alerts.append({
                "timestamp": recs[-1]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "ip": ip,
                "user": f"{len(unique_users)} users",
                "count": len(recs),
                "rule": "Password Spraying",
            })
    return alerts


def export_alerts(alerts, csv_file="alerts.csv", json_file="alerts.json"):
    fieldnames = ["timestamp", "ip", "user", "count", "rule"]
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=4)


def print_summary_table(alerts):
    print("\n" + "=" * 82)
    print(
        f"{'Timestamp':<22} | {'IP Address':<16} | {'User':<12} | {'Count':<6} | {'Rule'}"
    )
    print("-" * 82)
    if not alerts:
        print("No security alerts triggered.")
    else:
        for a in alerts:
            print(
                f"{a['timestamp']:<22} | {a['ip']:<16} | {a['user']:<12} | {a['count']:<6} | {a['rule']}"
            )
    print("=" * 82 + "\n")


def main():
    parser = argparse.ArgumentParser(description="LogSentry Auth Log Parser & Detector")
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the log file (default: sample_auth.log)",
    )
    parser.add_argument(
        "--format",
        choices=["simple", "auth"],
        default="auth",
        help="Log format to parse: 'simple' or 'auth' (default: auth)",
    )
    args = parser.parse_args()

    result = parse_logs(args.logfile, args.format)
    if result is None:
        return

    parsed_records, total_lines, invalid_lines = result
    if total_lines == 0:
        return

    success_count = sum(1 for r in parsed_records if r["status"] == "SUCCESS")
    failed_records = [r for r in parsed_records if r["status"] == "FAILED"]
    failed_count = len(failed_records)

    ip_counts = Counter(r["ip"] for r in failed_records)
    top_5_ips = ip_counts.most_common(5)

    all_alerts = detect_brute_force(parsed_records) + detect_password_spraying(
        parsed_records
    )

    print("\n" + "=" * 45)
    print(f"Log Analysis Summary ({args.format} format):")
    print(f"Total lines read: {total_lines}")
    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {failed_count}")
    print(f"Invalid lines skipped: {invalid_lines}")
    print("=" * 45)

    if top_5_ips:
        print("\nTop 5 IPs with Failed Logins:")
        for ip, count in top_5_ips:
            print(f"  - {ip}: {count} failed attempts")

    print("\nSecurity Alerts Summary Table:")
    print_summary_table(all_alerts)

    export_alerts(all_alerts)
    print("[+] Alerts exported to 'alerts.csv' and 'alerts.json'.")


if __name__ == "__main__":
    main()