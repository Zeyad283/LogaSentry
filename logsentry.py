import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

THRESHOLD = 5
WINDOW_MINUTES = 2
SPRAY_THRESHOLD = 3


def parse_logs(file_path):
    log_pattern = re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+"
        r"user=(?P<username>\S+)\s+"
        r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"status=(?P<status>SUCCESS|FAILED)$"
    )

    parsed_records = []
    total_lines = 0
    invalid_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                clean_line = line.strip()
                if not clean_line:
                    continue

                total_lines += 1
                match = log_pattern.match(clean_line)
                if match:
                    record = match.groupdict()
                    record["timestamp"] = datetime.strptime(
                        record["timestamp"], "%Y-%m-%d %H:%M:%S"
                    )
                    parsed_records.append(record)
                else:
                    invalid_lines += 1

    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return []

    return parsed_records, total_lines, invalid_lines


def detect_brute_force(records, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    failed_times_by_ip = defaultdict(list)
    for r in records:
        if r["status"] == "FAILED":
            failed_times_by_ip[r["ip"]].append(r["timestamp"])

    flagged_ips = []
    window = timedelta(minutes=window_minutes)

    for ip, timestamps in failed_times_by_ip.items():
        timestamps.sort()
        for i in range(len(timestamps) - threshold + 1):
            if timestamps[i + threshold - 1] - timestamps[i] <= window:
                flagged_ips.append(ip)
                break

    return flagged_ips


def detect_password_spraying(records, user_threshold=SPRAY_THRESHOLD):
    failed_users_by_ip = defaultdict(set)
    for r in records:
        if r["status"] == "FAILED":
            failed_users_by_ip[r["ip"]].add(r["username"])

    spraying_ips = [
        ip for ip, users in failed_users_by_ip.items() if len(users) >= user_threshold
    ]
    return spraying_ips


def main():
    parser = argparse.ArgumentParser(description="LogSentry Auth Log Parser & Detector")
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the log file (default: sample_auth.log)"
    )
    args = parser.parse_args()

    result = parse_logs(args.logfile)
    if not result:
        return

    parsed_records, total_lines, invalid_lines = result

    success_count = sum(1 for r in parsed_records if r["status"] == "SUCCESS")
    failed_records = [r for r in parsed_records if r["status"] == "FAILED"]
    failed_count = len(failed_records)

    ip_counts = Counter(r["ip"] for r in failed_records)
    top_5_ips = ip_counts.most_common(5)

    brute_force_ips = detect_brute_force(parsed_records)
    spraying_ips = detect_password_spraying(parsed_records)

    print("\n" + "=" * 45)
    print("Log Analysis Summary:")
    print(f"Total lines read: {total_lines}")
    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {failed_count}")
    print(f"Invalid lines skipped: {invalid_lines}")
    print("=" * 45)

    print("\nTop 5 IPs with Failed Logins:")
    for ip, count in top_5_ips:
        print(f"  - {ip}: {count} failed attempts")

    print("\nSecurity Alerts:")
    if brute_force_ips:
        for ip in brute_force_ips:
            print(f"  [ALERT] Brute-force detected from IP: {ip} (>= {THRESHOLD} fails in {WINDOW_MINUTES} mins)")
    else:
        print("  No brute-force attacks detected.")

    if spraying_ips:
        for ip in spraying_ips:
            print(f"  [ALERT] Password spraying suspected from IP: {ip}")
    print("=" * 45)


if __name__ == "__main__":
    main()