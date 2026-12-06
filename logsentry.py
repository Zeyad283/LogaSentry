import argparse
import re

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
                print(clean_line)

                match = log_pattern.match(clean_line)
                if match:
                    parsed_records.append(match.groupdict())
                else:
                    invalid_lines += 1

    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return

    success_count = sum(1 for r in parsed_records if r["status"] == "SUCCESS")
    failed_count = sum(1 for r in parsed_records if r["status"] == "FAILED")

    print("\n" + "=" * 40)
    print("Log Analysis Summary:")
    print(f"Total lines read: {total_lines}")
    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {failed_count}")
    print(f"Invalid lines skipped: {invalid_lines}")
    print("=" * 40)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogSentry Auth Log Parser")
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the log file (default: sample_auth.log)"
    )
    args = parser.parse_args()
    parse_logs(args.logfile)