import re
from collections import defaultdict, deque
from datetime import datetime
import argparse
from pathlib import Path

LOG_PATTERN = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<level>\w+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+LOGIN\s+(?P<result>SUCCESS|FAILED)\s+user=(?P<user>\S+)"
)

def parse_line(line: str):
    m = LOG_PATTERN.search(line)
    if not m:
        return None
    d = m.groupdict()
    d["dt"] = datetime.strptime(d["ts"], "%Y-%m-%d %H:%M:%S")
    return d

def analyze(file_path: str, fail_threshold: int, window_seconds: int):
    failed_by_user = defaultdict(int)
    failed_by_ip = defaultdict(int)
    brute_force_ips = set()
    brute_force_users = set()

    # sliding windows to detect N fails within time window
    windows_by_ip = defaultdict(lambda: deque())
    windows_by_user = defaultdict(lambda: deque())

    suspicious_success_after_fails = []  # success following rapid fails

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            rec = parse_line(line)
            if not rec:
                continue

            ts = rec["dt"]
            ip = rec["ip"]
            user = rec["user"]
            result = rec["result"]

            if result == "FAILED":
                failed_by_ip[ip] += 1
                failed_by_user[user] += 1

                # update sliding windows
                win_ip = windows_by_ip[ip]
                win_user = windows_by_user[user]
                win_ip.append(ts)
                win_user.append(ts)

                # pop old entries
                cutoff = ts.timestamp() - window_seconds
                while win_ip and win_ip[0].timestamp() < cutoff:
                    win_ip.popleft()
                while win_user and win_user[0].timestamp() < cutoff:
                    win_user.popleft()

                if len(win_ip) >= fail_threshold:
                    brute_force_ips.add(ip)
                if len(win_user) >= fail_threshold:
                    brute_force_users.add(user)

            else:  # SUCCESS
                # success shortly after multiple fails (possible compromised account)
                win_user = windows_by_user[user]
                if len(win_user) >= max(3, fail_threshold - 1):
                    suspicious_success_after_fails.append(
                        {
                            "time": ts.isoformat(sep=" ", timespec="seconds"),
                            "user": user,
                            "ip": ip,
                            "recent_failed_count": len(win_user),
                        }
                    )
                # reset user window on success (optional)
                windows_by_user[user].clear()

    # Output
    print("=== SUMMARY ===")
    print(f"File: {Path(file_path).resolve()}")
    print(f"Failed login threshold: {fail_threshold} in {window_seconds}s window\n")

    if brute_force_ips:
        print("🚨 Suspected brute-force by IP:")
        for ip in sorted(brute_force_ips):
            print(f"  - {ip} (total fails: {failed_by_ip[ip]})")
        print()
    else:
        print("No IPs crossed the brute-force threshold.\n")

    if brute_force_users:
        print("🚨 Suspected targeted usernames:")
        for user in sorted(brute_force_users):
            print(f"  - {user} (total fails: {failed_by_user[user]})")
        print()
    else:
        print("No usernames crossed the brute-force threshold.\n")

    if suspicious_success_after_fails:
        print("⚠️ Success after multiple rapid failures (possible compromise):")
        for item in suspicious_success_after_fails:
            print(
                f"  - {item['time']} user={item['user']} ip={item['ip']} "
                f"(recent fails: {item['recent_failed_count']})"
            )
        print()
    else:
        print("No suspicious successes after clusters of failures.\n")

    print("=== Counters ===")
    if failed_by_ip:
        print("Failed logins by IP:")
        for ip, cnt in sorted(failed_by_ip.items(), key=lambda x: (-x[1], x[0])):
            print(f"  {ip}: {cnt}")
    if failed_by_user:
        print("\nFailed logins by user:")
        for user, cnt in sorted(failed_by_user.items(), key=lambda x: (-x[1], x[0])):
            print(f"  {user}: {cnt}")

def main():
    ap = argparse.ArgumentParser(description="Simple log analyzer for failed logins & brute-force patterns.")
    ap.add_argument("logfile", nargs="?", default="sample_logs.txt", help="Path to log file (default: sample_logs.txt)")
    ap.add_argument("--threshold", type=int, default=4, help="Fails required within window to flag (default: 4)")
    ap.add_argument("--window", type=int, default=120, help="Time window in seconds (default: 120)")
    args = ap.parse_args()
    analyze(args.logfile, args.threshold, args.window)

if __name__ == "__main__":
    main()
