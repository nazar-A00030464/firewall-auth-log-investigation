# COMP H2702 - Scenario A: Security Log Investigation
# Parses firewall.log and authentication.log, summarises the activity,
# checks results against suspicious_ips.txt, and saves TXT, CSV and JSON reports.
# Run from the folder that contains the log files. Uses only the standard library.

import csv
import json
import os
from collections import Counter
from datetime import datetime

FIREWALL_LOG = "firewall.log"
AUTH_LOG = "authentication.log"
SUSPICIOUS_FILE = "suspicious_ips.txt"
OUTPUT_DIR = "output"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
FIREWALL_ACTIONS = ["ALLOWED", "BLOCKED"]
AUTH_EVENTS = ["LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT", "ACCOUNT_LOCKED"]


def parse_key_values(fields):
    # Turns ["src=1.2.3.4", "port=22"] into {"src": "1.2.3.4", "port": "22"}
    pairs = {}
    for field in fields:
        if "=" not in field:
            raise ValueError("expected key=value, got " + field)
        key, value = field.split("=", 1)
        pairs[key] = value
    return pairs


def parse_firewall_line(line):
    # Example: 2026-10-12 08:00:00 BLOCKED src=1.2.3.4 dst=10.0.0.12 proto=TCP port=22 bytes=0
    parts = line.split()
    if len(parts) != 8:
        raise ValueError("wrong number of fields")
    timestamp = datetime.strptime(parts[0] + " " + parts[1], TIME_FORMAT)
    action = parts[2]
    if action not in FIREWALL_ACTIONS:
        raise ValueError("unknown action " + action)
    fields = parse_key_values(parts[3:])
    return {
        "time": timestamp,
        "action": action,
        "src": fields["src"],
        "dst": fields["dst"],
        "port": fields["port"],
    }


def parse_auth_line(line):
    # Example: 2026-10-12 08:10:37 LOGIN_SUCCESS user=carol src=1.2.3.4 host=vpn01 method=ssh_key
    parts = line.split()
    if len(parts) != 7:
        raise ValueError("wrong number of fields")
    timestamp = datetime.strptime(parts[0] + " " + parts[1], TIME_FORMAT)
    event = parts[2]
    if event not in AUTH_EVENTS:
        raise ValueError("unknown event " + event)
    fields = parse_key_values(parts[3:])
    return {
        "time": timestamp,
        "event": event,
        "user": fields["user"],
        "src": fields["src"],
        "host": fields["host"],
    }


def load_log(path, parser):
    # Reads a log line by line. Returns (valid records, rejected lines).
    records = []
    rejected = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line_number, raw in enumerate(handle, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    records.append(parser(line))
                except (ValueError, KeyError) as error:
                    rejected.append((line_number, line, str(error)))
    except FileNotFoundError:
        raise SystemExit("Error: " + path + " not found. Run the script from the project folder.")
    return records, rejected


def load_suspicious_ips(path):
    # Reads one IP per line. Returns an empty set if the file is missing.
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return set(line.strip() for line in handle if line.strip())
    except FileNotFoundError:
        print("Warning: " + path + " not found. Skipping the suspicious-IP check.")
        return set()


def analyse_firewall(records):
    actions = Counter(r["action"] for r in records)
    blocked = [r for r in records if r["action"] == "BLOCKED"]
    return {
        "valid_events": len(records),
        "allowed": actions["ALLOWED"],
        "blocked": actions["BLOCKED"],
        "unique_sources": len(set(r["src"] for r in records)),
        "top_blocked_sources": Counter(r["src"] for r in blocked).most_common(5),
        "top_blocked_ports": Counter(r["port"] for r in blocked).most_common(5),
    }


def analyse_auth(records):
    events = Counter(r["event"] for r in records)
    failed = [r for r in records if r["event"] == "LOGIN_FAILED"]
    locked = [r for r in records if r["event"] == "ACCOUNT_LOCKED"]
    return {
        "valid_events": len(records),
        "login_success": events["LOGIN_SUCCESS"],
        "login_failed": events["LOGIN_FAILED"],
        "account_locked_events": events["ACCOUNT_LOCKED"],
        "locked_accounts": sorted(set(r["user"] for r in locked)),
        "top_failed_sources": Counter(r["src"] for r in failed).most_common(5),
        "top_failed_usernames": Counter(r["user"] for r in failed).most_common(5),
    }


def correlate(firewall_records, auth_records, suspicious_ips):
    # For each suspicious IP, count its blocked firewall events and failed logins
    rows = []
    for ip in sorted(suspicious_ips):
        blocked = sum(1 for r in firewall_records if r["src"] == ip and r["action"] == "BLOCKED")
        failed = sum(1 for r in auth_records if r["src"] == ip and r["event"] == "LOGIN_FAILED")
        rows.append({"ip": ip, "blocked_events": blocked, "failed_logins": failed})
    return rows


def build_report_text(fw, auth, rejected_fw, rejected_auth, correlation):
    lines = []
    lines.append("SECURITY LOG INVESTIGATION SUMMARY")
    lines.append("=" * 40)
    lines.append("")
    lines.append("FIREWALL")
    lines.append("  Valid events: " + str(fw["valid_events"]))
    lines.append("  ALLOWED: " + str(fw["allowed"]) + "   BLOCKED: " + str(fw["blocked"]))
    lines.append("  Unique source IPs: " + str(fw["unique_sources"]))
    lines.append("  Top blocked source IPs:")
    for ip, count in fw["top_blocked_sources"]:
        lines.append("    " + ip + ": " + str(count))
    lines.append("  Most targeted ports (blocked):")
    for port, count in fw["top_blocked_ports"]:
        lines.append("    port " + port + ": " + str(count))
    lines.append("")
    lines.append("AUTHENTICATION")
    lines.append("  Valid events: " + str(auth["valid_events"]))
    lines.append("  LOGIN_SUCCESS: " + str(auth["login_success"]) + "   LOGIN_FAILED: " + str(auth["login_failed"]))
    lines.append("  ACCOUNT_LOCKED events: " + str(auth["account_locked_events"]))
    lines.append("  Locked accounts: " + (", ".join(auth["locked_accounts"]) or "none"))
    lines.append("  Top failed-login source IPs:")
    for ip, count in auth["top_failed_sources"]:
        lines.append("    " + ip + ": " + str(count))
    lines.append("  Most targeted usernames (failed logins):")
    for user, count in auth["top_failed_usernames"]:
        lines.append("    " + user + ": " + str(count))
    lines.append("")
    lines.append("SUSPICIOUS IP CHECK (suspicious_ips.txt)")
    for row in correlation:
        lines.append("  " + row["ip"] + ": blocked=" + str(row["blocked_events"]) + ", failed_logins=" + str(row["failed_logins"]))
    lines.append("")
    lines.append("REJECTED (MALFORMED) LINES")
    lines.append("  firewall.log: " + str(len(rejected_fw)))
    for number, line, reason in rejected_fw:
        lines.append("    line " + str(number) + ": " + reason + " | " + line)
    lines.append("  authentication.log: " + str(len(rejected_auth)))
    for number, line, reason in rejected_auth:
        lines.append("    line " + str(number) + ": " + reason + " | " + line)
    return "\n".join(lines)


def write_outputs(report_text, fw, auth, rejected_fw, rejected_auth, correlation):
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    with open(os.path.join(OUTPUT_DIR, "summary.txt"), "w", encoding="utf-8") as handle:
        handle.write(report_text + "\n")

    with open(os.path.join(OUTPUT_DIR, "suspicious_ips.csv"), "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["ip", "blocked_events", "failed_logins"])
        writer.writeheader()
        writer.writerows(correlation)

    data = {
        "firewall": fw,
        "authentication": auth,
        "rejected_lines": {
            "firewall": len(rejected_fw),
            "authentication": len(rejected_auth),
        },
        "suspicious_ip_check": correlation,
    }
    with open(os.path.join(OUTPUT_DIR, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def main():
    fw_records, rejected_fw = load_log(FIREWALL_LOG, parse_firewall_line)
    auth_records, rejected_auth = load_log(AUTH_LOG, parse_auth_line)
    suspicious = load_suspicious_ips(SUSPICIOUS_FILE)

    fw = analyse_firewall(fw_records)
    auth = analyse_auth(auth_records)
    correlation = correlate(fw_records, auth_records, suspicious)

    report_text = build_report_text(fw, auth, rejected_fw, rejected_auth, correlation)
    print(report_text)
    write_outputs(report_text, fw, auth, rejected_fw, rejected_auth, correlation)
    print("\nReports saved to the '" + OUTPUT_DIR + "' folder.")


if __name__ == "__main__":
    main()
