# firewall-auth-log-investigation
COMP H2702 Scripting for Cybersecurity: firewall and authentication log analysis (Scenario A)

# What it does

Reads `firewall.log` and `authentication.log`, skips malformed lines without stopping, and produces a summary of:

- Firewall events: valid count, ALLOWED/BLOCKED totals, unique source IPs, top blocked sources and targeted ports
- Authentication events: login success and failure counts, account lockouts, top failed-login sources and targeted usernames
- A check of each IP in `suspicious_ips.txt` against the firewall and authentication data

# Files

- `log_analyser.py`: the program
- `firewall.log`, `authentication.log`: input logs (synthetic teaching data)
- `suspicious_ips.txt`: list of IPs to check
- `README.txt`: original dataset description from the module
- `.gitignore`: excludes IDE settings and generated output

# Requirements

Python 3. No third-party packages are needed.

# How to run

From the folder containing the files above:

```bash
python log_analyser.py
```

On Windows, if `python` is not recognised, use `py log_analyser.py`.

# Output

Printed to the console and saved to the `output` folder, which the script creates:

- `summary.txt`: readable report
- `suspicious_ips.csv`: blocked and failed-login counts per suspicious IP
- `summary.json`: all results in structured form

# Error handling

- Malformed lines are skipped and listed in the report, with their line number and reason
- A missing log file stops the program with a clear message
- A missing `suspicious_ips.txt` produces a warning and skips the IP check

# Limitations

The logs are synthetic. A high count or a suspicious-IP match is evidence for further investigation, not proof of an attack.
