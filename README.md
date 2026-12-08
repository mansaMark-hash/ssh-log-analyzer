# SSH Log Analyzer

A dependency-free Python CLI that summarizes failed OpenSSH logins by source IP and username, then flags bursts of failures. It reads a local plain-text log.

## Run the demo

Requires Python 3.11 or later. On Windows, run this from the project directory.

```powershell
py ssh_log_analyzer.py examples/auth.log
```

On Linux or macOS, use `python3` in place of `py`. The synthetic demo contains six failures and generates one alert for `192.0.2.10`.

## Analyze an exported log

```powershell
py ssh_log_analyzer.py path/to/auth.log --threshold 5 --window 10
py ssh_log_analyzer.py path/to/auth.log --year 2026 --json
```

- `--threshold` sets the minimum number of failures from one IP, defaulting to 5.
- `--window` sets the rolling interval in minutes, defaulting to 10. Failures exactly one interval apart count together.
- `--json` emits the same counts and alerts as JSON.
- `--year` is required for traditional syslog timestamps such as `Dec  8 09:00:00`. Analyze yearless logs spanning multiple years one year at a time. Timestamps without a timezone are interpreted as UTC.

The analyzer matches OpenSSH `Failed … for … from … port …` records from `sshd`, `sshd-session`, and `sshd-auth`. It supports IPv4 and IPv6 and sorts timestamps before evaluating each IP. Each alert shows the busiest qualifying interval for that IP. An alert indicates repeated failures and can also result from a legitimate user mistyping credentials. Matching records with invalid timestamps or IPs are counted as skipped.
