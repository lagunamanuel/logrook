# Quick start

**Try it offline.** LogRook includes a [synthetic SSH log](../examples/auth.log).
You can explore it without an SSH server, system log permissions or an API key:

```bash
logrook --demo
logrook --demo -w 60 -e
```

The first command shows [two IPs and one successful login after five failures](screenshots/overview.png).
Only `192.0.2.42` qualifies in the second scan: its seven failures span
exactly 60 seconds. The five IPv6 failures span nearly three minutes.
[Follow the walkthrough](../examples/README.md) to trace a correlated attempt and export the evidence.

Use `logrook --help` for a summary or `man logrook` for the full manual
on systems with a manual viewer. Minimal images may omit manual pages.
For your own file, replace `--demo` with `-l PATH`.

**Upgrading from 1.4.0 or earlier?** Since 1.4.1, analysis is local by
default. Omit `--no-vt` and replace `--premium` with `--vt-premium`.

**Local analysis — no API key or external requests:**

```bash
logrook -l auth.log
```

**Inspect the source lines behind selected results:**

```bash
logrook --demo --ip 192.0.2.42 -e
```

**Save findings for a spreadsheet and a script:**

Import CSV fields as **text**. Opening a CSV directly in a spreadsheet can
cause untrusted usernames or log text to be evaluated as formulas. Use JSON
for automation. Review paths, usernames and source lines before sharing.

```bash
logrook -l auth.log -e -o results.csv -o report.json
```

**Offline forensic analysis:**

```bash
logrook -l evidence/auth.log --evidence-all -o findings.json -o findings.csv
```

Run this from a working directory containing an `evidence/` folder. Both reports
include source text and line numbers for every counted attempt from IPs that
meet the threshold. The reports are written outside the evidence folder.

**Optional VirusTotal enrichment:**

VirusTotal [adds queried IPs to its community-accessible dataset](https://docs.virustotal.com/reference/ip-info).
Keep analysis local for sensitive, confidential or personally identifying IPs.
The [public API](https://docs.virustotal.com/reference/public-vs-premium-api)
prohibits commercial products or services and business workflows that do
not contribute new files. LogRook only queries reports. Confirm your access
terms before enabling enrichment at work.

In Bash, enter the key at the hidden prompt to keep it out of shell history:

```bash
read -rsp 'VirusTotal API key: ' VT_API_KEY
printf '\n'
VT_API_KEY="$VT_API_KEY" logrook -l auth.log --vt
unset VT_API_KEY
```

The default threshold is **5 counted failed attempts per IP across the whole file**. No external requests are made unless `--vt` or `--vt-premium` is supplied, even when `VT_API_KEY` is configured. With enrichment enabled, only selected, globally routable unicast IPs are queried; usernames, timestamps and log contents are never sent to VirusTotal.

## Display modes

The screenshots illustrate the display modes using documentation IPs.
These addresses skip external lookups.
Read the [privacy and API restrictions](#quick-start) before enabling lookups.

| Mode | Command | What appears |
| --- | --- | --- |
| **Local only** — default | `logrook -l auth.log` | Context boxes only; no external requests |
| **Sequential enrichment** | `logrook -l auth.log --vt` | One context box with its VT lookup, then the next IP |
| **Local-first enrichment** | `logrook -l auth.log --vt --local-first` | All local context first, then compact IP + VT boxes |
| **Premium enrichment** | `logrook -l auth.log --vt-premium` | VT lookups without delays; combine with `--local-first` if desired |

### Local first: inspect context before enrichment

<table>
  <tr>
    <th>1 · Local context</th>
    <th>2 · VirusTotal lookups</th>
  </tr>
  <tr>
    <td valign="top" width="50%"><a href="screenshots/local-first-context.png"><img src="screenshots/local-first-context.png" alt="First phase: all selected IPs and their local authentication context, without VirusTotal rows"></a></td>
    <td valign="top" width="50%"><a href="screenshots/local-first-lookups.png"><img src="screenshots/local-first-lookups.png" alt="Second phase: compact VirusTotal boxes for the same IPs, followed by the execution summary"></a></td>
  </tr>
</table>

Click either panel to enlarge. These are consecutive excerpts from the [same execution](screenshots/local-first.png), not separate analyses.

`--local-first` changes presentation, not detection, lookup order or rate limits. Without an explicit VT mode it has no effect and does not enable external requests.

<details>
<summary>View sequential analysis and lookup results</summary>

![Sequential execution with context and VirusTotal inside each IP box](screenshots/scan.png)

</details>

### Select a threshold or activity window

```bash
# At least 10 counted failures per IP across the whole file.
logrook -l auth.log -t 10

# At least 5 counted failures per IP within an inclusive 60-second window.
logrook -l auth.log -t 5 -w 60
```

### Filter specific IPs

```bash
# Analyze one IPv6 address.
logrook -l auth.log --ip 2001:db8::7

# Analyze one IPv4 address.
logrook -l auth.log --ip 192.0.2.42

# Select multiple addresses while keeping threshold and window conditions.
logrook -l auth.log --ip 192.0.2.42 --ip 2001:db8::7 -t 5 -w 60
```

Without `--ip`, LogRook considers both address families. Repeat `--ip`
to select a subset. Results retain file order and must still meet the
threshold and window conditions.

| Addresses in a log or filter | Counted together as |
| --- | --- |
| `2001:0DB8:0:0:0:0:0:1` and `2001:db8::1` | `2001:db8::1` |
| `::ffff:192.168.1.10` and `192.168.1.10` | `192.168.1.10` |

Equivalent addresses share a count and at most one lookup per scan.
Evidence preserves the original spelling on each source line.
Use individual IPs without hostnames, CIDR prefixes, zone IDs (`%eth0`)
or bracketed ports. IPv4 octets must have no leading zeros.

### Filter accounts and review successful logins

```bash
logrook --demo -u root -u deploy -i 192.0.2.42 -e
```

Usernames are exact and case-sensitive. Repeated names form a set. Failures
must pass both the account and IP filters before counting. A summary can
combine failures from several hosts, but each login is checked only against
failures on its own host and normalized IP. A file containing only successful
logins produces no results.

Each accepted login closes a sequence, even below threshold or for an account
hidden by `-u`. Only selected accounts appear as successful logins. A match
requires at least `-t` selected failures since the previous success and within
the preceding `-w` seconds (default 300, inclusive). Time ties follow file order.
The count for other accounts can reflect a shared network address.

The **login evidence** sample contains the first five qualifying failures in
time order for each match, followed by its success. `--evidence-all` removes
the sample limit. The **local evidence** sample below is independent.

### Inspect the counted attempts

```bash
# Show up to 5 counted attempts per qualifying IP.
logrook -l auth.log -e

# Inspect a sample from the selected activity window for one IP.
logrook -l auth.log --ip 192.0.2.42 -t 5 -w 60 -e

# Show every counted attempt in that scope.
logrook -l auth.log --ip 192.0.2.42 -t 5 -w 60 --evidence-all
```

<p align="center">
  <a href="screenshots/evidence.png"><img src="screenshots/evidence.png" width="560" alt="Five of seven attempts in the selected window, with original log lines and line numbers"></a>
</p>

Run `logrook --demo -w 60 -e` to see five of the seven attempts in the
selected window. Click the image to enlarge.

`-e` / `--evidence` adds **local evidence inside each IP's context box**:
the log path, scope, number of attempts shown, and original source text
with **one-based physical line numbers**. In color-enabled terminals, the
section heading and attempt labels are cyan; log text remains unhighlighted.
Text is escaped for safe terminal display and wrapped rather than truncated.

- **Whole-file analysis:** the first five counted attempts in file order.
- **Window analysis:** the first five counted attempts in the selected,
  most active inclusive window, also in file order. “Showing X of Y”
  refers to that window; global counts remain visible above it.
- **Correlated entries:** an `Invalid user` / `Failed password` pair is
  one counted attempt with both source lines. The earlier supporting line
  may precede the selected window.
- **All attempts:** `--evidence-all` enables evidence on its own and
  takes precedence if combined with `-e` / `--evidence`.

Evidence respects `--ip`, threshold and window conditions; it does not
make additional IPs qualify or enable network requests. It works with
either VT mode. With `--local-first`, evidence appears only in the first
phase, not again in compact lookup boxes.

**Memory and output:** without either evidence option, original source
text is not collected for display. Enabling evidence retains source text
during analysis; the five-attempt sample limits what is shown, **not peak
memory usage**. `--evidence-all` can also produce very large output.

Evidence explains the count, **not whether an intrusion occurred**.
Add `-o results.csv`, `-o report.json` or both to save the IP context and
the same selected attempts as the terminal: the sample
with `-e`, or all attempts in scope with `--evidence-all`.

<details>
<summary>All command-line options</summary>

| Option | Meaning |
| --- | --- |
| `-f`, `-l`, `--log LOG` | Read a UTF-8 SSH authentication log. Choose this or `--demo` |
| `--demo` | Analyze the bundled sample offline. Incompatible with `--vt` and `--vt-premium` |
| `-t`, `--threshold N` | Positive failed-attempt threshold; default `5` |
| `-w`, `--window SECONDS` | Set both the activity window and login lookback. Default: whole file for activity, 300 seconds for logins |
| `-i`, `--ip IP` | Select an IPv4 or IPv6 address; repeat to select multiple IPs |
| `-u`, `--user USER` | Select an exact username; repeat for more accounts |
| `-V`, `--version` | Print the installed version and exit |
| `--vt` | Enable VirusTotal lookups with delays; requires `VT_API_KEY` |
| `--vt-premium` | Enable VirusTotal lookups without delays; requires `VT_API_KEY` and appropriate API quota |
| `--local-first` | Show all local context before enrichment; has no effect without a VT mode |
| `-e`, `--evidence` | Show up to 5 attempts per IP and 5 failures plus the success per correlated login |
| `--evidence-all` | Show all counted attempts in scope; enables evidence and overrides `-e`; potentially large output |
| `-o`, `--output FILE` | Export completed results and requested evidence. Repeat for multiple files. Use `.json` for JSON; other names produce CSV |
| `-h`, `--help` | Show grouped help and examples |

`--vt` and `--vt-premium` are mutually exclusive. Neither option verifies your account's subscription or increases its quota.

Run `logrook --help` for the current interactive help.

</details>

## Scope and limitations

- **Forensic scope.** LogRook supports forensic triage. It does not acquire evidence, verify source file integrity, establish chain of custody or confirm a compromise.
- **SSH authentication, IPv4 and IPv6.** Reads failed-password and invalid-user messages from a single UTF-8 file. Standard input and compressed logs are unsupported.
- **Signals, not verdicts.** Thresholds identify activity for review. Successful logins do not count toward detections; neither a threshold nor VT reputation establishes malicious intent.
- **Evidence is opt-in and included in every requested export.** Review original lines and log paths before sharing reports or screenshots. Evidence collection uses additional memory, even with the five-attempt display limit. Exporting both formats keeps both representations in memory.
- **Yearless syslog dates.** The current year is assumed. A warning covers dated failures and successful logins included in reported correlations. No year rollover or timezone is inferred.
- **Terminal width.** At least **72 columns** is recommended. Narrower terminals may wrap box borders. `NO_COLOR=1` disables colors; redirected output is static ASCII without branding or ANSI updates.

<details>
<summary>Counting, correlation and timestamps</summary>

LogRook recognizes `sshd[PID]`, `sshd-session[PID]` and `sshd-auth[PID]` when correlating SSH log entries.
Other emitters may leave entries unpaired or omit
successful logins. Entries without a usable host or timestamp cannot form
login correlations. Mixing dates with and without offsets in one host/IP
group suppresses its login matches. An empty list cannot rule out access.

**Source attribution in 1.7.1:** Earlier versions could omit accounts containing
spaces or attribute an event to an address embedded in the account text.
Recheck affected reports against the original log. Account spaces are
preserved for exact `-u` matching. The final source must parse as an IP;
conflicting complete endpoints are skipped. A malformed direct authentication
message breaks a pending invalid-user pair.

`[WARN] 3 SSH authentication records could not be parsed.` means three
physical records had unreadable account or source fields. This file-wide
count precedes filters and thresholds. It covers recognized `Invalid user`,
`Failed password for` and `Accepted METHOD for` prefixes directly after a
recognized timestamp, host and SSH process. It excludes unrelated messages,
unsupported failure methods and unrecognized prefixes. A zero count cannot
guarantee complete coverage. Skipped records do not count as attempts.
The warning goes to stderr even when no IP qualifies.

**Counting change in 1.6.4:** `-w` now uses the same `Failed password` and
`Invalid user` records as whole-file analysis. Earlier windowed scans could
also count other failures such as `Failed publickey`. Reanalyzing those logs
may produce lower totals or fewer qualifying addresses.

An `Invalid user` entry and a matching `Failed password for invalid user` entry count as one attempt when host, SSH PID, username and normalized IP match, the timestamps are at most five seconds apart, and neither connection closure nor conflicting ports prevents correlation. Unmatched entries count separately. A correlated pair uses the password-failure timestamp; distinct attempts can share a timestamp.

Timestamps may be classic syslog (`Jul 20 08:12:01`) or ISO 8601 (`2026-07-20T08:12:01`, optionally with fractional seconds, an offset or `Z`).

Window detection handles out-of-order entries and includes the boundary: five events spanning exactly 60 seconds satisfy `-t 5 -w 60`. Undated events are excluded from windows; there is no fallback to whole-file detection.

</details>
