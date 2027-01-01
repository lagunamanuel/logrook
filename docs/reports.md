# Results and export

**One scan, multiple files.** Repeat `-o` in either order. LogRook
analyzes the log once and reuses the same completed results and VirusTotal
lookups for every destination.

```bash
# Save structured results and a CSV from the same activity window.
logrook --demo -w 60 -e -o attempts.csv -o report.json
```

<p align="center">
  <a href="screenshots/dual-export.png"><img src="screenshots/dual-export.png" width="700" alt="One scan saves attempts.csv and report.json and displays the size of each file"></a>
</p>

```bash
# Export one summary row per completed IP.
logrook -l auth.log --vt --local-first -o results.csv

# Export up to 5 evidence attempts per completed IP, with their context.
logrook -l auth.log -e -o evidence.csv

# Export every attempt in the selected window for one IP.
logrook -l auth.log --ip 192.0.2.42 -t 5 -w 60 --evidence-all -o evidence-all.csv
```

Filenames ending in `.json` (case-insensitive) produce UTF-8 JSON.
All other names, including those without an extension, produce CSV.
**If a script previously wrote CSV to a `.json` filename, rename its destination.**
Each destination must be distinct from the input log and other outputs.
LogRook checks for duplicate paths and links before analysis.

| Format | Without evidence | With `-e` or `--evidence-all` |
| --- | --- | --- |
| JSON | One object per completed IP | Attempts and source lines nested under each IP |
| CSV | One row per completed IP | One row per selected attempt with repeated IP context |

## Successful logins after failures

Every JSON result has a `correlations` array in success line order, empty
when no match was found. Each element contains:

| Field | Meaning |
| --- | --- |
| `success` | `host`, `username`, `method` and ISO 8601 `timestamp` for the accepted login |
| `window_seconds` | Inclusive lookback ending at the login, independent of the busiest window |
| `total_failures` | Count since the last success within that lookback |
| `same_user_count`, `other_user_count` | Breakdown by whether the account matched the successful login |
| `evidence` | `null` unless requested; otherwise `log_path`, `shown_failures`, `failures` and `success_sources` |

Each sampled failure has a `number`, `username`, `method` (possibly `null`),
`timestamp` and `sources`. Both source arrays contain `line_number` and
original `text`. With `-e`, the first five failures per login are selected
chronologically. The success is always included when evidence is enabled.

**CSV:** if any IP has matches, a final `correlations` column holds this
JSON array in the first row for each matching IP. Other cells in that
column are empty. Parse CSV first, then decode nonempty arrays. For large
evidence sets prefer JSON: a single CSV cell may exceed reader size limits.

<details>
<summary>JSON schema v1 and example report</summary>

For example, `logrook -l auth.log -t 1 -e -o report.json` on a file
containing the single line below produces this report:

```json
{
  "schema_version": 1,
  "analysis": {
    "threshold": 1,
    "window_seconds": null,
    "correlation_window_seconds": 300,
    "user_filter": null,
    "ip_filter": null,
    "assumed_year": null,
    "unparsed_auth_records": 0,
    "virustotal_enabled": false,
    "evidence_mode": "sample",
    "interrupted": false
  },
  "results": [
    {
      "ip": "2001:db8::1",
      "total_attempts": 1,
      "users": {"root": 1},
      "first_seen": "2026-07-20T08:00:00",
      "last_seen": "2026-07-20T08:00:00",
      "window": null,
      "correlations": [],
      "virustotal": {"status": "disabled", "malicious_engines": null},
      "evidence": {
        "log_path": "auth.log",
        "scope": "whole_file",
        "total_attempts": 1,
        "shown_attempts": 1,
        "attempts": [
          {
            "number": 1,
            "username": "root",
            "timestamp": "2026-07-20T08:00:00",
            "sources": [
              {
                "line_number": 1,
                "text": "2026-07-20T08:00:00 srv sshd[1]: Failed password for root from 2001:DB8::1 port 42 ssh2"
              }
            ]
          }
        ]
      }
    }
  ]
}
```

- `schema_version` identifies the report format independently of the CLI version.
- `analysis.user_filter` lists sorted exact usernames or `null` for all accounts.
  `correlation_window_seconds` defaults to 300 even when `window_seconds` is `null`.
- `analysis.ip_filter` is a sorted list of normalized addresses or `null` for all IPs.
  `assumed_year` records the year used for yearless timestamps, if applicable.
- `unparsed_auth_records` counts recognized SSH records with unreadable
  account or source fields across the file before filtering. Added in 1.7.1;
  older schema v1 reports may omit it. CSV columns are unchanged.
  Excel cells can hold at most 32,767 characters. Large `correlations`
  arrays may exceed this, especially with `--evidence-all`. Use JSON to
  retain full evidence when importing large reports.
  `evidence_mode` is `disabled`, `sample` or `all`.
- `results` follows file order. Dates use ISO 8601 or `null` when unavailable.
  With `-w`, `window` contains `start`, `end`, `attempts` and `users`.
- `evidence` is `null` unless requested. Its scope is `whole_file` or
  `selected_window`. A correlated attempt has two entries in `sources`.
- `virustotal.status` is `disabled`, `non_public`, `success` or `error`.
  Only `success` carries a numeric `malicious_engines` count, including zero.

</details>

### Reading the results

| Evidence options | CSV layout |
| --- | --- |
| Neither | 10 or 11 columns; one summary row per completed IP |
| `-e` / `--evidence` | 19 or 20 columns; one row per sampled attempt, up to 5 per completed IP |
| `--evidence-all` | 19 or 20 columns; one row per counted attempt in the selected scope for each completed IP |

Filters and windows apply equally to terminal output and export.
A correlated attempt remains **one CSV row**, even when supported by two
source lines. With `--local-first`, evidence is not exported twice.

| VirusTotal result | Interpretation |
| --- | --- |
| Positive count | Number of engines flagging the IP as malicious; reputation context, not proof of compromise |
| `0` | A valid count of zero; **not a guarantee that the IP is safe** |
| `N/A` | Lookup disabled, IP ineligible, or valid data unavailable |

**Privacy and quotas.** Both VT modes send selected public IPs to VirusTotal.
See the [privacy and access requirements](usage.md#quick-start) before enabling them.
The 15-second delay in `--vt` does not track daily quotas or usage by other
clients. `--vt-premium` skips delays without changing your account limits.
Redirects are rejected. Failed lookups produce `N/A`.

**Cancellation.** Press Ctrl+C during result processing to save completed IPs
to every requested destination and exit with status `130`. JSON records
`analysis.interrupted: true`. Pending or interrupted lookups are excluded
even if local context was displayed. Completed unsuccessful lookups remain
in the report (`N/A` in CSV, `error` in JSON). A second interrupt during
saving is not intercepted.

**File handling.** With no completed results, files remain untouched.
Each report is written to a temporary file in the destination directory,
then published by atomic replacement. A write failure or interruption before
replacement leaves the previous report intact. This applies per file and
does not guarantee durability after power loss. On a file I/O error,
LogRook reports the affected path and tries the remaining destinations.

Use a trusted, writable directory. Existing destinations must be regular
files with a single hard link. Symbolic links and special files are rejected.
On POSIX systems, new and replaced reports belong to the writing user
with mode `0600`. Previous sharing permissions are not preserved.

<details>
<summary>CSV fields and import notes</summary>

**Summary export — without evidence options**

One row is written per completed IP. The original columns, in order:

```text
ip,malicious_engines,total_attempts,users,first_seen,last_seen,window_start,window_end,window_attempts,window_users
```

| Fields | Contents |
| --- | --- |
| `ip`, `malicious_engines` | Normalized IPv4 or IPv6 address and the VT count or `N/A` |
| `total_attempts`, `users` | Whole-file counts, even when detection uses a window |
| `first_seen`, `last_seen` | Earliest and latest dated counted attempts, in ISO 8601 |
| `window_start`, `window_end`, `window_attempts`, `window_users` | Most active inclusive interval; ties choose the earliest. Empty without `--window` |

**Evidence export — with `-e` or `--evidence-all`**

Each selected attempt gets one row. The same ten columns come first,
followed by these nine columns, in order:

```text
evidence_log,evidence_scope,evidence_total_attempts,evidence_shown_attempts,attempt_number,attempt_username,attempt_timestamp,source_line_numbers,source_text
```

| Additional fields | Contents |
| --- | --- |
| `evidence_log` | Input log path as supplied |
| `evidence_scope` | `whole_file` or `selected_window` |
| `evidence_total_attempts` | Total counted attempts in that scope for the IP, not just the sample |
| `evidence_shown_attempts` | Number of attempts selected for display and export for the IP |
| `attempt_number` | One-based position in the selected attempts, restarting for each IP |
| `attempt_username`, `attempt_timestamp` | Attempt username and ISO 8601 timestamp; timestamp empty when unavailable |
| `source_line_numbers` | One-based physical line numbers, separated by `;` for correlated entries |
| `source_text` | Original source texts in the same order, joined by a newline within one quoted CSV cell |

**IP summaries and evidence counts repeat on each attempt row; do not sum
these columns across rows.** For example, an IP with 286 global attempts
and 32 in its selected window produces five rows with `-e`, not 32 or 286.
Those rows repeat `total_attempts=286`, `window_attempts=32`,
`evidence_total_attempts=32` and `evidence_shown_attempts=5`.
With `--evidence-all`, the same window produces 32 attempt rows.

The export uses the already-selected attempts in file order. A correlated
attempt retains both source lines even if the earlier supporting line
precedes the selected window.

**Import notes**

`users` and `window_users` are JSON objects inside properly quoted CSV
fields. Evidence text is original, not terminal-escaped, wrapped or
decorated with UI colors. Commas, quotes and multiline cells are quoted
as needed; use a CSV parser rather than splitting on commas or counting
physical file lines. When importing into a spreadsheet, treat IP addresses
and untrusted log-derived fields as text, not formulas.

**Compatibility:** read column names from the header. Reports without
login matches retain the original 10 or 19 columns.

Undated attempts contribute to global totals, not dates or windows. Mixed timezone-aware and naive timestamps leave global first/last fields empty and produce a warning; window mode rejects that mixture for an IP.

</details>

<details>
<summary>Exit codes</summary>

| Code | Meaning |
| --- | --- |
| `0` | Processing completed; individual VT failures may still appear as `N/A` |
| `1` | Log reading failed or at least one requested export failed during normal processing |
| `2` | Invalid arguments or configuration |
| `130` | Cancelled with Ctrl+C |

</details>
