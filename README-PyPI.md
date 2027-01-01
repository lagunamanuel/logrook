![LogRook](https://raw.githubusercontent.com/lagunamanuel/logrook/v1.7.0/docs/screenshots/banner.png)

**Investigate failed SSH logins from the terminal.** LogRook groups attempts
by IPv4 or IPv6 address, shows which accounts were targeted and lets you
trace each count back to the original log lines.

[Usage guide](https://github.com/lagunamanuel/logrook#readme) ·
[CSV and JSON formats](https://github.com/lagunamanuel/logrook#results-and-export) ·
[Benchmarks](https://github.com/lagunamanuel/logrook/tree/main/benchmarks) ·
[Security policy](https://github.com/lagunamanuel/logrook/security/policy) ·
[Releases](https://github.com/lagunamanuel/logrook/releases) ·
[Report an issue](https://github.com/lagunamanuel/logrook/issues)

## Install

LogSentry became **LogRook** in 1.6.5. Install the new package separately
and change `logsentry` to `logrook` in your scripts. The CLI options and
report formats are unchanged.

Requires Python 3.9 or newer. Install the CLI with [pipx](https://pipx.pypa.io/):

```bash
pipx install logrook
logrook --demo
```

The bundled demo runs offline and shows seven failures from one IPv4
address and five from one IPv6 address. Try `logrook --demo -w 60 -e`
to inspect the busiest qualifying minute. The demo rejects both VirusTotal modes.
Use `logrook --help` for options or `man logrook` on systems with manual pages.

To update an existing PyPI installation, run `pipx upgrade logrook`.
For a specific release, you can also download its wheel from
[GitHub Releases](https://github.com/lagunamanuel/logrook/releases).

## Review a successful login after failures

```bash
logrook --demo -u root -e
```

Five failures from the same IP on `lab` precede the accepted login on
line 11. Check whether the account owner expected the login. Each match
has its own evidence, separate from the busiest activity window.
Repeat `-u` for more accounts or omit it to review all users.

## Analyze a log locally

```bash
# Find IPs with at least five failed attempts across the file.
logrook -l auth.log

# Inspect up to five attempts from the busiest qualifying 60-second window.
logrook -l auth.log -t 5 -w 60 -e

# Save the same evidence in both formats from one scan.
logrook -l auth.log -t 5 -w 60 -e -o attempts.csv -o report.json
```

**Reading the evidence:** run `logrook --demo -w 60 -e` to inspect five
of seven attempts in the selected window, with source line numbers.

![LogRook terminal showing five of seven attempts in a 60-second window](https://raw.githubusercontent.com/lagunamanuel/logrook/v1.7.0/docs/screenshots/evidence.png)

Use `--ip` repeatedly to select specific addresses. Use `--evidence-all`
to include every counted attempt in the selected scope. Matching
`Invalid user` and `Failed password` entries count once and retain both
source lines.

## Privacy and interpretation

- **Local by default.** No API key or network connection is required for analysis.
  `--vt` or `--vt-premium` enables VirusTotal lookups with `VT_API_KEY`.
  LogRook sends eligible public IPs, keeping usernames and log lines local.
  VirusTotal [adds queried indicators to its community dataset](https://docs.virustotal.com/reference/ip-info).
  Keep sensitive IPs local. The [public API](https://docs.virustotal.com/reference/public-vs-premium-api)
  prohibits use in commercial products or services and in business workflows
  that do not contribute new files. LogRook only queries reports.
  Keep keys out of shell history and shared files.
- **Review exports before sharing.** Evidence includes the log path and
  original text. Collecting evidence uses extra memory, even with `-e`.
  Import CSV columns as text to prevent spreadsheet formula evaluation.
- **Choose a trusted, writable directory.** Reports are replaced atomically
  per file. On POSIX, new and replaced reports have mode `0600`; previous
  sharing permissions are lost. Symlinks, special files and files with
  multiple hard links are rejected.
- **Check parsing warnings.** Review the original log if recognized SSH
  records could not be parsed. The warning count precedes filters.
- **Check the dates.** For syslog timestamps without a year, LogRook
  assumes the current year and warns you. It does not infer year rollover.
- Counts and reputation help prioritize investigation. Neither confirms a compromise.

[Source code](https://github.com/lagunamanuel/logrook) ·
[GPL-3.0-only](https://github.com/lagunamanuel/logrook/blob/main/LICENSE)
