<h1 align="center"><img src="docs/screenshots/banner.png" width="700" alt="LogRook"></h1>

<p align="center">
  <a href="https://github.com/lagunamanuel/logrook/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lagunamanuel/logrook/ci.yml?style=flat-square&amp;label=CI&amp;labelColor=24292f" alt="CI"></a>
  <a href="https://pypi.org/project/logrook/"><img src="https://img.shields.io/pypi/v/logrook?style=flat-square&amp;label=PyPI&amp;labelColor=24292f&amp;color=0e7490&amp;cacheSeconds=3600" alt="Latest LogRook version on PyPI"></a>
  <a href="#installation"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpypi.org%2Fpypi%2Flogrook%2Fjson&amp;query=%24.info.requires_python&amp;style=flat-square&amp;label=Python&amp;labelColor=24292f&amp;color=0e7490" alt="Python version required by the latest PyPI release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-0e7490?style=flat-square&amp;labelColor=24292f" alt="GPLv3 license"></a>
</p>

<p align="center">
  <strong>LogRook · SSH log analyzer for Linux</strong><br>
  Trace failed logins to the original lines in <code>auth.log</code> and check which accounts signed in afterwards.
</p>

## Quick start

Install with [pipx](https://pipx.pypa.io/) and Python 3.9+, then try the bundled SSH log:

```bash
pipx install logrook
logrook --demo -u root
```

The demo runs **offline** without an SSH server, system permissions or an API key.
On the host `lab`, five failed attempts for `root` precede a successful login:

<p align="center">
  <a href="docs/screenshots/login.png"><img src="docs/screenshots/login.png" width="650" alt="Five failed root logins from 192.0.2.42 within 300 seconds before a successful password login at 08:00:36"></a>
</p>

Add `-e` to see the five failures and the accepted login on line 11.
Check with the account owner before drawing conclusions. A shared IP can
represent multiple people, and authentication alone does not establish
what happened during a session.

[Walk through the demo](examples/README.md) · [CLI reference](docs/usage.md) ·
[CSV and JSON](docs/reports.md) · [Installation](#installation)

## Investigate a log

Start with a collected UTF-8 file. LogRook groups failures by normalized
IPv4 or IPv6 address and shows the accounts targeted, counts and timestamps.
The default threshold is **five failures per IP** across the file.

```bash
logrook -f auth.log
```

### Narrow the search

```bash
# Inspect two accounts from one address.
logrook -f auth.log -i 192.0.2.42 -u root -u deploy

# Find at least five failures within any 60-second interval.
logrook -f auth.log -t 5 -w 60 -e
```

Repeat `-i` or `-u` to select more IPs or accounts. When both filters
are present, a failure must match an IP **and** a username. Filters
apply before the threshold. `-l` and `--log` also accept the input file.

### Check a successful login

Each `Accepted` event is checked against failures on the **same host and IP**
in the preceding 300 seconds, or the duration set by `-w`. A successful
login resets that sequence even when `-u` hides the account.
The report distinguishes failures for the accepted account from those
for other accounts. Omit `-u` to investigate activity across accounts.

### Inspect the counted attempts

**Two log lines can describe one attempt.** Run:

```bash
logrook --demo -i 2001:db8::7 -e
```

Lines 2 and 3 record `Invalid user` and `Failed password` for the same
attempt. Both lines are preserved, and the count increases by one.

- `-e` shows up to five attempts per IP from the file or its busiest window.
- Each correlated login has its own sample of up to five prior failures
  plus the line recording the successful authentication.
- `--evidence-all` includes every attempt in each scope and can produce
  large reports. Even sample mode uses additional memory.

<p align="center">
  <a href="docs/screenshots/evidence.png"><img src="docs/screenshots/evidence.png" width="560" alt="Local evidence excerpt showing five of seven attempts for the IPv4 address in a 60-second window"></a>
</p>

*Local evidence from `examples/auth.log`. Run `logrook --demo -w 60 -e`
to compare the busiest window with the failures preceding the login.*

## Results and export

```bash
logrook -f auth.log -e -o report.json -o attempts.csv
```

Both reports come from the same scan. Use fresh paths in a trusted directory.

| Format | How to read it |
| --- | --- |
| JSON | One result per completed IP. `correlations` lists successful logins and their own evidence. |
| CSV | One row per IP, or per selected attempt with evidence. When present, the `correlations` column holds a JSON array once per matching IP. |

Import CSV fields as **text** to avoid spreadsheet formula evaluation.
Evidence includes original log text and paths. Review reports before sharing.

[Report fields, examples, interruptions and exit codes](docs/reports.md)

## Display modes

Analysis stays local unless you explicitly enable VirusTotal. To review
local results before optional lookups, configure `VT_API_KEY` securely and run:

```bash
logrook -f auth.log --vt --local-first
```

Only eligible public IPs are sent. VirusTotal adds queried indicators to
its community dataset. Keep sensitive addresses local. A zero detection
count does not establish that an address is safe.

[Display examples, privacy and API restrictions](docs/usage.md#display-modes)

## Installation

Use `pipx upgrade logrook` to update an existing pipx installation.
**Moving from LogSentry?** Install `logrook` separately and update your scripts.

[PyPI, Debian package, wheel and source instructions](docs/installation.md) ·
[Releases](https://github.com/lagunamanuel/logrook/releases)

## Scope and limitations

- One UTF-8 file per scan. Standard input, compressed files and live monitoring are unsupported.
- Counts cover `Failed password` and `Invalid user`. Missing or unrecognized
  host and time information can prevent correlation.
- Classic syslog dates use the current year. Check year boundaries and clock
  differences before interpreting a sequence.
- If LogRook warns about unparsed SSH records, review the original log.
  The count covers recognized messages before filters. See [diagnostic limits](docs/usage.md#scope-and-limitations).
- LogRook supports triage. It cannot verify the integrity of the input or confirm a compromise.

[Counting rules, timestamps and limitations](docs/usage.md#scope-and-limitations)

## Performance and benchmarks

**One million synthetic lines · 100,000 failed attempts · 8 IPs**

| Offline scan | Median time | Median peak memory |
|---|---:|---:|
| Failures only | 3.90 s | 70.4 MiB |
| With 20,000 successful logins after failures | 4.89 s | 82.0 MiB |

Three measured runs per workload on an Intel Core i5-12500H, Linux,
Python 3.15.3. Terminal output discarded; evidence, exports and VirusTotal
disabled. [Reproduce the comparison and inspect raw results](benchmarks/README.md).

## Development

[Development setup, tests and packaging](docs/development.md) ·
[Report a bug](https://github.com/lagunamanuel/logrook/issues)

Please include `logrook -V`, your command and a minimal synthetic example
with expected and actual counts. Keep real logs private.

## Security

[Report a security issue privately](https://github.com/lagunamanuel/logrook/security/advisories/new).
Use synthetic examples and keep API keys, authentication logs and unredacted
reports out of public issues. See the [security policy](SECURITY.md) for
supported versions and coordinated disclosure.

## License

[GNU General Public License v3.0](LICENSE).
