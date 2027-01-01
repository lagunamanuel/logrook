# Offline CLI benchmarks

## SSH attribution and login correlation · 2027-01-01

Run the same script from this revision in both source trees:

```bash
python benchmarks/benchmark.py ./lr171run --compare-logins --sizes 10000 100000 1000000 --runs 3
```

Median wall time / peak RSS (seconds / MiB), one warm-up and three measured
CLI processes per cell. Both trees ran sequentially on the same i5-12500H,
Linux, Python 3.15.3, with matching input hashes across versions.

| Lines | Workload | 1.7.0 (`71753eb`) | 1.7.1 candidate (`10f77eb`) |
|---:|---|---:|---:|
| 10,000 | Basic | 0.164 / 32.6 | 0.156 / 32.9 |
| 10,000 | Logins | 0.177 / 32.8 | 0.182 / 32.6 |
| 100,000 | Basic | 0.504 / 36.2 | 0.500 / 36.0 |
| 100,000 | Logins | 0.616 / 37.4 | 0.589 / 37.4 |
| 1,000,000 | Basic | 4.071 / 70.2 | 3.900 / 70.4 |
| 1,000,000 | Logins | 5.064 / 81.7 | 4.892 / 82.0 |

Both use eight IPs and one paired failure per ten lines. **Logins** replaces
one background line after every fifth failure per IP with an accepted
public-key login to a different account. At one million lines the candidate
produced 100,000 failures and 20,000 matches. This includes rendering to a
discarded stream; evidence, exports and network calls are disabled.
The workloads differ in bytes and output volume. These timings describe
the whole command, not the isolated cost of sorting or a guaranteed speedup.

![Candidate scan medians](results/attribution-171/results.svg)

[Baseline runs](results/baseline-170.csv) · [Candidate runs](results/attribution-171/runs.csv) ·
[Summary](results/attribution-171/summary.csv) · [Environment](results/attribution-171/environment.json)

## Running the benchmark

Run on Linux from a Git checkout with the same Python environment used for
LogRook. The benchmark uses only the standard library. Choose a **new**
output directory on a local disk with at least 2 GiB free.

```bash
python benchmarks/benchmark.py ~/logrook-run --full-matrix
```

The full matrix measures 60 combinations (300 measured processes
and 60 warm-ups). Omit `--full-matrix` to limit the two largest inputs to
`basic`, `filter` and `sample`. For a quick smoke test:

```bash
python benchmarks/benchmark.py ~/logrook-small --sizes 1000 10000 --runs 2
python benchmarks/benchmark.py ~/logrook-scaling --basic-only
```

## What is measured

Each combination starts with one discarded warm-up and five measured runs
in fresh processes. Measurements include interpreter startup, parsing, CLI
formatting and any requested writes. Standard output goes to `/dev/null`;
stderr remains visible. VirusTotal is disabled and the key is removed from
the child environment. Runs are sequential, in a fixed order, with warm
filesystem caches. Avoid overlapping workloads for comparisons.

`os.wait4` reports child CPU seconds (user and system) and peak resident
memory (Linux KiB converted to MiB). CPU percent is 100 × CPU seconds /
elapsed seconds, relative to one core. Throughput divides input lines or
decimal MB by elapsed wall time; it measures the whole command, not disk
bandwidth. Input generation, hashing and cleanup are outside the timer.
Each child has limits of 1,536 MiB of virtual address space, 120 seconds
of CPU time (125 hard), and 512 MiB per output file. A failed command
stops the run. A forced termination can leave temporary files behind.

## Input and modes

Synthetic sizes: 1k, 10k, 50k, 100k, 500k and 1M physical lines. Each
ten-line block contains one `sshd-session` invalid-user pair and eight
unrelated records. Thus 1M lines represent **100k counted attempts**.
Timestamps advance one second every 100 attempts. Most runs use eight
IPv4 addresses, seven usernames and the default threshold of five.

| Mode | Workload |
| --- | --- |
| `basic` | Local analysis |
| `window` | `-w 300` |
| `filter` | `--ip 192.0.2.1` |
| `sample` | `-e` |
| `all` | `--evidence-all` |
| `csv`, `json`, `both` | Summary exports, individually or together |
| `full` | `-w 300 --evidence-all` with CSV and JSON; only the selected window is exported |
| `many_ips` | Basic analysis on a separate IPv4/IPv6 input with `min(lines / 50, 2000)` addresses |

`many_ips` changes address family and rendered output volume as well as
cardinality. Do not attribute timing differences solely to the IP count.

## Public sample

Optionally supply the unmodified [Loghub OpenSSH sample](https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log)
from [Loghub](https://github.com/logpai/loghub). The runner checks its
SHA-256 and copies it into temporary storage. It never downloads data.
This profile omits the synthetic address filter and `many_ips`.

```bash
python benchmarks/benchmark.py ~/logrook-loghub --loghub /path/to/OpenSSH_2k.log
```

## Results

- `environment.json`: command, Git commit, CPU, RAM, platform and Python.
- `runs.csv`: each measured run with input SHA-256, size and output bytes.
- `summary.csv`: minimum, median and maximum by size and mode.
- `results.svg`: median wall time, peak RSS and CPU. Each size has its own scale.

Reports and logs are temporary. Keep the four result files together.
To regenerate a chart from the completed combinations in a partial run,
use `python benchmarks/chart.py ~/logrook-run`.
Compare clean checkouts on the same host with matching input hashes,
Python versions and options. These results describe specific workloads;
they do not measure detection accuracy or establish general resource bounds.

## Reference results

Measured on Fedora Linux 45, Intel Core i5-12500H, 15.26 GiB usable RAM,
Python 3.15.3. The CLI came from [06440a6](https://github.com/lagunamanuel/logrook/commit/06440a6dda5eb56d0b2df80efc0bc2134cfdb72f).
Use the benchmark scripts from this release with that CLI to reproduce the workload.
The [scaling series](results/basic.csv) was run separately with `--basic-only`
without other tests running. Its medians differ slightly from the full matrix.

![Local analysis by input size](results/scaling.svg)

### One million synthetic lines

![Peak resident memory by CLI mode](results/memory.svg)

Sampling five attempts per IP limits the displayed evidence. The parser
still retains source lines while selecting attempts, so the sample run
used 127.84 MiB compared with 66.18 MiB for basic analysis.

![Elapsed time by CLI mode](results/time.svg)

`full` selects a 300-second window. It processes fewer evidence records
for display and export than `all`, which displays evidence for the entire file.
Summary exports cover just eight addresses here.

### Synthetic matrix and Loghub

Medians below are elapsed seconds / peak RSS in MiB. The public sample has
2,000 lines. Its timings include substantial CLI startup overhead.

| Mode | Synthetic, 1M lines | Loghub, 2k lines |
| --- | ---: | ---: |
| Basic | 5.648 / 66.18 | 0.202 / 32.30 |
| Window | 5.496 / 66.10 | 0.198 / 32.25 |
| IP filter | 5.524 / 36.43 | — |
| Sample | 6.021 / 127.84 | 0.197 / 32.50 |
| All evidence | 11.612 / 156.05 | 0.219 / 32.93 |
| CSV | 5.753 / 66.06 | 0.197 / 32.36 |
| JSON | 5.599 / 66.20 | 0.201 / 32.19 |
| CSV + JSON | 5.624 / 66.15 | 0.196 / 32.22 |
| Full | 9.240 / 130.57 | 0.221 / 33.13 |
| Many IPs | 7.160 / 66.21 | — |

Part of the matrix overlapped with tests and the Loghub run. After an
external time limit, the last four 1M scenarios were run separately
with matching input hashes. Treat small timing differences as noise.

Raw measurements: [synthetic matrix (300)](results/matrix.csv) ·
[Loghub (40)](results/loghub.csv) · [separate scaling run (30)](results/basic.csv).
The CSV files contain measurements and input hashes only.
