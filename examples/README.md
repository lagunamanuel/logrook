# Try LogRook on a synthetic SSH log

Run these commands from any directory with the current LogRook release.
From a source checkout, you can also replace `--demo` with `-l examples/auth.log`.
The [sample](auth.log) uses fictional accounts, documentation addresses
and a private address. No API key or access to system logs is needed.

```bash
logrook --demo
```

| Source | Counted failures | Why |
| --- | ---: | --- |
| `192.0.2.42` | 7 | Includes the IPv4-mapped `::ffff:192.0.2.42` on line 4 |
| `2001:db8::7` | 5 | Lines 2 and 3 describe one attempt, despite different IPv6 spellings |
| `10.0.0.5` | 1 | Below the default threshold of five; use `-t 1` to see it |

The three `Accepted` entries do not add to the failure counts.

## Investigate a successful login

```bash
logrook --demo -u root -e
```

For `192.0.2.42`, lines 1, 4, 7, 9 and 10 show failures for `root` on
`lab`. Line 11 records a successful password login for that account.
The login evidence stops there. The failures on lines 12 and 13 are
later and belong to different accounts. Check whether the login was expected:
timing alone cannot establish compromise.

## Compare accounts and time limits

```bash
logrook --demo -i 2001:db8::7 -t 1 -e
```

At the default threshold of five, the IPv6 address qualifies globally
but has no correlated login. Lowering the threshold to one reveals a
failure for `admin` on line 16 exactly 300 seconds before a successful
public-key login for `deploy` on line 17. Try `-w 299` to exclude that
failure from the login window. A shared IP can represent different people.

## Check the original lines

```bash
logrook --demo --ip 2001:db8::7 -e
```

Look at the first attempt: it retains both original lines. Now add a
60-second window and export the results for all qualifying addresses.
Use fresh filenames if you already have files with these names.

```bash
logrook --demo -w 60 -e -o attempts.csv -o report.json
```

Only `192.0.2.42` qualifies. Its seven failures span exactly 60 seconds,
including both endpoints. The CSV contains five sampled attempts and the
JSON contains the same five under one IP. Replace `-e` with `--evidence-all`
to export all seven. The first CSV row also carries a `correlations`
cell containing the same JSON array as the IP's `correlations` field.
Its five preceding failures and the successful login are separate from
the sample of attempts. Use a CSV reader before decoding the JSON cell.
