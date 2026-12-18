# Security policy

## Reporting a vulnerability in RLSentry

Please open a **private** GitHub security advisory on this repository
(Security → Advisories → Report a vulnerability). Do not open a public issue.
We aim to acknowledge within 3 days and to ship a fix or mitigation within 14.

Things we especially want to hear about:

- any way to make `--profile audit` send a request that changes data;
- a key, token or password ending up unmasked in `findings.json`, `report.html`,
  `rlsentry.sarif`, `summary.md` or the console;
- target-controlled names (tables, functions, columns) that inject into the
  HTML report, the generated SQL or the `curl` reproduction commands;
- a canary row, user_metadata change or function side effect that survives a
  `dev` / `ci` scan.

## Using RLSentry responsibly

Scan only systems you own or are explicitly authorised in writing to test.
RLSentry refuses non-local hosts unless you pass `--allow-host`, and passing it
is your statement that you have that authorisation.

If RLSentry finds a hole in someone else's project or template, report it to
them privately and give them time to fix it before talking about it publicly.

See [docs/threat-model.md](docs/threat-model.md) for how the tool protects the
systems it scans and the people who run it.
