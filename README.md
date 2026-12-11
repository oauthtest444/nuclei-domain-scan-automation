# Nuclei Domain Scan Automation

Automated, resumable domain -> subdomain -> nuclei scanning on GitHub Actions.

Flow per run:

```
targets.txt (domains)
      |
      v
first unfinished domain  e.g. abc.com
      |
      v
GET https://crt.name/v1/search?apex=abc.com   -> ["a.abc.com", "b.abc.com", ...]
      |
      v
https://a.abc.com, https://b.abc.com, ...
      |
      v
nuclei -t templates/CVE-2026-142748.yaml
      |
      v
runs/<domain>/findings.jsonl + vulnerable.txt
state/progress.json  (committed back to the repo)
```

## Run time and auto-restart

- GitHub hard-caps a job at **6 hours**, so the scan budget is **5 h 50 m** (`RUN_BUDGET_SECONDS=21000`) inside a 6 h job.
- When the budget runs out, the workflow commits progress and **dispatches a new run** (`state/.restart` marker).
- The next run skips completed domains and already-scanned hosts (`state/scanned-hosts.txt`), so nothing is scanned twice.
- A safety-net `schedule` also fires every 6 hours; `concurrency` prevents overlapping runs.

## Usage

1. Put one domain per line in `targets.txt`:

```
abc.com
xyz.com
```

2. Commit. On `main` this triggers the workflow (or use **Actions -> Nuclei Domain Scan -> Run workflow**).
3. Watch progress in `runs/summary.md`, `runs/VULNERABLE.txt`, and the run summary page.

Only **authorized** domains belong in `targets.txt`. The bundled template is an
RCE proof-of-concept; it sends real exploit requests, it is not a passive checker.

## Local run

```bash
RUN_BUDGET_SECONDS=3600 GIT_PUSH=0 python3 tools/scan.py
```

Add `DRY_RUN=1` to test subdomain enumeration and state handling without
sending any exploit request.

## Layout

```
targets.txt                       domain list (edited by you)
templates/CVE-2026-142748.yaml    nuclei template
tools/scan.py                     subdomain enumeration + nuclei driver
state/progress.json               per-domain status (committed)
state/scanned-hosts.txt           global dedupe of scanned hosts
state/crt/<domain>.json           cached crt.name results
runs/<domain>/subdomains.txt      enumerated subdomains
runs/<domain>/findings.jsonl      raw nuclei JSONL
runs/<domain>/vulnerable.txt      matched hosts only
runs/summary.md                   table of all domains
runs/VULNERABLE.txt               global hit list
.github/workflows/scan.yml        the automation
```

## Configuration

| Env / secret | Default | Meaning |
|---|---|---|
| `RUN_BUDGET_SECONDS` | `21000` | scan wall-clock budget |
| `NUCLEI_CHUNK` | `150` | hosts per nuclei invocation (checkpoint size) |
| `NUCLEI_CONCURRENCY` | `25` | nuclei `-c` / `-bs` |
| `NUCLEI_RATE_LIMIT` | `100` | nuclei `-rl` requests/second |
| `CRT_API` | `https://crt.name/v1/search` | subdomain source |
| `DISCORD_WEBHOOK_URL` | unset | optional hit notification secret |

## Manual one-liner

```bash
nuclei -l hosts.txt -t templates/CVE-2026-142748.yaml -c 25 -bs 25 -rl 100 -timeout 10 -retries 1 -jsonl -o findings.jsonl
```

Where `hosts.txt` is the `https://`-prefixed subdomain list produced from
`https://crt.name/v1/search?apex=<domain>`.
