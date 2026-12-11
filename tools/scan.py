#!/usr/bin/env python3
"""
Domain -> subdomain (crt.name) -> nuclei scan driver.

Designed for GitHub Actions: runs inside a time budget, checkpoints progress
to state/ after every domain, and leaves state/.restart behind when work
remains so the workflow can dispatch the next run.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS_FILE = Path(os.environ.get("TARGETS_FILE", ROOT / "targets.txt"))
TEMPLATE = Path(os.environ.get("NUCLEI_TEMPLATE", ROOT / "templates"))
STATE_DIR = ROOT / "state"
RUNS_DIR = ROOT / "runs"
PROGRESS_FILE = STATE_DIR / "progress.json"
SCANNED_HOSTS_FILE = STATE_DIR / "scanned-hosts.txt"
RESTART_MARKER = STATE_DIR / ".restart"
SUMMARY_FILE = RUNS_DIR / "summary.md"

CRT_API = os.environ.get("CRT_API", "https://crt.name/v1/search")
BUDGET_SECONDS = int(os.environ.get("RUN_BUDGET_SECONDS", "21000"))  # 5h50m
MIN_DOMAIN_SECONDS = int(os.environ.get("MIN_DOMAIN_SECONDS", "120"))
CHUNK_SIZE = int(os.environ.get("NUCLEI_CHUNK", "150"))
CONCURRENCY = os.environ.get("NUCLEI_CONCURRENCY", "25")
RATE_LIMIT = os.environ.get("NUCLEI_RATE_LIMIT", "100")
GIT_PUSH = os.environ.get("GIT_PUSH", "0") == "1"
DRY_RUN = os.environ.get("DRY_RUN", "0") == "1"
START = time.time()
DEADLINE = START + BUDGET_SECONDS
# Reserve enough time to open a domain, but never block short test runs.
MIN_DOMAIN_SECONDS = max(20, min(MIN_DOMAIN_SECONDS, BUDGET_SECONDS // 10))


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------- helpers
def run(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def read_lines(path):
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def load_json(path, default):
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def domain_key(domain):
    return domain.strip().lower().rstrip(".")


# ---------------------------------------------------------------- crt.name
def crt_name(apex):
    url = f"{CRT_API}?apex={urllib.parse.quote(apex, safe='')}"
    last = None
    for attempt in range(1, 6):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (compatible; nuclei-scan/1.0)",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            subs = set()
            for item in payload if isinstance(payload, list) else []:
                sub = (item or {}).get("sub") if isinstance(item, dict) else None
                if not sub:
                    continue
                sub = sub.strip().lower().lstrip("*.").rstrip(".")
                if sub == apex or sub.endswith("." + apex):
                    subs.add(sub)
            subs.add(apex)
            return sorted(subs)
        except Exception as exc:  # noqa: BLE001
            last = exc
            wait = min(30, 2 ** attempt)
            log(f"  crt.name attempt {attempt}/5 failed for {apex}: {type(exc).__name__}; retry in {wait}s")
            time.sleep(wait)
    raise RuntimeError(f"crt.name lookup failed for {apex}: {last}")


def subdomains_for(domain):
    cache = STATE_DIR / "crt" / f"{domain}.json"
    if cache.is_file():
        try:
            return json.loads(cache.read_text())
        except Exception:
            pass
    subs = crt_name(domain)
    atomic_write(cache, json.dumps(subs, indent=2))
    return subs


# ---------------------------------------------------------------- nuclei
def load_scanned_hosts():
    return set(read_lines(SCANNED_HOSTS_FILE))


def save_scanned_hosts(hosts):
    if DRY_RUN:
        return
    atomic_write(SCANNED_HOSTS_FILE, "\n".join(sorted(hosts)) + "\n")


def parse_nuclei_jsonl(path):
    findings = []
    if not path.is_file():
        return findings
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        findings.append(
            {
                "host": obj.get("host") or obj.get("matched-at") or "",
                "matched_at": obj.get("matched-at") or "",
                "template": obj.get("template-id") or "",
                "name": info.get("name") or "",
                "severity": (info.get("severity") or "").lower(),
                "matcher": obj.get("matcher-name") or "",
            }
        )
    return findings


def nuclei_scan(hosts, out_jsonl, time_left):
    if DRY_RUN:
        log(f"  DRY_RUN: would scan {len(hosts)} hosts")
        return 0
    hosts_file = out_jsonl.parent / "hosts.chunk.txt"
    hosts_file.write_text("\n".join(hosts) + "\n")
    cmd = [
        "nuclei",
        "-l", str(hosts_file),
        "-t", str(TEMPLATE),
        "-jsonl",
        "-o", str(out_jsonl),
        "-c", CONCURRENCY,
        "-bs", CONCURRENCY,
        "-rl", RATE_LIMIT,
        "-timeout", "10",
        "-retries", "1",
        "-duc",
        "-no-color",
        "-stats",
    ]
    timeout = max(60, min(time_left, 6 * 3600))
    log(f"  nuclei: {len(hosts)} hosts, timeout {int(timeout)}s")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in (0, 1):
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
        log(f"  nuclei exit {proc.returncode}: {' | '.join(tail)[:400]}")
    return proc.returncode


def git_checkpoint(domain, message):
    if not GIT_PUSH:
        return
    try:
        run(["git", "add", "-A", "state", "runs"])
        staged = run(["git", "diff", "--cached", "--name-only"])
        if not staged.stdout.strip():
            return
        run(["git", "commit", "-m", f"scan: {domain} - {message}"])
        branch = os.environ.get("GITHUB_REF_NAME", "main")
        run(["git", "pull", "--rebase", "--autostash", "origin", branch])
        push = run(["git", "push", "origin", f"HEAD:{branch}"])
        if push.returncode != 0:
            log(f"  git push failed: {(push.stderr or '').strip()[:300]}")
        else:
            log("  checkpoint committed")
    except Exception as exc:  # noqa: BLE001
        log(f"  git checkpoint error: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- per-domain
def scan_domain(domain, progress):
    domain_run = RUNS_DIR / domain
    domain_run.mkdir(parents=True, exist_ok=True)

    if not (domain_run / "subdomains.txt").is_file():
        log(f"  crt.name: resolving {domain}")
        subs = subdomains_for(domain)
        atomic_write(domain_run / "subdomains.txt", "\n".join(subs) + "\n")
        log(f"  crt.name: {len(subs)} unique subdomains")
        git_checkpoint(domain, f"{len(subs)} subdomains")

    subs = read_lines(domain_run / "subdomains.txt")
    hosts = [f"https://{s}" for s in subs]

    scanned = load_scanned_hosts()
    todo = [h for h in hosts if h not in scanned]
    log(f"  hosts: {len(hosts)} total, {len(todo)} not scanned yet")

    findings_path = domain_run / "findings.jsonl"
    scanned_this_run = 0
    for i in range(0, len(todo), CHUNK_SIZE):
        if time.time() >= DEADLINE - 30:
            log("  budget reached mid-domain")
            return "partial"
        chunk = todo[i:i + CHUNK_SIZE]
        left = DEADLINE - time.time()
        try:
            nuclei_scan(chunk, findings_path, left)
        except subprocess.TimeoutExpired:
            log("  nuclei chunk hit the run budget")
            return "partial"
        scanned.update(chunk)
        save_scanned_hosts(scanned)
        scanned_this_run += len(chunk)

        hits = parse_nuclei_jsonl(findings_path)
        atomic_write(
            domain_run / "vulnerable.txt",
            "\n".join(sorted({h["matched_at"] or h["host"] for h in hits})) + ("\n" if hits else ""),
        )
        progress[domain].update(
            {
                "status": "partial",
                "subdomains": len(subs),
                "scanned": len(hosts) - len([h for h in hosts if h not in scanned]),
                "findings": len(hits),
                "updated": int(time.time()),
            }
        )
        atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
        git_checkpoint(domain, f"{scanned_this_run} hosts scanned, {len(hits)} hits")

    hits = parse_nuclei_jsonl(findings_path)
    progress[domain].update(
        {
            "status": "done",
            "subdomains": len(subs),
            "scanned": len(hosts),
            "findings": len(hits),
            "finished": int(time.time()),
            "updated": int(time.time()),
        }
    )
    atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
    log(f"  done: {len(hits)} finding(s)")
    return "done"


# ---------------------------------------------------------------- summary
def write_summary(progress, domains):
    rows = ["# Nuclei scan summary", "", f"Updated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}", ""]
    rows.append("| Domain | Subdomains | Scanned | Findings | Status |")
    rows.append("|---|---|---|---|---|")
    total_hits = 0
    pending = 0
    for d in domains:
        st = progress.get(d, {})
        total_hits += int(st.get("findings", 0) or 0)
        if st.get("status") != "done":
            pending += 1
        rows.append(
            f"| {d} | {st.get('subdomains', '-')} | {st.get('scanned', 0)} | "
            f"{st.get('findings', 0)} | {st.get('status', 'pending')} |"
        )
    rows += ["", f"**Total findings:** {total_hits}", f"**Domains pending:** {pending}", ""]

    vuln_lines = []
    for d in domains:
        vf = RUNS_DIR / d / "vulnerable.txt"
        for host in read_lines(vf):
            vuln_lines.append(f"{host}  ({d})")
    if vuln_lines:
        rows += ["## Vulnerable hosts", ""] + [f"- {v}" for v in sorted(set(vuln_lines))] + [""]

    atomic_write(SUMMARY_FILE, "\n".join(rows))
    atomic_write(
        RUNS_DIR / "VULNERABLE.txt",
        "\n".join(sorted(set(vuln_lines))) + ("\n" if vuln_lines else ""),
    )
    return total_hits, pending


# ---------------------------------------------------------------- main
def main():
    STATE_DIR.mkdir(exist_ok=True)
    RUNS_DIR.mkdir(exist_ok=True)

    domains = []
    seen = set()
    for raw in read_lines(TARGETS_FILE):
        d = domain_key(raw)
        if not d or d in seen:
            continue
        if re.search(r"[\s/]", d):
            log(f"skip invalid target: {raw}")
            continue
        seen.add(d)
        domains.append(d)

    if not domains:
        log("targets.txt has no active domains; nothing to do.")
        RESTART_MARKER.unlink(missing_ok=True)
        write_summary({}, [])
        return 0

    log(f"targets: {len(domains)} domain(s), budget {BUDGET_SECONDS}s")

    progress = load_json(PROGRESS_FILE, {})
    for d in domains:
        progress.setdefault(d, {"status": "pending"})

    for d in domains:
        if progress[d].get("status") == "done":
            continue
        if time.time() >= DEADLINE - MIN_DOMAIN_SECONDS:
            log(f"budget exhausted before {d}; leaving it for the next run")
            break

        progress[d]["status"] = "running"
        progress[d]["started"] = int(time.time())
        atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
        log(f"domain: {d}")

        try:
            status = scan_domain(d, progress)
        except Exception as exc:  # noqa: BLE001
            progress[d].update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
            atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
            log(f"  error: {type(exc).__name__}: {exc}")
            status = "error"

        if status != "done":
            break
        time.sleep(2)

    total_hits, pending = write_summary(progress, domains)
    log(f"summary: {total_hits} finding(s), {pending} domain(s) pending")

    unfinished = [
        d for d in domains
        if progress.get(d, {}).get("status") not in ("done",)
    ]
    if unfinished:
        atomic_write(RESTART_MARKER, "\n".join(unfinished) + "\n")
        log(f"restart requested for {len(unfinished)} domain(s)")
    else:
        RESTART_MARKER.unlink(missing_ok=True)
        log("all domains complete; no restart needed")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
