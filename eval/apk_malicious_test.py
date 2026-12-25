import csv, gzip, hashlib, os, subprocess, sys
from collections import Counter
from pathlib import Path
import httpx
from run_apk_test import wilson_interval, analyze_apk

CATALOG = Path("eval/raw/androzoo_latest.csv.gz")
SEL = Path("eval/apk_malicious_selection.csv")
OUT = Path("samples/malicious")
RESULT = Path("eval/results/apk_malicious_results.csv")
PROTO = "eval/apk_malicious_protocol.md"

def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True)

def committed(p):
    return git("ls-files", "--error-unmatch", p).returncode == 0 and git("diff", "--quiet", "HEAD", "--", p).returncode == 0

def select():
    if SEL.exists():
        sys.exit("Selection already exists.")
    if not committed(PROTO):
        sys.exit("Commit the protocol first.")
    best = {}
    with gzip.open(CATALOG, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            try:
                ok = int(float(r["vt_detection"])) >= 10 and int(r["apk_size"]) <= 90_000_000
            except ValueError:
                continue
            if not ok or r["vt_scan_date"] < "2022":
                continue
            rank = hashlib.sha256(("42" + r["sha256"]).encode()).hexdigest()
            if r["pkg_name"] not in best or rank < best[r["pkg_name"]][0]:
                best[r["pkg_name"]] = (rank, r["sha256"].lower(), r["vt_detection"])
    rows = sorted((v[0], v[1], k, v[2]) for k, v in best.items())[:50]
    with SEL.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "pkg_name", "vt_detection"])
        w.writerows(x[1:] for x in rows)
    print("Selected", len(rows), "from", len(best), "packages")

def rows():
    with SEL.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))

def download():
    key = os.environ.get("ANDROZOO_KEY", "").strip()
    if not key or not committed(str(SEL.as_posix())):
        sys.exit("Set ANDROZOO_KEY and commit the selection first.")
    OUT.mkdir(parents=True, exist_ok=True)
    for i, r in enumerate(rows(), 1):
        dest = OUT / (r["sha256"] + ".apk")
        status = "exists"
        if not dest.exists():
            try:
                t = httpx.HTTPTransport(local_address="::")
                with httpx.Client(transport=t, timeout=120, follow_redirects=True) as c:
                    resp = c.get("https://androzoo.uni.lu/api/download", params={"apikey": key, "sha256": r["sha256"]})
                if resp.status_code != 200:
                    status = f"http {resp.status_code}"
                elif hashlib.sha256(resp.content).hexdigest() != r["sha256"]:
                    status = "sha256 mismatch"
                else:
                    dest.write_bytes(resp.content)
                    status = "ok"
            except Exception as e:
                status = "error " + type(e).__name__
        print(i, status, flush=True)

def run():
    if RESULT.exists():
        sys.exit("Results already exist. The test runs once.")
    if git("diff", "--quiet", "f1123b9", "--", "engine", "data/brands.json").returncode:
        sys.exit("Engine changed. Stop.")
    if not (committed(PROTO) and committed(SEL.as_posix())):
        sys.exit("Commit protocol and selection first.")
    os.environ["VT_API_KEY"] = ""
    out, failed = [], Counter()
    for r in rows():
        p = OUT / (r["sha256"] + ".apk")
        try:
            res = analyze_apk(p) if p.is_file() else None
        except Exception as e:
            failed[type(e).__name__] += 1
            continue
        if res is None:
            failed["missing file"] += 1
            continue
        out.append({"sha256": r["sha256"], "pkg_name": r["pkg_name"], "vt_detection": r["vt_detection"],
                    "score": res.score, "level": res.level,
                    "positive_rules": ";".join(x.rule_id for x in res.findings if x.points > 0),
                    "cert_verification": res.details.get("cert_verification", "")})
    if not out:
        sys.exit(f"Nothing analysed: {dict(failed)}")
    RESULT.parent.mkdir(parents=True, exist_ok=True)
    with RESULT.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    n = len(out)
    print("Analysed", n, "| Failed", dict(failed))
    for t in (30, 60):
        k = sum(x["score"] >= t for x in out)
        lo, hi = wilson_interval(k, n)
        print(f"Detected >= {t}: {k}/{n} = {k/n:.1%} (95% CI {lo:.1%}-{hi:.1%})")
    print("Levels:", dict(Counter(x["level"] for x in out)))
    print("Rules:", dict(Counter(i for x in out for i in x["positive_rules"].split(";") if i)))
    print("Signature:", dict(Counter(x["cert_verification"] for x in out)))

{"select": select, "download": download, "run": run}[sys.argv[1]]()
