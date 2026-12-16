import argparse, csv, hashlib, os, random, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import httpx

ap = argparse.ArgumentParser()
ap.add_argument("--dry", action="store_true")
ap.add_argument("--per-pkg", type=int, default=3)
ap.add_argument("--random-mb", type=int, default=1000)
ap.add_argument("--workers", type=int, default=3)
ap.add_argument("--ipv6", action=argparse.BooleanOptionalAction, default=True)
ap.add_argument("--group", choices=["brand", "random", "all"], default="all")
args = ap.parse_args()

SEL = r"eval\raw\androzoo_selection.csv"
OUT = r"samples\androzoo"
BRAND_MAX = 90_000_000
URL = "https://androzoo.uni.lu/api/download"
key = os.environ.get("ANDROZOO_KEY", "").strip()
if not args.dry and not key:
    print("ANDROZOO_KEY is not set in this terminal. Set it first.")
    sys.exit(1)

rows = list(csv.DictReader(open(SEL, encoding="utf-8")))

def vercode(r):
    try:
        return int(r["vercode"])
    except ValueError:
        return -1

plan = []
by_pkg = {}
for r in rows:
    if r["group"] == "brand" and int(r["apk_size"]) <= BRAND_MAX:
        by_pkg.setdefault(r["pkg_name"], []).append(r)
for pkg in sorted(by_pkg):
    rs = sorted(by_pkg[pkg], key=vercode)
    if args.per_pkg >= len(rs):
        chosen = rs
    else:
        step = (len(rs) - 1) / (args.per_pkg - 1) if args.per_pkg > 1 else 0
        idx = sorted({round(i * step) for i in range(args.per_pkg)})
        chosen = [rs[i] for i in idx]
    for r in chosen:
        plan.append(("brand", r))

rnd = [r for r in rows if r["group"] == "random"]
random.Random(42).shuffle(rnd)
budget = args.random_mb * 1_000_000
total = 0
for r in rnd:
    s = int(r["apk_size"])
    if total + s <= budget:
        total += s
        plan.append(("random", r))

if args.group != "all":
    plan = [item for item in plan if item[0] == args.group]

def mb(items):
    return round(sum(int(r["apk_size"]) for _, r in items) / 1e6)

b = [x for x in plan if x[0] == "brand"]
n = [x for x in plan if x[0] == "random"]
print("PLAN: brand", len(b), "APKs,", mb(b), "MB | random", len(n), "APKs,", mb(n), "MB")
if args.group in ("brand", "all"):
    for pkg in sorted(by_pkg):
        c = [x for x in b if x[1]["pkg_name"] == pkg]
        print("  ", pkg, len(c), "of", len(by_pkg[pkg]), "versions,", mb(c), "MB")
if args.dry:
    sys.exit(0)

def dest_for(item):
    group, r = item
    sha = r["sha256"].lower()
    if group == "brand":
        name = r["pkg_name"] + "__" + r["vercode"] + "__" + sha[:8] + ".apk"
    else:
        name = sha + ".apk"
    return os.path.join(OUT, group, name)

def fetch(item):
    dest = dest_for(item)
    sha = item[1]["sha256"].lower()
    if os.path.exists(dest):
        return "exists", dest
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    h = hashlib.sha256()
    try:
        transport = httpx.HTTPTransport(local_address="::") if args.ipv6 else None
        with httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(60.0, read=120.0),
            follow_redirects=True,
        ) as client:
            with client.stream("GET", URL, params={"apikey": key, "sha256": sha}) as resp:
                if resp.status_code != 200:
                    return "http " + str(resp.status_code), dest
                with open(tmp, "wb") as f:
                    for chunk in resp.iter_bytes(1 << 16):
                        f.write(chunk)
                        h.update(chunk)
    except Exception as e:
        if os.path.exists(tmp):
            os.remove(tmp)
        return "error " + type(e).__name__, dest
    if h.hexdigest() != sha:
        os.remove(tmp)
        return "sha256 mismatch", dest
    os.replace(tmp, dest)
    return "ok", dest

st, d = fetch(plan[0])
print("first download:", st, os.path.basename(d), flush=True)
if st not in ("ok", "exists"):
    print("Stopping. Nothing else was tried.")
    sys.exit(1)

results = Counter()
with ThreadPoolExecutor(args.workers) as ex:
    for i, (st, d) in enumerate(ex.map(fetch, plan[1:]), 2):
        results[st] += 1
        print(i, "/", len(plan), st, os.path.basename(d), flush=True)
print("SUMMARY:", dict(results))
