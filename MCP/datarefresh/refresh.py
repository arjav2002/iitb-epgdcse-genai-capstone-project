#!/usr/bin/env python3
"""
Daily refresh of the CVE dataset.

Downloads fresh copies of the fast-moving CVE sources and loads them with the project's
psql steps (psql/nvd.sql, cve5.sql, kev.sql, epss.sql, osv.sql). Downloads, extracts and
joins files in-process (stdlib only) and shells out to `psql` to load them.

Sources (all run by default, in this order):
  nvd    NVD 2.0 "modified" feed (changes in the last 8 days)
  cve5   CVE List v5 (today's _all_CVEs_at_midnight.zip.zip from the cvelistV5 release)
  kev    CISA Known Exploited Vulnerabilities
  epss   FIRST EPSS daily scores
  osv    OSV / GitHub advisories (per-ecosystem all.zip)
CWE / CAPEC / ATT&CK / CTID change only a few times a year and are NOT refreshed here.

The load steps TRUNCATE staging and write to vuln.* , so this needs a WRITE / owner role
(the read-only role is not enough). Set the connection in DB_DEFAULTS below, or override with
flags / PG* env vars (precedence: flags > env > DB_DEFAULTS).

Usage:
  python3 refresh.py                      # all sources
  python3 refresh.py --only nvd,kev,epss  # just these
  python3 refresh.py --skip osv           # everything except OSV
  python3 refresh.py --user postgres --password-env PGPASSWORD
"""
import argparse, os, sys, io, json, gzip, zipfile, shutil, subprocess, datetime
import urllib.request, urllib.parse

# ====================================================================== DATABASE
# Connection used to load the data. Precedence: CLI flags > env vars > these defaults.
# NOTE: refreshing WRITES to vuln.*/stage.* - use a write/owner role (e.g. postgres), not readonly.
DB_DEFAULTS = {
    "host": "localhost",
    "port": 1465,
    "dbname": "cve_datastore",
    "user": "postgres",        # must be able to TRUNCATE stage.* and write vuln.*
    "password": "postgres",            # empty -> use PGPASSWORD env / .pgpass; or set it here
}
# ===============================================================================

CVE_DB   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # project root
PSQL_DIR = os.path.join(CVE_DB, "psql")
UA = "cve-refresh/1.0"

# OSV ecosystems to refresh (match what the matcher uses: language ecosystems + Red Hat).
DEFAULT_OSV_ECOSYSTEMS = [
    "Maven", "npm", "PyPI", "Go", "NuGet", "RubyGems", "Packagist",
    "crates.io", "Pub", "Hex", "GitHub Actions", "Red Hat",
]
SOURCE_ORDER = ["nvd", "cve5", "kev", "epss", "osv"]


def log(msg): print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


# ----------------------------------------------------------------- connection
def resolve_conn(args):
    d = dict(DB_DEFAULTS)
    for key, ev in (("host", "PGHOST"), ("port", "PGPORT"), ("dbname", "PGDATABASE"), ("user", "PGUSER")):
        if os.environ.get(ev):
            d[key] = os.environ[ev]
    if os.environ.get(args.password_env):
        d["password"] = os.environ[args.password_env]
    if args.host: d["host"] = args.host
    if args.port: d["port"] = args.port
    if args.dbname: d["dbname"] = args.dbname
    if args.user: d["user"] = args.user
    d["port"] = int(d["port"])
    return d


DRY = False  # set by --dry-run: prepare files but skip the DB load


def run_psql(step, cwd, setvars, d, psql):
    cmd = [psql, "-h", str(d["host"]), "-p", str(d["port"]), "-d", d["dbname"], "-U", d["user"],
           "-X", "-v", "ON_ERROR_STOP=1"]
    for k, v in setvars:
        cmd += ["-v", f"{k}={v}"]
    cmd += ["-f", os.path.join(PSQL_DIR, step)]
    if DRY:
        log("  DRY-RUN, would load: " + " ".join(cmd[cmd.index('-f'):]) + f"  (cwd={cwd})")
        return
    env = dict(os.environ)
    if d.get("password"):
        env["PGPASSWORD"] = str(d["password"])
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


# ----------------------------------------------------------------- download / extract helpers
def download(url, dest):
    log(f"download {url}")
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)
    log(f"  -> {dest} ({os.path.getsize(dest):,} bytes)")
    return dest


def http_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def unzip(path, into):
    os.makedirs(into, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        z.extractall(into)
    return into


def gunzip(path, dest):
    with gzip.open(path, "rb") as fin, open(dest, "wb") as fout:
        shutil.copyfileobj(fin, fout)
    return dest


def join_jsonl(root, out_path):
    """Walk root for *.json and write one compact JSON document per line (replaces find+jq)."""
    n = 0
    with open(out_path, "w", encoding="utf-8") as out:
        for dirpath, _, files in os.walk(root):
            for name in files:
                if not name.endswith(".json"):
                    continue
                try:
                    with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                        obj = json.load(fh)
                except Exception:
                    continue
                out.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
                n += 1
                if n % 20000 == 0:
                    log(f"  joined {n:,} files")
    log(f"  wrote {out_path} ({n:,} records)")
    return out_path


# ----------------------------------------------------------------- sources
def refresh_nvd(work, d, psql):
    log("== NVD (modified feed)")
    z = download("https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.zip",
                 os.path.join(work, "nvdcve-2.0-modified.json.zip"))
    unzip(z, work)   # -> nvdcve-2.0-modified.json
    run_psql("nvd.sql", work, [("nvd_year", "modified")], d, psql)


def refresh_cve5(work, d, psql):
    log("== CVE List v5 (latest release)")
    rel = http_json("https://api.github.com/repos/CVEProject/cvelistV5/releases/latest")
    asset = next((a for a in rel.get("assets", []) if a["name"].endswith("_all_CVEs_at_midnight.zip.zip")), None)
    if not asset:
        raise RuntimeError("could not find _all_CVEs_at_midnight.zip.zip in the latest cvelistV5 release")
    outer = download(asset["browser_download_url"], os.path.join(work, asset["name"]))
    stage = os.path.join(work, "cve5x"); shutil.rmtree(stage, ignore_errors=True)
    unzip(outer, stage)                                   # -> cves.zip
    inner = next((os.path.join(stage, f) for f in os.listdir(stage) if f.endswith(".zip")), None)
    cves_dir = os.path.join(stage, "cves");
    if inner:
        unzip(inner, stage)                               # -> cves/
    join_jsonl(cves_dir if os.path.isdir(cves_dir) else stage, os.path.join(work, "cve5.jsonl"))
    run_psql("cve5.sql", work, [], d, psql)


def refresh_kev(work, d, psql):
    log("== CISA KEV")
    download("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
             os.path.join(work, "known_exploited_vulnerabilities.json"))
    run_psql("kev.sql", work, [], d, psql)


def refresh_epss(work, d, psql):
    log("== EPSS")
    gz = download("https://epss.cyentia.com/epss_scores-current.csv.gz",
                  os.path.join(work, "epss_scores-current.csv.gz"))
    gunzip(gz, os.path.join(work, "epss_scores-current.csv"))
    run_psql("epss.sql", work, [], d, psql)


def refresh_osv(work, d, psql, ecosystems):
    log(f"== OSV ({len(ecosystems)} ecosystems)")
    osv_root = os.path.join(work, "osv"); shutil.rmtree(osv_root, ignore_errors=True)
    for eco in ecosystems:
        url = "https://osv-vulnerabilities.storage.googleapis.com/" + urllib.parse.quote(eco) + "/all.zip"
        try:
            z = download(url, os.path.join(work, "osv_eco.zip"))
        except Exception as e:
            log(f"  WARNING: {eco} skipped ({e})"); continue
        unzip(z, os.path.join(osv_root, eco.replace(" ", "_").replace("/", "_")))
    join_jsonl(osv_root, os.path.join(work, "osv.jsonl"))
    run_psql("osv.sql", work, [], d, psql)


HANDLERS = {"nvd": refresh_nvd, "cve5": refresh_cve5, "kev": refresh_kev, "epss": refresh_epss, "osv": refresh_osv}


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Daily refresh of the CVE dataset.")
    ap.add_argument("--host"); ap.add_argument("--port", type=int)
    ap.add_argument("--dbname"); ap.add_argument("--user")
    ap.add_argument("--password-env", default="PGPASSWORD", help="env var holding the DB password")
    ap.add_argument("--psql", default="psql", help="path to the psql binary")
    ap.add_argument("--only", help="comma list of sources to run (nvd,cve5,kev,epss,osv)")
    ap.add_argument("--skip", help="comma list of sources to skip")
    ap.add_argument("--osv-ecosystems", help="comma list of OSV ecosystems (default: the matcher's set)")
    ap.add_argument("--workdir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "_work"),
                    help="where downloads/extracts live (default: cve_refresh/_work)")
    ap.add_argument("--keep", action="store_true", help="keep the work dir after running (default: cleaned)")
    ap.add_argument("--dry-run", action="store_true", help="download/extract/join but skip the DB load")
    args = ap.parse_args()
    global DRY; DRY = args.dry_run

    sources = SOURCE_ORDER[:]
    if args.only:
        want = [s.strip() for s in args.only.split(",")]
        sources = [s for s in SOURCE_ORDER if s in want]
    if args.skip:
        drop = [s.strip() for s in args.skip.split(",")]
        sources = [s for s in sources if s not in drop]
    if not sources:
        ap.error("no sources selected")

    ecosystems = (DEFAULT_OSV_ECOSYSTEMS if not args.osv_ecosystems
                  else [e.strip() for e in args.osv_ecosystems.split(",")])
    d = resolve_conn(args)
    os.makedirs(args.workdir, exist_ok=True)
    log(f"target {d['user']}@{d['host']}:{d['port']}/{d['dbname']}   sources: {', '.join(sources)}")

    failed = []
    for s in sources:
        try:
            if s == "osv":
                refresh_osv(args.workdir, d, args.psql, ecosystems)
            else:
                HANDLERS[s](args.workdir, d, args.psql)
            log(f"OK   {s}")
        except subprocess.CalledProcessError as e:
            log(f"FAIL {s}: psql exited {e.returncode}"); failed.append(s)
        except Exception as e:
            log(f"FAIL {s}: {e}"); failed.append(s)

    if not args.keep:
        shutil.rmtree(args.workdir, ignore_errors=True)

    log(f"done. ok={[s for s in sources if s not in failed]}  failed={failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()