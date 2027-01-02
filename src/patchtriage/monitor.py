"""Local intelligence store. No model calls or workspace data in the global feed."""
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
import time
from contextlib import contextmanager

import httpx

UTC = timezone.utc
JST = timezone(timedelta(hours=9))
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_SYNC_DAYS = 30


def dump(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(data):
    return hashlib.sha256(dump(data).encode()).hexdigest()


@contextmanager
def db(path):
    con = sqlite3.connect(path, timeout=15)
    con.row_factory = sqlite3.Row
    try:
        with con:
            yield con
    finally:
        con.close()


def add_column(c, table, column):
    """Extend a table of an earlier version. Two requests may do this at the same time."""
    if column.split()[0] in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
        return
    try:
        c.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    except sqlite3.OperationalError as exc:
        if "duplicate column" not in str(exc):
            raise


def initialize(path):
    with db(path) as c:
        if c.execute("PRAGMA user_version").fetchone()[0] > 1:
            raise ValueError("unsupported intelligence schema")
        c.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS runs(source TEXT PRIMARY KEY, attempt TEXT, success TEXT,
          state TEXT, count INTEGER);
        CREATE TABLE IF NOT EXISTS evidence(source TEXT, cve TEXT, hash TEXT, body TEXT,
          seen TEXT, current INTEGER, PRIMARY KEY(source,cve,hash));
        CREATE INDEX IF NOT EXISTS lookup ON evidence(cve,current);
        CREATE UNIQUE INDEX IF NOT EXISTS live ON evidence(source,cve) WHERE current=1;
        CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY,cve TEXT,source TEXT,
          old TEXT,new TEXT,at TEXT);
        CREATE TABLE IF NOT EXISTS checked(source TEXT,cve TEXT,at TEXT,PRIMARY KEY(source,cve));
        CREATE TABLE IF NOT EXISTS x_daily(day TEXT PRIMARY KEY, count INTEGER, partial INTEGER);
        CREATE TABLE IF NOT EXISTS coverage(source TEXT PRIMARY KEY, since TEXT);
        CREATE TABLE IF NOT EXISTS poc_dates(cve TEXT PRIMARY KEY, day TEXT);
        CREATE TABLE IF NOT EXISTS slices(source TEXT, field TEXT, since TEXT, until TEXT,
          done INTEGER DEFAULT 0, PRIMARY KEY(source,field,since));
        CREATE TABLE IF NOT EXISTS schedule(source TEXT PRIMARY KEY, running INTEGER DEFAULT 0,
          done INTEGER DEFAULT 0, total INTEGER DEFAULT 0, next TEXT);
        PRAGMA user_version=1;
        """)


def get(url, limit=0, **kw):
    """JSON by default. With ``limit``, the raw body, refused beyond that many bytes."""
    kw.setdefault("timeout", 20)
    if not limit:
        res = httpx.get(url, **kw)
        res.raise_for_status()
        return res.json()
    redirected = kw.pop("redirected", False)
    body = bytearray()
    with httpx.stream("GET", url, **kw) as res:
        if res.next_request and not redirected:
            target = res.next_request.url
            if (target.scheme, target.host) != ("https", httpx.URL(url).host):
                raise ValueError("unexpected redirect")
            return get(str(target), limit, **kw, redirected=True)
        res.raise_for_status()
        for chunk in res.iter_raw():
            body += chunk
            if len(body) > limit:
                raise ValueError("response too large")
    return bytes(body)


def named_aliases(record):
    """Only explicit names from the source, never a product-name match."""
    text = " ".join(record.get(k) or "" for k in ("title", "description"))
    pattern = r'(?i)\b(?:aka|also known as|dubbed|nicknamed)\s+["“‘\x27]?([a-z][a-z0-9_-]{2,63})\b'
    return sorted(set(re.findall(pattern, text)))


def name_key(text):
    return re.sub(r"[-_ ]", "", text.casefold())


def kev(fetch, since, now):
    data = fetch(KEV)
    rows = {}
    for item in data["vulnerabilities"]:
        key = item["cveID"]
        datetime.strptime(item["dateAdded"], "%Y-%m-%d")
        rows[key] = dict(product=item["product"], vendor=item["vendorProject"],
                         description=item["shortDescription"], added=item["dateAdded"],
                         title=item["vulnerabilityName"], url=KEV)
    if not rows or len(rows) != data["count"]:
        raise ValueError("incomplete catalog")
    return rows


def nvd_record(v):
    refs = [r["url"] for r in v.get("references", []) if "Exploit" in r.get("tags", [])]
    scores = [m["cvssData"]["baseScore"] for k in ("cvssMetricV40", "cvssMetricV31",
              "cvssMetricV30", "cvssMetricV2") for m in v.get("metrics", {}).get(k, [])]
    vectors = [m["cvssData"].get("vectorString", "") for k in ("cvssMetricV40", "cvssMetricV31",
               "cvssMetricV30", "cvssMetricV2") for m in v.get("metrics", {}).get(k, [])]
    cwes = {d["value"] for w in v.get("weaknesses", []) for d in w.get("description", [])
            if d.get("value", "").startswith("CWE-")}
    return dict(description=next((d["value"] for d in v.get("descriptions", [])
                                  if d["lang"] == "en"), ""), published=v["published"],
                status=v.get("vulnStatus"), cvss=next(iter(scores), None),
                vector=next(iter(vectors), ""), cwes=sorted(cwes),
                poc=refs, url="https://nvd.nist.gov/vuln/detail/" + v["id"])


class KeyRejected(ValueError):
    """NVD answers an unknown API key with 404, which looks like a missing page."""


def nvd_page(fetch, wait, **request):
    """One slow page must not discard the many pages already read."""
    for attempt in range(3):
        try:
            return fetch(NVD, timeout=60, **request)
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else 503
            if status == 404 and request.get("headers"):
                raise KeyRejected("NVD_API_KEY") from None
            if attempt == 2 or status != 429 and status < 500:
                raise
            # NVD counts requests in a rolling 30-second window.
            time.sleep(wait * 5)


def nvd_window(fetch, field, start, end):
    """Every record whose ``field`` (lastMod or pub) date is inside the window."""
    key = os.getenv("NVD_API_KEY")
    rows = {}
    wait = (.7 if key else 6.2) if getattr(fetch, "rate_limited", False) else 0
    while start < end:
        # NVD rejects windows longer than 120 days.
        stop = min(end, start + timedelta(days=119))
        offset = 0
        total = None
        while True:
            data = nvd_page(fetch, wait, headers={"apiKey": key} if key else {}, params={
                field + "StartDate": start.isoformat(timespec="milliseconds"),
                field + "EndDate": stop.isoformat(timespec="milliseconds"), "startIndex": offset})
            if total is None:
                total = data["totalResults"]
            if data["startIndex"] != offset or total != data["totalResults"]:
                raise ValueError("unstable page")
            for row in data["vulnerabilities"]:
                rows[row["cve"]["id"]] = nvd_record(row["cve"])
            offset += len(data["vulnerabilities"])
            if offset == total:
                break
            if not data["vulnerabilities"] or offset > total:
                raise ValueError("missing page")
            time.sleep(wait)
        start = stop
    return rows


def nvd(fetch, since, now):
    return nvd_window(fetch, "lastMod", since - timedelta(minutes=5) if since
                      else now - timedelta(days=FIRST_SYNC_DAYS), now)


def backup(path, destination):
    """Create a consistent private snapshot including committed WAL pages."""
    import os
    if not path.is_file():
        raise FileNotFoundError(path)
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with db(path) as live, db(destination) as copy:
        live.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("invalid backup")


def store(c, source, rows, stamp, old):
    """Write changed records. ``rows`` maps a CVE to its record, or to None when delisted."""
    # Scores are recalculated daily for every CVE. Keeping each day would add
    # tens of thousands of rows a day that no decision or chart reads.
    versioned = source != "epss"
    for key, value in rows.items():
        if not CVE.fullmatch(key):
            raise ValueError("bad identifier")
        if value and source in ("kev", "cve", "github", "nvd"):
            names = named_aliases(value)
            if names:
                value = dict(value, names=names, name_keys=[name_key(n) for n in names])
        h = digest(value) if value else None
        if h == old.get(key):
            continue
        if versioned:
            c.execute("UPDATE evidence SET current=0 WHERE source=? AND cve=? AND current=1",
                      (source, key))
        else:
            c.execute("DELETE FROM evidence WHERE source=? AND cve=?", (source, key))
        if h:
            c.execute("INSERT INTO evidence VALUES(?,?,?,?,?,1) ON CONFLICT(source,cve,hash) "
                      "DO UPDATE SET current=1", (source, key, h, dump(value), stamp))
        if versioned:
            c.execute("INSERT INTO changes(cve,source,old,new,at) VALUES(?,?,?,?,?)",
                      (key, source, old.get(key), h, stamp))


def current(c, source):
    return dict(c.execute("SELECT cve,hash FROM evidence WHERE current=1 AND source=?", (source,)))


def succeeded(c, source, stamp, count):
    c.execute("INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?)", (source, stamp, stamp, "ok", count))


def sync(path, source, loader, fetch=get, now=None):
    now = now or datetime.now(UTC)
    stamp = now.isoformat()
    with db(path) as c:
        last = c.execute("SELECT success FROM runs WHERE source=?", (source,)).fetchone()
    try:
        rows = loader(fetch, datetime.fromisoformat(last[0]) if last and last[0] else None, now)
        if rows is None:
            return True  # The loader saved its own checkpoints and its success.
        with db(path) as c:
            c.execute("BEGIN IMMEDIATE")
            old = current(c, source)
            missing = old.keys() - rows.keys() if source in ("kev", "x") else set()
            if source == "kev" and len(missing) > max(1, len(old) * .05):
                raise ValueError("catalog shrink")
            if source == "x":
                conn_day = str(now.astimezone(JST).date())
                c.execute("INSERT OR REPLACE INTO x_daily VALUES(?,?,?)",
                          (conn_day, sum(v["today"] > v["previous"] for v in rows.values()),
                           any(v.get("partial") for v in rows.values())))
            if source in ("cve","exploitdb"):
                c.executemany("INSERT OR REPLACE INTO checked VALUES(?,?,?)",
                              [(source,k,stamp) for k in rows])
            store(c, source, {**rows, **dict.fromkeys(missing)}, stamp, old)
            succeeded(c, source, stamp, len(rows))
        return True
    except Exception as exc:
        status = type(exc).__name__
        if isinstance(exc, httpx.HTTPStatusError):
            status = "HTTP " + str(exc.response.status_code)
        with db(path) as c:
            c.execute("INSERT INTO runs VALUES(?,?,NULL,?,0) ON CONFLICT(source) DO UPDATE "
                      "SET attempt=excluded.attempt,state=excluded.state", (source, stamp, status))
        return False


def refs(path, keys):
    """Current evidence IDs by CVE and source, without the scores that change daily."""
    keys, result = sorted(set(keys)), {}
    with db(path) as c:
        for i in range(0, len(keys), 500):
            part = keys[i:i+500]
            for r in c.execute("SELECT cve,source,hash FROM evidence WHERE current=1 AND source!='epss' AND cve IN ("
                               + ",".join("?" * len(part)) + ")", part):
                result.setdefault(r["cve"], {})[r["source"]] = r["hash"]
    return result


def read(path, key):
    with db(path) as c:
        return {r["source"]: dict(json.loads(r["body"]), evidence_id=r["hash"], seen=r["seen"])
                for r in c.execute("SELECT * FROM evidence WHERE current=1 AND cve=?", (key,))}
