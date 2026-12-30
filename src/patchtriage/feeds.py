"""Feed projections and scheduled local collection."""
import csv
import gzip
import io
import json
import logging
import os
import re
import time
from datetime import datetime, timedelta

from .monitor import (UTC, JST, FIRST_SYNC_DAYS, db, sync, store, current, succeeded, kev, nvd,
                      nvd_window, get, CVE, name_key)

log = logging.getLogger(__name__)
HISTORY_DAYS = 90
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
EPSS_BULK = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_API = "https://api.first.org/data/v1/epss"
MANUAL_PAUSE = 60
_requested = set()


def nvd_with_history(path):
    """NVD synchronization that saves as it goes.

    The first run is split into slices, newest first. Each slice is committed
    on its own, so results appear within the first minutes and a restart
    continues at the next slice. The success time, which later runs continue
    from, is set only when every slice of the first 30 days is stored.

    Older publication dates for the 90-day chart follow once. Until they are
    stored those days stay marked as not collected instead of appearing as zero.
    """
    def plan(field, start, end, days):
        with db(path) as c:
            while end > start:
                begin = max(start, end - timedelta(days=days))
                c.execute("INSERT OR IGNORE INTO slices(source,field,since,until) VALUES('nvd',?,?,?)",
                          (field, begin.isoformat(), end.isoformat()))
                end = begin

    def slices(field, done=0):
        with db(path) as c:
            return [(datetime.fromisoformat(a), datetime.fromisoformat(b)) for a, b in c.execute(
                "SELECT since,until FROM slices WHERE source='nvd' AND field=? AND done=? "
                "ORDER BY until DESC", (field, done))]

    def progress():
        with db(path) as c:
            c.execute("UPDATE schedule SET (done,total)=(SELECT coalesce(sum(done),0),count(*) "
                      "FROM slices WHERE source='nvd') WHERE source='nvd'")

    def collect(fetch, field, stamp):
        for start, end in slices(field):
            rows = nvd_window(fetch, field, start, end)
            with db(path) as c:
                c.execute("BEGIN IMMEDIATE")
                store(c, "nvd", rows, stamp, current(c, "nvd"))
                c.execute("UPDATE slices SET done=1 WHERE source='nvd' AND field=? AND since=?",
                          (field, start.isoformat()))
            progress()
            pause(fetch)

    def pause(fetch):
        if getattr(fetch, "rate_limited", False):
            time.sleep(.7 if os.getenv("NVD_API_KEY") else 6.2)

    def load(fetch, since, now):
        if since is None and not slices("lastMod") and not slices("lastMod", 1):
            plan("lastMod", now - timedelta(days=FIRST_SYNC_DAYS), now, 3)
        first = slices("lastMod") + slices("lastMod", 1)
        if since is None:
            # Both plans up front, so the progress total does not jump.
            anchor = max(end for _, end in first)
            plan("pub", anchor - timedelta(days=HISTORY_DAYS),
                 anchor - timedelta(days=FIRST_SYNC_DAYS), 10)
            progress()
            collect(fetch, "lastMod", anchor.isoformat())
            # Anything modified while the slices ran, or while PatchTriage was off.
            rows = nvd(fetch, anchor, now) if now > anchor else {}
        else:
            rows = nvd(fetch, since, now)
        stamp = now.isoformat()
        with db(path) as c:
            c.execute("BEGIN IMMEDIATE")
            store(c, "nvd", rows, stamp, current(c, "nvd"))
            total = c.execute("SELECT count(*) FROM evidence WHERE source='nvd' AND current=1").fetchone()[0]
            succeeded(c, "nvd", stamp, len(rows) if since else total)
            done = c.execute("SELECT 1 FROM coverage WHERE source='nvd'").fetchone()
        if done:
            return None
        if not slices("pub") and not slices("pub", 1):
            # A database from before slices existed.
            plan("pub", now - timedelta(days=HISTORY_DAYS), now, 10)
        try:
            pause(fetch)
            collect(fetch, "pub", stamp)
        except Exception as exc:
            # The current window is valid on its own. Retry at the next interval.
            response = getattr(exc, "response", None)
            log.warning("NVD history backfill failed: %s", type(exc).__name__ if response is None
                        else f"HTTP {response.status_code}")
        else:
            with db(path) as c:
                c.execute("INSERT OR REPLACE INTO coverage VALUES('nvd',?)",
                          (min(start for start, _ in slices("pub", 1)).isoformat(),))
        return None
    return load


def epss_bulk(fetch, wanted):
    """Every published score in one download of about 2 MB, filtered to known CVEs."""
    raw = fetch(EPSS_BULK, limit=32 * 1024 * 1024, timeout=60)
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as packed:
        text = packed.read(256 * 1024 * 1024 + 1)
    if len(text) > 256 * 1024 * 1024:
        raise ValueError("response too large")
    lines = io.StringIO(text.decode("utf-8"))
    day = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", lines.readline())
    if not day:
        raise ValueError("missing score date")
    return {row["cve"]: dict(score=float(row["epss"]), date=day[1], url=EPSS_API)
            for row in csv.DictReader(lines) if row["cve"] in wanted}


def epss(path):
    def load(fetch, since, now):
        with db(path) as c:
            keys = [r[0] for r in c.execute("SELECT DISTINCT cve FROM evidence WHERE current=1 "
                    "AND source IN ('kev','nvd') ORDER BY cve")]
        try:
            return epss_bulk(fetch, set(keys))
        except Exception as exc:
            log.warning("EPSS bulk file unavailable (%s), using the query API", type(exc).__name__)
        result = {}
        for i in range(0, len(keys), 50):
            data = fetch(EPSS_API, params={"cve": ",".join(keys[i:i+50])})
            for item in data["data"]:
                result[item["cve"]] = dict(score=float(item["epss"]), date=item["date"], url=EPSS_API)
            time.sleep(.25)
        return result
    return load


class XBudgetExceeded(ValueError):
    pass


def paid_search(path):
    def load(fetch, since, now):
        from decimal import Decimal
        from .pricing import rate
        limit = min(100, max(10, int(os.getenv("PATCHTRIAGE_X_LIMIT") or "20")))
        charge = rate("X_POST_USD") * limit
        cap = rate("X_DAILY_USD")
        day = now.astimezone(UTC).date().isoformat()
        # Reserve the full response before I/O, including ambiguous timeouts.
        with db(path) as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("CREATE TABLE IF NOT EXISTS x_budget(day TEXT PRIMARY KEY, usd TEXT)")
            row = c.execute("SELECT usd FROM x_budget WHERE day=?", (day,)).fetchone()
            total = charge + (Decimal(row[0]) if row else 0)
            if not charge or total > cap:
                raise XBudgetExceeded("X budget")
            c.execute("INSERT OR REPLACE INTO x_budget VALUES(?,?)", (day, str(total)))
        return social(fetch, since, now, limit)
    return load


def social(fetch, since, now, limit=None):
    posts = {}
    url = "https://api.x.com/2/tweets/search/recent"
    limit = limit or min(100, max(10, int(os.getenv("PATCHTRIAGE_X_LIMIT") or "20")))
    query = os.getenv("PATCHTRIAGE_X_QUERY") or '"CVE" -is:retweet'
    data = fetch(url, headers={"Authorization": "Bearer " + os.environ["X_BEARER_TOKEN"]},
                 params={"query":query, "max_results":limit, "tweet.fields":"created_at",
                         "start_time":(now-timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")})
    if "errors" in data or "meta" not in data:
        raise ValueError("invalid response")
    for post in data.get("data", []):
        age = now - datetime.fromisoformat(post["created_at"].replace("Z","+00:00"))
        for key in CVE.findall(post["text"].upper()):
            posts.setdefault(key, [set(),set()])[int(age >= timedelta(days=1))].add(post["id"])
    return {k:dict(today=len(a), previous=len(b), partial=bool(data["meta"].get("next_token") or len(data.get("data", [])) >= limit),
                   url=url) for k,(a,b) in posts.items()}


def aliases(fetch, since, now):
    url = "https://api.github.com/advisories"
    rows = {}
    for page in range(1, 101):
        data = fetch(url, params={"updated":">="+(since or now-timedelta(days=7)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"), "per_page":100, "page":page})
        for item in data:
            if item.get("cve_id"):
                rows[item["cve_id"]] = dict(alias=item["ghsa_id"], title=item["summary"],
                                            url=item["html_url"])
        if len(data)<100:
            return rows
    raise ValueError("page budget")


def metadata(path, source):
    """Bounded rotation through public-feed IDs only. Never upload the asset list."""
    def load(fetch, since, now):
        from .enrich.clients import CVE_RECORD_URL, parse_vulnrichment_ssvc
        from .enrich.vendors import EXPLOITDB_URL, parse_exploitdb
        with db(path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS checked(source TEXT,cve TEXT,at TEXT,"
                      "PRIMARY KEY(source,cve))")
            keys = [r[0] for r in c.execute(
                "SELECT e.cve FROM evidence e LEFT JOIN checked x ON x.cve=e.cve AND x.source=? "
                "WHERE e.current=1 AND e.source IN ('kev','nvd') GROUP BY e.cve "
                "ORDER BY coalesce(x.at,''),max(e.source='kev') DESC,max(e.seen) DESC,e.cve LIMIT 20",
                (source,))]
        rows = {}
        for key in keys:
            if getattr(fetch,"rate_limited",False):
                time.sleep(1)
            if source=="cve":
                url = CVE_RECORD_URL+"/"+key
                record = fetch(url)
                if record["cveMetadata"]["cveId"]!=key:
                    raise ValueError("wrong CVE record")
                cna = record["containers"]["cna"]
                rows[key] = dict(title=cna.get("title",""),url=url,
                    product=next((p.get("product") for p in cna.get("affected",[]) if p.get("product")),""),
                    ssvc=parse_vulnrichment_ssvc(record))
            else:
                data = fetch(EXPLOITDB_URL,params={"cve":key[4:],"draw":"1","start":"0","length":"25"},
                             headers={"X-Requested-With":"XMLHttpRequest","Accept":"application/json"})
                hits = parse_exploitdb(data,key)
                rows[key] = dict(url=EXPLOITDB_URL,poc=[r["url"] for r in hits])
                # Kept outside the evidence body: a date is not new evidence and
                # must not reopen a confirmed decision.
                published = min((r["published_at"][:10] for r in hits
                                 if DAY.fullmatch(r["published_at"][:10])), default="")
                if published:
                    with db(path) as c:
                        c.execute("INSERT OR REPLACE INTO poc_dates VALUES(?,?)", (key, published))
        return rows
    return load


def sources(path):
    jobs = {"kev": (900,kev), "nvd": (7200,nvd_with_history(path)), "github": (10800,aliases),
            "epss": (86400,epss(path))}
    jobs["cve"] = (3600,metadata(path,"cve"))
    jobs["exploitdb"] = (21600,metadata(path,"exploitdb"))
    if os.getenv("X_BEARER_TOKEN") and os.getenv("PATCHTRIAGE_X_ENABLED") == "1":
        jobs["x"] = (1800,paid_search(path))
    return jobs


def overview(path, now=None, query="", source="", page=0):
    now = now or datetime.now(UTC)
    day = now.astimezone(JST).date()
    with db(path) as c:
        runs = {r["source"]:dict(r) for r in c.execute("SELECT * FROM runs")}
        schedule = {r["source"]:dict(r) for r in c.execute("SELECT * FROM schedule")}
        for name,(seconds,_) in sources(path).items():
            plan = schedule.get(name,{})
            r = runs.setdefault(name,dict(source=name,state="pending"))
            r["interval_minutes"] = seconds // 60
            r["next"] = plan.get("next")
            r["progress"] = [plan["done"],plan["total"]] if plan.get("running") else None
            r["stale"] = not r.get("success") or (
                now-datetime.fromisoformat(r["success"])).total_seconds() > seconds*2
        success = runs["kev"].get("success")
        verified = bool(success and not runs["kev"]["stale"] and runs["kev"]["state"]=="ok" and
                        datetime.fromisoformat(success) >= datetime.combine(day, datetime.min.time(), JST) + timedelta(hours=8))
        sql = (" FROM evidence WHERE current=1 AND (?='' OR source=?) AND "
               "(?='' OR instr(lower(cve),?) OR instr(lower(body),?))")
        q = query[:120].lower()
        args = (source,source,q,q,q)
        if source=="poc":
            sql = sql.replace("(?='' OR source=?)","(source IN ('nvd','exploitdb') AND body NOT LIKE '%\"poc\":[]%')")
            args = (q,q,q)
        if name_key(q) and name_key(q) != q:
            sql = sql.replace("instr(lower(body),?)", "instr(lower(body),?) OR instr(json_extract(body,'$.name_keys'),?)")
            args += (name_key(q),)
        total = c.execute("SELECT count(DISTINCT cve)"+sql,args).fetchone()[0]
        collected = c.execute("SELECT count(DISTINCT cve) FROM evidence WHERE current=1").fetchone()[0]
        # One synchronization shares a timestamp, so the public date decides within it.
        keys = c.execute("SELECT cve,max(seen) t,max(coalesce(json_extract(body,'$.published'),"
                         "json_extract(body,'$.added'),'')) d"+sql+" GROUP BY cve ORDER BY t DESC,d DESC,cve DESC "
                         "LIMIT 50 OFFSET ?", (*args,50*page))
        items = []
        for key,seen,_ in keys:
            record = {s:dict(json.loads(body),evidence_id=h) for s,body,h in c.execute(
                "SELECT source,body,hash FROM evidence WHERE current=1 AND cve=?", (key,))}
            items.append(dict(cve=key,seen=seen,feeds=record))
        midnight = datetime.combine(day, datetime.min.time(), JST).astimezone(UTC)
        detected = c.execute("SELECT count(*) FROM (SELECT cve FROM evidence WHERE source='kev' "
                             "GROUP BY cve HAVING min(seen)>=? AND min(seen)<=?)",
                             (midnight.isoformat(), now.isoformat())).fetchone()[0]
        kev_dates = [json.loads(r[0])["added"] for r in c.execute(
            "SELECT body FROM evidence WHERE source='kev' AND current=1")]
    return dict(items=items,total=total,collected=collected,runs=runs,verified=verified,detected=detected,kev=len(kev_dates),
                yesterday=kev_dates.count(str(day-timedelta(days=1))),
                today=kev_dates.count(str(day)))


def retry_seconds(headers, now):
    delay = headers.get("Retry-After", "")
    retry = int(delay) if delay.isdigit() and len(delay) <= 10 else 0
    reset = headers.get("X-RateLimit-Reset", "")
    if headers.get("X-RateLimit-Remaining") == "0" and reset.isdigit() and len(reset) <= 10:
        retry = max(retry, int(reset) - now)
    return retry


def request_sync(path, name, now=None):
    """Bring one collector forward. X is excluded because each query costs money."""
    if name == "x" or name not in sources(path):
        raise ValueError("unsupported source")
    with db(path) as c:
        plan = c.execute("SELECT running FROM schedule WHERE source=?", (name,)).fetchone()
        last = c.execute("SELECT attempt FROM runs WHERE source=?", (name,)).fetchone()
    if plan and plan[0]:
        return "running"
    if last and ((now or datetime.now(UTC)) - datetime.fromisoformat(last[0])).total_seconds() < MANUAL_PAUSE:
        return "recent"
    _requested.add(name)
    return "queued"


def worker(path, stop, changed, fetch=get):
    """Keep slow providers off the KEV timer. One active request chain per source."""
    import threading
    active, due, failures = {}, {}, {}

    def plan(name, running, when=None):
        with db(path) as c:
            c.execute("INSERT INTO schedule(source,running,next) VALUES(?,?,?) ON CONFLICT(source) "
                      "DO UPDATE SET running=excluded.running,next=excluded.next,done=0,total=0",
                      (name, running, when and datetime.fromtimestamp(when, UTC).isoformat()))

    def run(name, interval, loader):
        retry = 0
        def request(*args, **kwargs):
            nonlocal retry
            try:
                return fetch(*args, **kwargs)
            except Exception as exc:
                response = getattr(exc, "response", None)
                if response is not None:
                    retry = retry_seconds(response.headers, time.time())
                raise
        request.rate_limited = True
        with db(path) as c:
            first = not c.execute("SELECT 1 FROM runs WHERE source=? AND success IS NOT NULL",
                                  (name,)).fetchone()
        ok = sync(path, name, loader, request)
        failures[name] = 0 if ok else min(failures.get(name,0)+1, 9)
        delay = interval if ok else max(retry,min(interval,60*2**failures[name]))
        due[name] = time.time()+delay
        if name=="kev" and ok:
            now = datetime.now(JST)
            morning = now.replace(hour=8,minute=0,second=0,microsecond=0)
            if morning>now:
                due[name] = min(due[name], morning.timestamp())
        if name=="nvd" and ok and first:
            # EPSS ran against KEV alone. Score the CVEs that just arrived.
            due["epss"] = 0
        plan(name, 0, due[name])

    # Respect every interval across GUI restarts. KEV always refreshes on boot.
    with db(path) as c:
        c.execute("DELETE FROM schedule")
        c.execute("DELETE FROM evidence WHERE source='epss' AND current=0")
        # Keep the newest id: SQLite would reuse it, below the workspaces' cursors.
        c.execute("DELETE FROM changes WHERE source='epss' AND id<(SELECT max(id) FROM changes)")
        for row in c.execute("SELECT source,success,count FROM runs WHERE success IS NOT NULL"):
            if row[0] in ("epss", "cve", "exploitdb") and not row[2]:
                continue
            if row[0]!="kev" and row[0] in sources(path):
                due[row[0]]=datetime.fromisoformat(row[1]).timestamp()+sources(path)[row[0]][0]
    for name, when in due.items():
        plan(name, 0, when)
    while not stop.is_set():
        for name,(interval,loader) in sources(path).items():
            if name in ("epss", "cve", "exploitdb") and name not in due:
                with db(path) as c:
                    if not c.execute("SELECT 1 FROM evidence WHERE current=1 AND source IN ('kev','nvd') LIMIT 1").fetchone():
                        continue
            if name in active and active[name].is_alive():
                continue
            if name in _requested or time.time() >= due.get(name,0):
                _requested.discard(name)
                plan(name, 1)
                active[name] = threading.Thread(target=run,args=(name,interval,loader),daemon=True)
                active[name].start()
        changed()
        # At least one second, because a requested source may not be able to start yet.
        for _ in range(10):
            if stop.wait(1) or _requested:
                break
