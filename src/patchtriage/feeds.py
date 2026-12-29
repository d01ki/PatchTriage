"""Feed projections and scheduled local collection."""
import json
import logging
import os
import re
import time
from datetime import datetime, timedelta

from .monitor import UTC, JST, db, sync, kev, nvd, nvd_window, get, CVE, name_key

log = logging.getLogger(__name__)
HISTORY_DAYS = 90
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")


def nvd_with_history(path):
    """Regular NVD synchronization plus one backfill for the 90-day chart.

    The first incremental window only holds recently modified records. Older
    publication dates are requested once; until that succeeds the earlier days
    stay marked as not collected instead of appearing as zero.
    """
    def load(fetch, since, now):
        rows = nvd(fetch, since, now)
        with db(path) as c:
            done = c.execute("SELECT 1 FROM coverage WHERE source='nvd'").fetchone()
        if not done:
            start = now - timedelta(days=HISTORY_DAYS)
            try:
                if getattr(fetch, "rate_limited", False):
                    time.sleep(6.2)
                history = nvd_window(fetch, "pub", start, now)
            except Exception as exc:
                # The current window is valid on its own. Retry at the next interval.
                response = getattr(exc, "response", None)
                log.warning("NVD history backfill failed: %s", type(exc).__name__ if response is None
                            else f"HTTP {response.status_code}")
            else:
                rows = {**history, **rows}
                load.covers = start
        return rows
    return load


def epss(path):
    def load(fetch, since, now):
        with db(path) as c:
            keys = [r[0] for r in c.execute("SELECT DISTINCT cve FROM evidence WHERE current=1 "
                    "AND source IN ('kev','nvd') ORDER BY cve")]
        url = "https://api.first.org/data/v1/epss"
        result = {}
        for i in range(0, len(keys), 50):
            data = fetch(url, params={"cve": ",".join(keys[i:i+50])})
            for item in data["data"]:
                result[item["cve"]] = dict(score=float(item["epss"]), date=item["date"], url=url)
            time.sleep(.25)
        return result
    return load


class XBudgetExceeded(ValueError):
    pass


def paid_search(path):
    def load(fetch, since, now):
        from decimal import Decimal
        from .pricing import rate
        limit = min(100, max(10, int(os.getenv("PATCHTRIAGE_X_LIMIT", "20"))))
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
    limit = limit or min(100, max(10, int(os.getenv("PATCHTRIAGE_X_LIMIT", "20"))))
    query = os.getenv("PATCHTRIAGE_X_QUERY", '"CVE" -is:retweet')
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
        for name,(seconds,_) in sources(path).items():
            r = runs.setdefault(name,dict(source=name,state="pending"))
            r["interval_minutes"] = seconds // 60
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


def worker(path, stop, changed, fetch=get):
    """Keep slow providers off the KEV timer. One active request chain per source."""
    import threading
    active, due, failures = {}, {}, {}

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
        ok = sync(path, name, loader, request)
        failures[name] = 0 if ok else min(failures.get(name,0)+1, 9)
        delay = interval if ok else max(retry,min(interval,60*2**failures[name]))
        due[name] = time.time()+delay
        if name=="kev" and ok:
            now = datetime.now(JST)
            morning = now.replace(hour=8,minute=0,second=0,microsecond=0)
            if morning>now:
                due[name] = min(due[name], morning.timestamp())

    # Respect the NVD interval across GUI restarts. KEV always refreshes on boot.
    with db(path) as c:
        for row in c.execute("SELECT source,success,count FROM runs WHERE success IS NOT NULL"):
            if row[0] in ("epss", "cve", "exploitdb") and not row[2]:
                continue
            if row[0]!="kev" and row[0] in sources(path):
                due[row[0]]=datetime.fromisoformat(row[1]).timestamp()+sources(path)[row[0]][0]
    while not stop.is_set():
        for name,(interval,loader) in sources(path).items():
            if name in ("epss", "cve", "exploitdb") and name not in due:
                with db(path) as c:
                    if not c.execute("SELECT 1 FROM evidence WHERE current=1 AND source IN ('kev','nvd') LIMIT 1").fetchone():
                        continue
            if name in active and active[name].is_alive():
                continue
            if time.time() >= due.get(name,0):
                active[name] = threading.Thread(target=run,args=(name,interval,loader),daemon=True)
                active[name].start()
        changed()
        stop.wait(10)
