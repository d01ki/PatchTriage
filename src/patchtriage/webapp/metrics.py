"""Public intelligence series. Day boundaries use JST; ``recent`` is the last 24 hours.

``None`` always means "not collected", never zero.
"""
from datetime import datetime, timedelta

from ..monitor import FIRST_SYNC_DAYS, JST, UTC, db


def _local_day(stamp):
    """JST day of a UTC timestamp. Date-only values have no time to convert."""
    if len(stamp) == 10:
        return stamp
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return str((parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(JST).date())


def poc_times(conn):
    """When a public PoC became known, per CVE.

    Exploit-DB supplies a publication date. NVD does not, so a reference added
    to an already collected record counts when it was observed, and a record
    that arrived with one counts on the CVE's publication date. An old PoC
    found by the first synchronization is therefore not reported as new.
    """
    times = {}
    for cve, first, observed, published in conn.execute("""
            SELECT p.cve, (SELECT min(seen) FROM evidence WHERE source='nvd' AND cve=p.cve),
                   p.seen, json_extract(p.body,'$.published')
            FROM (SELECT cve, body, min(seen) AS seen FROM evidence
                  WHERE source='nvd' AND json_array_length(body,'$.poc')>0 GROUP BY cve) p"""):
        times[cve] = published if first == observed and published else observed
    dated = dict(conn.execute("SELECT cve,day FROM poc_dates"))
    for cve, seen in conn.execute("""SELECT cve,min(seen) FROM evidence
            WHERE source='exploitdb' AND json_array_length(body,'$.poc')>0 GROUP BY cve"""):
        found = dated.get(cve) or seen
        times[cve] = min(found, times.get(cve, found))
    return times


def activity(path, now=None):
    now = (now or datetime.now(UTC)).astimezone(UTC)
    today = now.astimezone(JST).date()
    days = [str(today - timedelta(days=i)) for i in reversed(range(90))]
    since = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")
    with db(path) as conn:
        conn.execute("BEGIN")
        success = dict(conn.execute("SELECT source,success FROM runs WHERE success IS NOT NULL"))
        published = dict(conn.execute("""
            SELECT date(json_extract(body,'$.published'), '+9 hours') AS day, count(*)
            FROM evidence WHERE source='nvd' AND current=1
            GROUP BY day"""))
        additions = dict(conn.execute("""
            SELECT json_extract(body,'$.added') AS day, count(*)
            FROM evidence WHERE source='kev' AND current=1 GROUP BY day"""))
        fresh = conn.execute("""SELECT count(*) FROM evidence WHERE source='nvd' AND current=1
            AND json_extract(body,'$.published')>=?""", (since,)).fetchone()[0]
        covered = conn.execute("SELECT since FROM coverage WHERE source='nvd'").fetchone()
        first = conn.execute("SELECT min(at) FROM changes WHERE source='nvd'").fetchone()[0]
        poc_at = poc_times(conn)
        trends = {day: (count, partial) for day, count, partial in conn.execute(
            "SELECT day,count,partial FROM x_daily WHERE day>=?", (days[0],))}
    start = ""
    if covered:
        start = _local_day(covered[0])
    elif first:
        start = _local_day((datetime.fromisoformat(first) - timedelta(days=FIRST_SYNC_DAYS)).isoformat())
    poc = {}
    for stamp in poc_at.values():
        day = _local_day(stamp)
        poc[day] = poc.get(day, 0) + 1

    def series(values, source, first_day=""):
        last = _local_day(success[source]) if source in success else ""
        return [values.get(day, 0) if first_day <= day <= last else None for day in days]

    recent = dict(
        published=fresh if "nvd" in success else None,
        # CISA and Exploit-DB publish dates without a time, so both dates that
        # the 24-hour window touches are included.
        kev=sum(n for day, n in additions.items() if day >= since[:10]) if "kev" in success else None,
        poc=sum(stamp >= (since if len(stamp) > 10 else since[:10]) for stamp in poc_at.values())
        if "nvd" in success else None)
    return dict(dates=days, recent=recent, published=series(published, "nvd", start),
                kev=series(additions, "kev"), poc=series(poc, "nvd", start),
                x=[trends.get(day, (None,))[0] for day in days],
                partial=any(row[1] for row in trends.values()))
