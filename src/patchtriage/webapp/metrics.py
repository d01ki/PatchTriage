"""Daily public intelligence series. All day boundaries use JST."""
from datetime import datetime, timedelta

from ..monitor import JST, db


def activity(path, now=None):
    today = (now or datetime.now(JST)).astimezone(JST).date()
    days = [str(today - timedelta(days=i)) for i in reversed(range(90))]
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
        first = conn.execute("""SELECT date(min(at),'+9 hours') FROM changes
            WHERE source IN ('nvd','exploitdb')""").fetchone()[0]
        # One CVE can have many references and appear in both sources.
        poc = dict(conn.execute("""
            SELECT day,count(*) FROM (
                SELECT cve,date(min(seen),'+9 hours') AS day FROM evidence
                WHERE source IN ('nvd','exploitdb') AND json_array_length(body,'$.poc')>0
                GROUP BY cve
            ) GROUP BY day"""))
        trends = {day: (count, partial) for day, count, partial in conn.execute(
            "SELECT day,count,partial FROM x_daily WHERE day>=?", (days[0],))}

    def series(values, sources, start=None):
        last = max((str(datetime.fromisoformat(success[s]).astimezone(JST).date())
                    for s in sources if s in success), default="")
        return [values.get(day, 0) if (start or "") <= day <= last else None for day in days]

    return dict(dates=days, published=series(published, ["nvd"]),
                kev=series(additions, ["kev"]), poc=series(poc, ["nvd", "exploitdb"], first),
                x=[trends.get(day, (None,))[0] for day in days],
                partial=any(row[1] for row in trends.values()))
