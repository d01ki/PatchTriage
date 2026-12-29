"""Workspace-scoped finding snapshots. Only scanner/OSV matches are eligible."""
import json
from datetime import datetime

from .models import Finding
from .monitor import db, digest, dump, UTC, CVE
from .ssvc import assess

TREE = "ssvc:DT_DP:1.0.0"


def setup(path):
    with db(path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS watched(id TEXT PRIMARY KEY,target TEXT,revision INTEGER,
          cve TEXT,raw TEXT,enabled INTEGER);
        CREATE INDEX IF NOT EXISTS affected ON watched(cve,enabled);
        CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY,id TEXT,signature TEXT,
          at TEXT,snapshot TEXT);
        CREATE INDEX IF NOT EXISTS latest ON history(id,seq);
        CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY,cursor INTEGER);
        INSERT OR IGNORE INTO progress VALUES(1,0);
        """)


def capture(path, feed, target, findings):
    setup(path)
    with db(path) as c:
        c.execute("UPDATE watched SET enabled=0 WHERE target=?", (target["id"],))
        for finding in findings:
            key = next((v for v in [finding.vuln_id,*finding.aliases] if CVE.fullmatch(v)), None)
            if not key:
                continue
            ident = digest([target["id"], finding.key, key, finding.package.purl, finding.package.version])
            raw = finding.model_dump(mode="json",exclude={"triage","first_seen"})
            c.execute("INSERT OR REPLACE INTO watched VALUES(?,?,?,?,?,1)",
                      (ident,target["id"],target.get("input_revision",0),key,dump(raw)))
        refresh(c,feed,"target=?", (target["id"],))


def refresh(c, feed, condition, args):
    with db(feed) as source:
        for row in c.execute("SELECT * FROM watched WHERE enabled=1 AND "+condition, args):
            evidence = {name:(h,json.loads(body)) for name,h,body in source.execute(
                "SELECT source,hash,body FROM evidence WHERE current=1 AND cve=? "
                "AND source IN ('kev','nvd')",(row["cve"],))}
            f = Finding.model_validate_json(row["raw"])
            prev = c.execute("SELECT signature,snapshot FROM history WHERE id=? ORDER BY seq DESC LIMIT 1",
                             (row["id"],)).fetchone()
            before = json.loads(prev[1]) if prev else {}
            e = f.enrichment
            if "kev" in evidence:
                e.in_cisa_kev = True
                e.kev_date_added = evidence["kev"][1]["added"]
            withdrawn = "kev" not in evidence and (before.get("withdrawn") or
                        "kev" in before.get("evidence",{}))
            if withdrawn:
                e.in_cisa_kev = True  # retain prior Active pending review
            if "nvd" in evidence:
                refs = evidence["nvd"][1]["poc"]
                e.exploit_references = sorted(set(e.exploit_references + refs))
            result = assess(f).model_dump(mode="json")
            inputs = f.model_dump(mode="json",exclude={"first_seen","triage"})
            refs = {k:v[0] for k,v in evidence.items()}
            signature = digest([inputs,refs,TREE, bool(withdrawn)])
            if prev and signature == prev[0]:
                continue
            snapshot = dict(tree=TREE,inputs=inputs,evidence=refs,assessment=result,
                            withdrawn=bool(withdrawn),previous=before.get("assessment",{}).get("decision_path"),
                            reason=sorted(k for k in refs.keys() | before.get("evidence",{}).keys()
                                          if refs.get(k)!=before.get("evidence",{}).get(k))
                                   or ["asset / analyst"])
            c.execute("INSERT INTO history(id,signature,at,snapshot) VALUES(?,?,?,?)",
                      (row["id"],signature,datetime.now(UTC).isoformat(),dump(snapshot)))


def advance(path,feed):
    with db(path) as c, db(feed) as source:
        c.execute("BEGIN IMMEDIATE")
        last = c.execute("SELECT cursor FROM progress").fetchone()[0]
        events = source.execute("SELECT id,cve,source FROM changes WHERE id>? ORDER BY id LIMIT 500",
                                (last,)).fetchall()
        keys = {e[1] for e in events if e[2] in ("kev","nvd")}
        if keys:
            refresh(c,feed,"cve IN ("+",".join("?" for _ in keys)+")",tuple(keys))
        if events:
            c.execute("UPDATE progress SET cursor=?", (events[-1][0],))
        return len(events)


def timeline(path,targets):
    valid = {(t["id"],t.get("input_revision",0)):t["name"] for t in targets}
    with db(path) as c:
        return [dict(id=r["id"],target=valid[(r["target"],r["revision"])],cve=r["cve"],
                     at=r["at"],**json.loads(r["snapshot"]))
                for r in c.execute("SELECT * FROM watched JOIN history USING(id) "
                                   "WHERE enabled=1 ORDER BY seq DESC")
                if (r["target"],r["revision"]) in valid]
