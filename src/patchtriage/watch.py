"""Workspace-scoped finding snapshots. Only scanner/OSV matches are eligible."""
import json
from datetime import datetime

from . import policy
from .models import Finding
from .monitor import db, digest, dump, UTC, CVE
from .ssvc import assess

TREE = "ssvc:DT_DP:1.0.0"
DECISIONS = ("Defer","Scheduled","Out-of-Cycle","Immediate")
# Published values that a later correction, rejection or removal can change.
PUBLISHED = ("nvd_cvss_vector","cwe_ids","exploit_references",
             "ssvc_exploitation","ssvc_automatable","ssvc_technical_impact")
NAMES = {"nvd_cvss_vector":"vector","cwe_ids":"cwe"}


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
        CREATE TABLE IF NOT EXISTS discovered(id TEXT PRIMARY KEY,at TEXT);
        """)


def cve_of(finding):
    return next((v for v in [finding.vuln_id,*finding.aliases] if CVE.fullmatch(v)), None)


def entry(target, finding, key):
    ident = digest([target["id"], finding.key, key, finding.package.purl, finding.package.version])
    raw = finding.model_dump(mode="json",exclude={"triage","first_seen"})
    return ident,target["id"],target.get("input_revision",0),key,dump(raw)


def current(path, target):
    """The findings watched for this revision of an asset, as (CVE, finding) pairs."""
    with db(path) as c:
        return [(r["cve"],json.loads(r["raw"])) for r in c.execute(
            "SELECT cve,raw FROM watched WHERE enabled=1 AND target=? AND revision=?",
            (target["id"],target.get("input_revision",0)))]


def add(path, feed, target, findings, now):
    """Add findings between triage runs. A finding already watched is left alone."""
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        for finding in findings:
            row = entry(target,finding,cve_of(finding))
            added = c.execute("INSERT INTO watched VALUES(?,?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET "
                              "revision=excluded.revision,raw=excluded.raw,enabled=1 WHERE enabled=0",row).rowcount
            if added:
                c.execute("INSERT OR REPLACE INTO discovered VALUES(?,?)",(row[0],now.isoformat()))
                refresh(c,feed,"id=?",(row[0],))


def capture(path, feed, target, findings):
    setup(path)
    with db(path) as c:
        # Existing events are already represented by the full capture below for a fresh workspace.
        if not c.execute("SELECT 1 FROM watched LIMIT 1").fetchone():
            with db(feed) as fresh:
                cursor = fresh.execute("SELECT coalesce(max(id),0) FROM changes").fetchone()[0]
            c.execute("UPDATE progress SET cursor=?", (cursor,))
        c.execute("DELETE FROM discovered WHERE id IN (SELECT id FROM watched WHERE target=?)", (target["id"],))
        c.execute("UPDATE watched SET enabled=0 WHERE target=?", (target["id"],))
        for finding in findings:
            key = cve_of(finding)
            if key:
                c.execute("INSERT OR REPLACE INTO watched VALUES(?,?,?,?,?,1)", entry(target,finding,key))
        refresh(c,feed,"target=?", (target["id"],),fresh=True)


def _urgency(finding):
    result = assess(finding).model_dump(mode="json")
    return DECISIONS.index(result["decision_label"]),policy.RANK[policy.evaluate(finding,result)["focus"]]


def hold(finding, before):
    """Keep earlier published values when their change alone would lower the result.

    Upstream corrections can be wrong, and nobody here has confirmed them. A
    value published for the first time replaces a conservative default as usual.
    """
    changed = {}
    for field in PUBLISHED:
        old, new = before.get(field), getattr(finding.enrichment,field)
        if isinstance(old,list) and isinstance(new,list):
            if set(old)-set(new):
                changed[field] = sorted({*old,*new})
        elif old and old!=new:
            changed[field] = old
    best, held, top = finding, [], changed and _urgency(finding)
    # One at a time, so a correction that raises the result still applies.
    for fields in [[f] for f in changed]+([list(changed)] if len(changed)>1 else []):
        kept = finding.model_copy(deep=True)
        for field in fields:
            setattr(kept.enrichment,field,changed[field])
        level = _urgency(kept)
        if level>top:
            best, held, top = kept, [NAMES.get(f,f) for f in fields], level
    return best,held


def metrics(finding, own, evidence, held):
    """Which CVSS vector and CWE were used, where they came from and what NVD publishes now."""
    record = evidence.get("nvd",("",{}))[1]
    record = {} if record.get("status")=="Rejected" else record
    rows = []
    for field,name in (("nvd_cvss_vector","vector"),("cwe_ids","cwe")):
        used, published = getattr(finding.enrichment,field), record.get({"vector":"vector","cwe":"cwes"}[name]) or ""
        if isinstance(used,list):
            used, published = ", ".join(sorted(used)),", ".join(sorted(published))
        if used or published:
            source = "earlier record" if name in held else "triage run" if getattr(own,field) else "NVD feed"
            rows.append(dict(key=name,used=used,published=published,source=source,
                             differs=used!=published and bool(evidence.get("nvd"))))
    return rows


def refresh(c, feed, condition, args, fresh=False):
    """``fresh`` after a triage run, which has read the sources itself."""
    with db(feed) as source:
        for row in c.execute("SELECT * FROM watched WHERE enabled=1 AND "+condition, args):
            evidence = {name:(h,json.loads(body)) for name,h,body in source.execute(
                "SELECT source,hash,body FROM evidence WHERE current=1 AND cve=? "
                "AND source IN ('kev','nvd','cve','exploitdb')",(row["cve"],))}
            f = Finding.model_validate_json(row["raw"])
            prev = c.execute("SELECT signature,snapshot FROM history WHERE id=? ORDER BY seq DESC LIMIT 1",
                             (row["id"],)).fetchone()
            before = json.loads(prev[1]) if prev else {}
            e, own = f.enrichment, f.enrichment.model_copy(deep=True)
            if "kev" in evidence:
                e.in_cisa_kev = True
                e.kev_date_added = evidence["kev"][1]["added"]
            withdrawn = "kev" not in evidence and (before.get("withdrawn") or
                        "kev" in before.get("evidence",{}))
            if withdrawn:
                # Freeze the last historical assessment instead of inventing fresh evidence.
                # The current refs drop KEV; the snapshot explicitly carries the hold.
                f = Finding.model_validate(before["inputs"])
            if not withdrawn and "nvd" in evidence and evidence["nvd"][1].get("status")!="Rejected":
                record = evidence["nvd"][1]
                refs = record["poc"]
                # Fill what enrichment did not fetch; never replace its values.
                e.nvd_cvss_vector = e.nvd_cvss_vector or record.get("vector", "")
                e.cwe_ids = e.cwe_ids or record.get("cwes", [])
                e.exploit_references = sorted(set(e.exploit_references + refs))
            if not withdrawn and "exploitdb" in evidence:
                e.exploit_references = sorted(set(e.exploit_references + evidence["exploitdb"][1]["poc"]))
            if not withdrawn and "cve" in evidence and evidence["cve"][1]["ssvc"]:
                from .enrich.clients import _apply_vulnrichment
                _apply_vulnrichment(e,evidence["cve"][1]["ssvc"])
            held = []
            if before and not withdrawn and not fresh:
                f, held = hold(f,before["inputs"]["enrichment"])
            result = assess(f).model_dump(mode="json")
            if withdrawn:
                result["supplemental"]["kev"] = False
            inputs = f.model_dump(mode="json",exclude={"first_seen","triage"})
            refs = {k:v[0] for k,v in evidence.items()}
            signature = digest([inputs,refs,TREE,bool(withdrawn)]+([held] if held else []))
            if prev and signature == prev[0]:
                continue
            snapshot = dict(tree=TREE,inputs=inputs,evidence=refs,assessment=result,
                            withdrawn=bool(withdrawn),held=held,
                            metrics=[] if withdrawn else metrics(f,own,evidence,held),previous=before.get("assessment",{}).get("decision_path"),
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
        keys = {e[1] for e in events if e[2] in ("kev","nvd","cve","exploitdb")}
        if keys:
            refresh(c,feed,"cve IN ("+",".join("?" for _ in keys)+")",tuple(keys))
        if events:
            c.execute("UPDATE progress SET cursor=?", (events[-1][0],))
        return len(events)


LATEST = "SELECT max(seq) FROM history GROUP BY id"


def timeline(path,targets,latest=False,cve=None,ident=None,limit=None):
    """Assessments, newest first. ``limit`` counts versions per finding.

    The history grows with every feed change, so a page that lists findings must
    ask for ``latest`` only.
    """
    valid = {(t["id"],t.get("input_revision",0)):t["name"] for t in targets}
    with db(path) as c:
        where, args = "enabled=1", []
        for column,value in (("cve",cve),("watched.id",ident)):
            if value is not None:
                where += f" AND {column}=?"
                args.append(value)
        if latest:
            where += f" AND seq IN ({LATEST})"
        elif limit:
            where += (" AND seq IN (SELECT seq FROM (SELECT seq,row_number() OVER (PARTITION BY id ORDER BY seq DESC) n "
                      "FROM history WHERE id IN (SELECT id FROM watched WHERE cve=?)) WHERE n<=?)")
            args += [cve,limit]
        return [dict(id=r["id"],target_id=r["target"],target=valid[(r["target"],r["revision"])],cve=r["cve"],
                     at=r["at"],**json.loads(r["snapshot"]))
                for r in c.execute("SELECT * FROM watched JOIN history ON history.id=watched.id "
                                   "WHERE "+where+" ORDER BY seq DESC",args)
                if (r["target"],r["revision"]) in valid]


def versions(path,cve):
    """How many assessments each finding of a CVE has."""
    with db(path) as c:
        return dict(c.execute("SELECT id,count(*) FROM history WHERE id IN "
                              "(SELECT id FROM watched WHERE enabled=1 AND cve=?) GROUP BY id",(cve,)).fetchall())
