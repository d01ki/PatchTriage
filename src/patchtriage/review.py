"""Analyst confirmation and presentation. No automatic AI-to-policy conversion."""
import json
from datetime import datetime

from . import policy
from .models import Finding
from .monitor import UTC, db, dump
from .ssvc import assess
from .watch import refresh, setup


def prepare(path):
    setup(path)
    with db(path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS reviews(
          seq INTEGER PRIMARY KEY, id TEXT, at TEXT, disposition TEXT,
          evidence TEXT, field TEXT, value TEXT, previous_at TEXT)""")


        if "code_path" not in {r[1] for r in c.execute("PRAGMA table_info(reviews)")}:
            c.execute("ALTER TABLE reviews ADD COLUMN code_path TEXT DEFAULT 'unknown'")


def confirm(path, feed, ident, last_at, disposition, evidence, valid, field="", value="", code_path="unknown"):
    if code_path not in {"unknown","called","not_called"}:
        raise ValueError("invalid call path")
    if disposition not in {"unknown","possible","reachable","unreachable"}:
        raise ValueError("invalid reachability")
    if not isinstance(evidence,str) or not 1 <= len(evidence.strip()) <= 500:
        raise ValueError("record the environment evidence")
    if field not in ("","automatable") or (field and value not in ("yes","no")):
        raise ValueError("edit asset exposure in Assets")
    prepare(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM watched WHERE id=? AND enabled=1",(ident,)).fetchone()
        latest = c.execute("SELECT at FROM history WHERE id=? ORDER BY seq DESC LIMIT 1",
                           (ident,)).fetchone()
        if not row or not latest or last_at!=latest[0] or (row["target"],row["revision"]) not in valid:
            raise ValueError("reload the latest finding")
        raw = json.loads(row["raw"])
        if field:
            raw["ssvc_inputs"][field] = value
            c.execute("UPDATE watched SET raw=? WHERE id=?",(dump(raw),ident))
            refresh(c,feed,"id=?",(ident,))
        c.execute("INSERT INTO reviews VALUES(NULL,?,?,?,?,?,?,?,?)",
                  (ident,datetime.now(UTC).isoformat(),disposition,evidence.strip(),field,value,last_at,code_path))


def outcomes(inputs):
    """The SSVC decision for each Automatable answer, so a review shows its effect first."""
    result = {}
    for value in ("yes","no"):
        finding = Finding.model_validate(inputs)
        finding.ssvc_inputs["automatable"] = value
        result[value] = assess(finding).decision_label
    return result


def project(path, rows, detail=False):
    prepare(path)
    with db(path) as c:
        notes = {r["id"]:dict(r) for r in c.execute("SELECT * FROM reviews ORDER BY seq")}
        discovered = dict(c.execute("SELECT id,at FROM discovered").fetchall())
    result = []
    seen = set()
    for row in rows:
        a = row["assessment"]
        note = notes.get(row["id"],{})
        latest = row["id"] not in seen
        seen.add(row["id"])
        current = latest and note.get("at","")>=row["at"]
        reach = note["disposition"] if current else "unknown"
        result.append(dict(id=row["id"],target_id=row["target_id"],target=row["target"],cve=row["cve"],at=row["at"],
            discovered=discovered.get(row["id"],""),
            package=row["inputs"]["package"]["name"], version=row["inputs"]["package"]["version"],
            kev=bool(a["supplemental"]["kev"]),
            poc=bool(row["inputs"]["enrichment"].get("exploit_references")
                     or a["exploitation"]["value"] == "public_poc"),
            decision=a["decision_label"],path=a["decision_path"], previous=row["previous"],
            reason=row["reason"],latest=latest,reach=reach,withdrawn=row["withdrawn"],
            exposure=row["inputs"]["asset"]["system_exposure"],
            code_path=note.get("code_path","unknown") if current else "unknown",
            evidence=note.get("evidence","") if current else "",
            review=bool(a["needs_confirmation"] or row["withdrawn"] or reach in ("unknown","possible") or not current or note.get("code_path")=="unknown"),
            missing=a["needs_confirmation"],refs=row["evidence"],
            policy=policy.evaluate(Finding.model_validate(row["inputs"]),a) if latest else None))
        if detail:
            result[-1]["points"] = [
                dict(key=key, label=a[key]["label"], source=a[key]["source"],
                     confidence=a[key]["confidence"], evidence=a[key]["evidence"],
                     confirm=a[key]["needs_confirmation"])
                for key in ("exploitation", "system_exposure", "automatable", "human_impact",
                            "mission_impact", "safety_impact")]
            if latest and not row["withdrawn"]:
                result[-1]["outcomes"] = outcomes(row["inputs"])
            result[-1].update(rationale=a["rationale"], tree=row["tree"], reviewed_at=note.get("at", "") if current else "")
    return result
