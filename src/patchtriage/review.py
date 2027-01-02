"""Analyst confirmation and presentation. No automatic AI-to-policy conversion."""
import json
from datetime import datetime

from . import policy
from .models import Finding
from .monitor import UTC, db, dump
from .research import _plain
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
        # The suggestion an analyst started from, apart from the analyst's own evidence.
        c.execute("""CREATE TABLE IF NOT EXISTS adoptions(
          review INTEGER, run INTEGER, note INTEGER, body TEXT, PRIMARY KEY(review,run,note))""")


class Conflict(ValueError):
    """Another review was saved after this page was opened."""
    def __init__(self, record):
        super().__init__("another review was saved first")
        self.record = record


def _conflict(c, ident, seen):
    newest = c.execute("SELECT * FROM reviews WHERE id=? ORDER BY seq DESC LIMIT 1",(ident,)).fetchone()
    latest = c.execute("SELECT at,snapshot FROM history WHERE id=? ORDER BY seq DESC LIMIT 1",(ident,)).fetchone()
    if newest and latest and newest["seq"]!=seen:
        raise Conflict(dict(seq=newest["seq"],saved=newest["at"],at=latest["at"],reach=newest["disposition"],
                            code_path=newest["code_path"],auto=newest["value"],evidence=newest["evidence"],
                            decision=json.loads(latest["snapshot"])["assessment"]["decision_label"]))


def conflicting(path, ident, seen):
    prepare(path)
    with db(path) as c:
        _conflict(c,ident,seen)


def only_quotes(evidence, notes):
    """Whether the evidence is nothing but text of the adopted suggestion."""
    text = _plain(evidence).strip("\"'“”‘’.,;:!? ")
    return any(not text or text in _plain(n[k]) for n in notes for k in ("quote","value"))


def confirm(path, feed, ident, last_at, disposition, evidence, valid, field="", value="", code_path="unknown",
            adopted=(), seen=None):
    """Record what an analyst found out. ``adopted`` are notes from ``research.adopt``.

    ``seen`` is the last review the analyst saw (0 for none). A newer one raises
    Conflict, because it may not have changed the finding itself.
    """
    if code_path not in {"unknown","called","not_called"}:
        raise ValueError("invalid call path")
    if disposition not in {"unknown","possible","reachable","unreachable"}:
        raise ValueError("invalid reachability")
    if not isinstance(evidence,str) or not 1 <= len(evidence.strip()) <= 500:
        raise ValueError("record the environment evidence")
    if field not in ("","automatable") or (field and value not in ("yes","no")):
        raise ValueError("edit asset exposure in Assets")
    for note in adopted:
        if (note["field"],note["value"]) not in {("automatable",value),("reachability",disposition)}:
            raise ValueError("the suggestion differs from the review")
    if adopted and only_quotes(evidence,adopted):
        raise ValueError("a quote alone is not environment evidence")
    prepare(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM watched WHERE id=? AND enabled=1",(ident,)).fetchone()
        latest = c.execute("SELECT at,snapshot FROM history WHERE id=? ORDER BY seq DESC LIMIT 1",
                           (ident,)).fetchone()
        if seen is not None:
            _conflict(c,ident,seen)
        if not row or not latest or last_at!=latest[0] or (row["target"],row["revision"]) not in valid:
            raise ValueError("reload the latest finding")
        raw = json.loads(row["raw"])
        if field and json.loads(latest["snapshot"])["withdrawn"]:
            # It would have no effect now and appear later, when the CVE is listed again.
            raise ValueError("inputs are held while the KEV entry is removed")
        if field:
            raw["ssvc_inputs"][field] = value
            c.execute("UPDATE watched SET raw=? WHERE id=?",(dump(raw),ident))
            refresh(c,feed,"id=?",(ident,))
        seq = c.execute("INSERT INTO reviews VALUES(NULL,?,?,?,?,?,?,?,?)",
                        (ident,datetime.now(UTC).isoformat(),disposition,evidence.strip(),field,value,last_at,
                         code_path)).lastrowid
        for note in adopted:
            c.execute("INSERT INTO adoptions VALUES(?,?,?,?)",(seq,note["run"],note["index"],dump(note)))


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
        past, adopted = {}, {}
        if detail:
            for r in c.execute("SELECT * FROM adoptions ORDER BY rowid"):
                adopted.setdefault(r["review"],[]).append(dict(json.loads(r["body"]),run=r["run"],note=r["note"]))
            for r in c.execute("SELECT * FROM reviews ORDER BY seq DESC"):
                past.setdefault(r["id"],[]).append(dict(r,adopted=adopted.get(r["seq"],[])))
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
            discovered=discovered.get(row["id"],""),review_seq=note.get("seq",0),
            package=row["inputs"]["package"]["name"], version=row["inputs"]["package"]["version"],
            kev=bool(a["supplemental"]["kev"]),
            poc=bool(row["inputs"]["enrichment"].get("exploit_references")
                     or a["exploitation"]["value"] == "public_poc"),
            decision=a["decision_label"],path=a["decision_path"], previous=row["previous"],
            reason=row["reason"],latest=latest,reach=reach,withdrawn=row["withdrawn"],
            exposure=row["inputs"]["asset"]["system_exposure"],
            code_path=note.get("code_path","unknown") if current else "unknown",
            evidence=note.get("evidence","") if current else "",
            held=row.get("held",[]),metrics=row.get("metrics",[]),
            review=bool(a["needs_confirmation"] or row.get("held") or row["withdrawn"] or reach in ("unknown","possible") or not current or note.get("code_path")=="unknown"),
            missing=a["needs_confirmation"],editable=not row["withdrawn"],refs=row["evidence"],
            policy=policy.evaluate(Finding.model_validate(row["inputs"]),a) if latest else None))
        if detail:
            result[-1]["reviews"] = past.get(row["id"],[]) if latest else []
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
