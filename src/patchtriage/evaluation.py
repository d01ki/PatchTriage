"""One evaluation of a finding for the console, reports and background work.

It adds to the stored SSVC result: does the CVE apply to this build, which
input can reach it, and in which order to look at it. Inputs and results are
kept together, so ``replay`` can repeat them later without a network or AI.
"""
import json
from datetime import datetime, timedelta

from . import applicability, deployment, policy, reachability, review, vex, watch
from .models import Finding, normalize_ecosystem, parse_purl
from .monitor import UTC, db, digest, dump
from .ssvc import assess

RULES = "1"  # raise it when applicability, reachability or this file gives other results
REACH = ("reachable", "possible", "unknown", "unreachable")


def setup(path):
    review.prepare(path)
    deployment.setup(path)
    vex.setup(path)
    applicability.setup(path)
    with db(path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS contexts(seq INTEGER PRIMARY KEY,id TEXT,signature TEXT,at TEXT,snapshot TEXT);
        CREATE INDEX IF NOT EXISTS context_latest ON contexts(id,seq);
        CREATE TABLE IF NOT EXISTS profiles(version INTEGER PRIMARY KEY,at TEXT,by TEXT,body TEXT);
        """)


# ---------------------------------------------------------- organization policy
def profile(path):
    """The last valid settings of the organization, or the built-in criteria."""
    setup(path)
    with db(path) as c:
        for r in c.execute("SELECT * FROM profiles ORDER BY version DESC"):
            try:
                body = json.loads(r["body"])
            except ValueError:
                continue
            if not policy.profile_errors(body):
                return dict(version=r["version"], classes=body, at=r["at"], by=r["by"])
    return dict(policy.DEFAULT_PROFILE, at="", by="")


def save_profile(path, classes, by, seen):
    errors = policy.profile_errors(classes)
    if not isinstance(by, str) or not 1 <= len(by.strip()) <= 100:
        errors.append("Enter who changes the settings")
    if errors:
        raise deployment.Invalid(errors)
    setup(path)
    with db(path) as c:
        newest = c.execute("SELECT coalesce(max(version),0) FROM profiles").fetchone()[0]
    now = profile(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        last = c.execute("SELECT coalesce(max(version),0) FROM profiles").fetchone()[0]
        if seen != now["version"] or last != newest:
            raise deployment.Stale("The settings were changed after this page was opened. Reload and try again.")
        if classes == now["classes"]:
            return now["version"]
        c.execute("INSERT INTO profiles VALUES(?,?,?,?)", (last + 1, datetime.now(UTC).isoformat(), by.strip(), dump(classes)))
        return last + 1


# ------------------------------------------------------------------ evaluation
def _later(at, days):
    return (datetime.fromisoformat(at) + timedelta(days=days)).isoformat()


def compute(inputs, at):
    """The result for stored inputs. A pure function: no database, clock, network or model."""
    subject, facts = inputs["subject"], inputs["facts"]
    reach = reachability.evaluate(facts, subject["product"], at)
    applies = applicability.evaluate(subject, facts, inputs["statements"], inputs["decision"], at,
                                     called=inputs["review"]["code_path"] == "called")
    finding = Finding.model_validate(inputs["finding"])
    result = assess(finding).model_dump(mode="json")
    if inputs["withdrawn"]:
        result["supplemental"]["kev"] = False
    order = policy.evaluate(finding, result, inputs["profile"])
    clash = list(applies["conflicts"])
    if inputs["review"]["reach"] == "unreachable" and reach["overall"] in ("reachable", "possible"):
        clash.append("The review says unreachable, and a recorded route can reach the function")
    wanted, offer = reachability.exposure(reach), None
    now = result["system_exposure"]
    if wanted and (wanted[0] != now["value"] or now["needs_confirmation"]):
        other = finding.model_copy(deep=True)
        other.asset.system_exposure = wanted[0]
        offer = dict(value=wanted[0], current=now["value"], confirmed=not now["needs_confirmation"], reason=wanted[1],
                     before=result["decision_label"], after=assess(other).decision_label)
    return dict(applicability=applies, reachability=reach, policy=order, conflicts=clash, exposure_offer=offer,
                decision=result["decision_label"], path=result["decision_path"])


def subject(row, target, subjects, records):
    """What exactly is assessed: one component version in one build of one asset."""
    package = row["inputs"]["package"]
    return dict(cve=row["cve"], aliases=sorted({row["inputs"]["vuln_id"], *row["inputs"]["aliases"]} - {row["cve"]}),
                component=dict({k: package.get(k) or "" for k in ("name", "version", "ecosystem", "purl", "fixed_version",
                                                                  "version_source")}, fixes=package.get("fixed_version_candidates") or []),
                product=deployment.product((records.get(target["id"]) or (0, "", None))[2], subjects.get(target["id"])),
                sbom=str(target.get("source_sha256") or ""))


def rank(row):
    """Order of the queue: SSVC first, then attention, then stable facts."""
    return (-watch.DECISIONS.index(row["decision"]), -policy.RANK[row["policy"]["focus"]], not row["kev"], not row["poc"],
            REACH.index(row["reach"]), [-ord(ch) for ch in row["cve"]], row["id"])


def attach(path, targets, raw, rows, now=None):
    """Complete projected rows with the evaluation of their latest version.

    ``raw`` are the snapshots behind ``rows`` in the same order. Ends decisions
    whose basis is gone, and stores a new context only when something changed.
    """
    now = now or datetime.now(UTC)
    at = now.isoformat()
    setup(path)
    by_id = {t["id"]: t for t in targets}
    records, subjects, docs = deployment.latest(path), deployment.subjects(path), vex.documents(path)
    decided, settings = applicability.decisions(path), profile(path)
    approved = {d["hash"] for d in docs if d["state"] == "approved"}
    with db(path) as c:
        stored = {r["id"]: (r["signature"], r["at"]) for r in c.execute(
            "SELECT id,signature,at FROM contexts WHERE seq IN (SELECT max(seq) FROM contexts GROUP BY id)")}
        first = dict(c.execute("SELECT id,min(at) FROM history GROUP BY id").fetchall())
    fresh, closing = [], []
    for source, row in zip(raw, rows):
        if not row["latest"]:
            continue
        target = by_id[row["target_id"]]
        unit = subject(source, target, subjects, records)
        revision, _, record = records.get(target["id"]) or (0, "", None)
        facts = deployment.relevant(record, unit["component"], row["cve"])
        past = decided.get(row["id"], [])
        active = next((d for d in reversed(past) if d["state"] == "active"), None)
        inputs = dict(subject=unit, facts=facts, statements=vex.related(docs, unit), decision=active,
                      review=dict(reach=row["reach"], code_path=row["code_path"]), finding=source["inputs"],
                      withdrawn=source["withdrawn"], profile={k: settings[k] for k in ("version", "classes")})
        result = compute(inputs, at)
        if active:
            why = applicability.ended(active, result["applicability"], unit, at, approved)
            if why:
                closing.append((active["seq"], why))
                active.update(state="reopened", closed=at, why=why)
                inputs["decision"] = None
                result = compute(inputs, at)
                active = None
        _fill(row, result, active, past, revision, first.get(row["id"], row["at"]), at)
        package = unit["component"]
        row.update(sources=facts["evidence"], product=unit["product"], ecosystem=normalize_ecosystem(package["ecosystem"]), component_purl=package["purl"] if not package["purl"] or parse_purl(package["purl"])[3]
                   or not package["version"] else package["purl"].partition("?")[0] + "@" + package["version"])
        known = bool(facts["routes"] or facts["components"] or inputs["statements"] or past
                     or settings["classes"].get(result["policy"]["class"]) or unit["product"]["source"] == "asset details")
        # The number of the settings alone changes nothing, so it adds no entry.
        signature = digest([RULES, watch.TREE, policy.VERSION, row["at"],
                            {k: v for k, v in inputs.items() if k not in ("finding", "profile")},
                            dict(result, policy=dict(result["policy"], profile=0))])
        if (known or row["id"] in stored) and stored.get(row["id"], ("",))[0] != signature:
            fresh.append((row["id"], signature, at, dump(dict(
                rules=RULES, tree=watch.TREE, policy=policy.VERSION, profile=settings["version"], deployment=revision,
                finding_at=row["at"], evidence=source["evidence"], inputs=inputs, result=result,
                rank=rank(row)[:5]))))
    if fresh or closing:
        with db(path) as c:
            c.execute("BEGIN IMMEDIATE")
            for seq, why in closing:
                applicability.close(c, seq, why, now)
            for entry in fresh:
                # Another page may have stored the same result in the meantime.
                last = c.execute("SELECT signature FROM contexts WHERE id=? ORDER BY seq DESC LIMIT 1", entry[:1]).fetchone()
                if not last or last["signature"] != entry[1]:
                    c.execute("INSERT INTO contexts(id,signature,at,snapshot) VALUES(?,?,?,?)", entry)
    for n, row in enumerate(sorted((r for r in rows if r["latest"]), key=rank)):
        row["rank"] = n
    return rows


def _fill(row, result, active, past, revision, since, at):
    out = active if active and active["status"] in applicability.OUT else None
    notices = applicability.notices(active, row["kev"]) if out else []
    days = result["policy"]["review_days"]
    due = _later(row.get("reviewed_at") or since, days) if days else ""
    reopened = past[-1] if past and past[-1]["state"] == "reopened" else None
    row.update(applicability=result["applicability"], reachability=result["reachability"], policy=result["policy"],
               conflicts=result["conflicts"], exposure_offer=result["exposure_offer"], deployment=revision,
               excluded=dict(out, notices=notices) if out else None, decisions=past, decision_seq=past[-1]["seq"] if past else 0,
               due=due, overdue=bool(due and due <= at), reopened=reopened)
    if out:
        row["review"] = bool(notices)
    elif result["conflicts"] or reopened or row["overdue"]:
        row["review"] = True


def rows(path, targets, detail=False, now=None, **chosen):
    """Findings of a workspace with their complete evaluation, newest version first."""
    raw = watch.timeline(path, targets, **chosen)
    return attach(path, targets, raw, review.project(path, raw, detail), now)


CAUSES = {"subject": "product, build or SBOM", "facts": "asset details", "statements": "VEX documents", "decision": "analyst decision",
          "review": "review", "finding": "public evidence or asset context", "withdrawn": "KEV", "profile": "organization settings"}


def changes(path, ident, limit=50):
    """What changed in the evaluation of one finding, newest first."""
    setup(path)
    with db(path) as c:
        found = c.execute("SELECT at,snapshot FROM contexts WHERE id=? ORDER BY seq DESC LIMIT ?", (ident, limit + 1)).fetchall()
    result, snapshots = [], [json.loads(r["snapshot"]) for r in found]
    for r, s, old in zip(found[:limit], snapshots, [*snapshots[1:], None]):
        causes = [text for k, text in CAUSES.items() if old and old["inputs"][k] != s["inputs"][k]]
        result.append(dict(causes=causes or ["passage of time" if old else "first record"],at=r["at"], applicability=s["result"]["applicability"]["label"], decision=s["result"]["decision"],
                           reachability=s["result"]["reachability"]["overall"], focus=s["result"]["policy"]["focus_label"],
                           deployment=s["deployment"], profile=s["profile"], rules=s["rules"],
                           excluded=bool(s["inputs"]["decision"] and s["inputs"]["decision"]["status"] in applicability.OUT)))
    return result


# ------------------------------------------------------------------- decisions
def decide(path, targets, body, now=None):
    """Record what a person decided about one finding. An outdated page is refused."""
    now = now or datetime.now(UTC)
    raw = watch.timeline(path, targets, latest=True, ident=body.get("id"))
    if not raw:
        raise deployment.Stale("The finding changed after this page was opened. Reload and try again.")
    row = attach(path, targets, raw, review.project(path, raw), now)[0]
    fields = applicability.check(body, row["applicability"], now)
    subjects, records = deployment.subjects(path), deployment.latest(path)
    target = next(t for t in targets if t["id"] == row["target_id"])
    condition = applicability.conditions(subject(raw[0], target, subjects, records), row["kev"])
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        _unchanged(c, row, body, records)
        applicability.store(c, row, fields, condition, now)


def _unchanged(c, row, body, records):
    """Inside the write lock: nothing that the person saw has changed since."""
    seq = c.execute("SELECT coalesce(max(seq),0) FROM determinations WHERE id=?", (row["id"],)).fetchone()[0]
    at = c.execute("SELECT at FROM history WHERE id=? ORDER BY seq DESC LIMIT 1", (row["id"],)).fetchone()[0]
    revision = c.execute("SELECT coalesce(max(revision),0) FROM deployments WHERE target=?", (row["target_id"],)).fetchone()[0]
    used = (records.get(row["target_id"]) or (0,))[0]
    if (seq, at, revision, revision) != (body.get("seen"), body.get("at"), body.get("deployment"), used):
        raise deployment.Stale("The finding changed after this page was opened. Reload and try again.")


def reopen(path, ident, seq, why, now=None):
    if not isinstance(why, str) or not 1 <= len(why.strip()) <= 300:
        raise applicability.Refused("Enter why it is reopened")
    setup(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT id FROM determinations WHERE seq=? AND id=?", (seq, ident)).fetchone()
        if not row or not applicability.close(c, seq, [why.strip()], now or datetime.now(UTC)):
            raise deployment.Stale("The exclusion changed after this page was opened. Reload and try again.")


def excluded(path, targets):
    """Every exclusion ever approved, newest first, also of findings that are gone."""
    names = {t["id"]: t["name"] for t in targets}
    with db(path) as c:
        raw = {r["id"]: json.loads(r["raw"])["package"] for r in c.execute("SELECT id,raw FROM watched")}
        live = {r["id"] for r in c.execute("SELECT id,target,revision FROM watched WHERE enabled=1")
                if (r["target"], r["revision"]) in {(t["id"], t.get("input_revision", 0)) for t in targets}}
    found = []
    for past in applicability.decisions(path).values():
        for d in past:
            if d["status"] not in applicability.OUT or d["target"] not in names:
                continue
            package = raw.get(d["id"], {})
            gone = d["state"] == "active" and d["id"] not in live
            found.append(dict(d, target=names[d["target"]], target_id=d["target"], package=package.get("name", ""),
                              version=package.get("version", ""), state="not_current" if gone else d["state"],
                              why=["The asset has no current triage result with this version"] if gone else d["why"]))
    return sorted(found, key=lambda d: -d["seq"])


def export(path, targets, author, open_ids=(), now=None):
    """(OpenVEX text, findings left out with the reason)."""
    now = now or datetime.now(UTC)
    items, left = [], []
    for row in rows(path, targets, latest=True, now=now):
        chosen = row["id"] in open_ids
        if not row["excluded"] and not chosen:
            continue
        component, product = row["component_purl"], row["product"]
        label = f"{row['cve']} on {row['target']}"
        if not component:
            left.append(f"{label}: the component has no package URL")
        elif not (product["digest"] or product["purl"] and product["version"]):
            left.append(f"{label}: the product of this asset is not recorded")
        elif row["excluded"]:
            d = row["excluded"]
            vendors = sorted({b["issuer"] for b in d["basis"]["candidates"] if b["source"] == "vex"})
            notes = f"Approved by {d['approver']} on {d['at'][:10]}. Review again by {d['expires'][:10]}."
            if vendors:
                notes += " Based on a VEX document issued by " + ", ".join(vendors) + "."
            texts = dict(status_notes=notes)
            if d["status"] == "not_affected":
                texts.update(justification=d["justification"], impact_statement=d["evidence"])
            items.append((row["cve"], component, product, d["status"], texts))
        else:
            items.append((row["cve"], component, product, "under_investigation",
                          dict(status_notes=f"Local assessment: {row['applicability']['label']}")))
    return vex.export(items, author, now), left


def preview_profile(path, targets, classes):
    """Findings whose place in the queue would change. Nothing is stored."""
    errors = policy.profile_errors(classes)
    if errors:
        raise deployment.Invalid(errors)
    raw = watch.timeline(path, targets, latest=True)
    before = attach(path, targets, raw, review.project(path, raw))
    found = []
    for source, row in zip(raw, before):
        new = policy.evaluate(Finding.model_validate(source["inputs"]), source["assessment"], dict(version=-1, classes=classes))
        old = row["policy"]
        if (new["focus"], new["review_days"]) != (old["focus"], old["review_days"]) and not row["excluded"]:
            found.append(dict(id=row["id"], cve=row["cve"], target=row["target"], package=row["package"], decision=row["decision"],
                              before=old["focus_label"], after=new["focus_label"], days=[old["review_days"], new["review_days"]]))
    return found


# --------------------------------------------------------------------- replay
def replay(path):
    """Repeat every stored decision and evaluation from its own inputs.

    Returns (number repeated, differences). Reads one local file only.
    """
    setup(path)
    count, wrong = 0, []
    with db(path) as c:
        for kind, query, repeat in (("decision", "SELECT seq,snapshot FROM history ORDER BY seq", _repeat_decision),
                                    ("evaluation", "SELECT seq,at,snapshot FROM contexts ORDER BY seq", _repeat_context)):
            for r in c.execute(query):
                try:
                    difference = repeat(r, json.loads(r["snapshot"]))
                except (ValueError, KeyError, TypeError, AttributeError) as exc:
                    difference = f"cannot be repeated ({type(exc).__name__}), its stored inputs are incomplete"
                if difference is not None:
                    count += 1
                if difference:
                    wrong.append(f"{kind} {r['seq']}: {difference}")
    return count, wrong


def _repeat_decision(_row, s):
    """A difference, "" for none, or None for a record of another table version."""
    if s["tree"] != watch.TREE:
        return None
    result, old = assess(Finding.model_validate(s["inputs"])).model_dump(mode="json"), s["assessment"]
    same = (result["decision"], result["decision_path"]) == (old["decision"], old["decision_path"])
    return "" if same else f"{old['decision_path']} became {result['decision_path']}"


def _repeat_context(row, s):
    if (s["rules"], s["tree"], s["policy"]) != (RULES, watch.TREE, policy.VERSION):
        return None
    return "" if json.loads(dump(compute(s["inputs"], row["at"]))) == s["result"] else "result differs"
