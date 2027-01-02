"""Console actions for asset details, VEX, exclusions, settings and reports.

Each answer names every problem, so the page can show it next to the form. The
messages contain only what the user of this workspace entered.
"""
from datetime import datetime

from .. import applicability, deployment, evaluation, monitor, targets, vex

ERRORS = (deployment.Invalid, deployment.Stale, vex.Invalid, vex.Stale, applicability.Refused)
SLIM = ("status", "label")


def asset(workspace, path, ident):
    """Everything the editor of one asset needs."""
    target = targets.get_target(ident, workspace)
    if not target:
        raise ValueError("no such asset")
    revision, at, record = deployment.latest(path).get(ident) or (0, "", None)
    subject = deployment.subjects(path).get(ident)
    rows = [r for r in evaluation.rows(path, targets.load_targets(workspace), latest=True) if r["target_id"] == ident]
    return dict(id=ident, name=target["name"], revision=revision, at=at, record=record,
                product=deployment.product(record, subject), sbom=(subject or {}).get("product", {}),
                packages=sorted({(r["package"], r["component_purl"]) for r in rows}),
                findings=[slim(r) for r in rows])


def slim(row):
    """A list needs the result, not every statement and route behind it."""
    a, r = row["applicability"], row["reachability"]
    return dict(row, applicability={k: a[k] for k in SLIM} | dict(
                    ready=len(a["candidates"]), gaps=len(a["gaps"]), documents=sorted({s["document"] for s in a["statements"]
                                                                                     if s["level"] != "other"})),
                reachability={k: r[k] for k in ("overall", "collected", "origins", "facts")}, decisions=[], sources=[])


def documents(path, rows):
    """Stored documents with the findings they match, without their full text."""
    found = []
    for d in vex.documents(path):
        hits = [(r, s) for r in rows for s in r["applicability"]["statements"] if s["document"] == d["hash"]]
        found.append(dict({k: v for k, v in d.items() if k != "statements"}, statements=len(d["statements"]),
                          matches=[_hit(r, s) for r, s in hits[:200]], more=max(0, len(hits) - 200),
                          assets=len({r["target_id"] for r, s in hits if s["level"] == "exact"})))
    return found


def _hit(row, s):
    offer = next((c["key"] for c in row["applicability"]["candidates"] if c["key"] == s["key"]), "")
    return dict(id=row["id"], cve=row["cve"], target=row["target"], package=row["package"], version=row["version"],
                level=s["level"], why=s["why"], status=s["status"], justification=s["justification"], candidate=offer,
                at=row["at"], seen=row["decision_seq"], deployment=row["deployment"], excluded=bool(row["excluded"]))


def preview(path, assets, text):
    """What a document would match. Nothing is stored."""
    import hashlib
    parsed = vex.parse(text)
    document = dict(parsed, hash=hashlib.sha256(text.encode()).hexdigest(), state="pending")
    subjects, records = deployment.subjects(path), deployment.latest(path)
    from .. import review, watch
    raw = watch.timeline(path, assets, latest=True)
    rows = evaluation.attach(path, assets, raw, review.project(path, raw))
    by_id = {t["id"]: t for t in assets}
    hits = [_hit(row, s) for source, row in zip(raw, rows)
            for s in vex.related([document], evaluation.subject(source, by_id[row["target_id"]], subjects, records))]
    return dict({k: v for k, v in document.items() if k != "statements"}, statements=len(parsed["statements"]),
                matches=hits[:200], more=max(0, len(hits) - 200),
                assets=len({h["target"] for h in hits if h["level"] == "exact"}))


def exclude(path, assets, body):
    """One decision, or the same decision for several exact matches of a document."""
    items = body.get("items")
    if items is None:
        evaluation.decide(path, assets, body)
        return dict(ok=True, saved=1)
    if not isinstance(items, list) or not 1 <= len(items) <= 200 or not all(isinstance(i, dict) for i in items):
        raise applicability.Refused("Choose between 1 and 200 findings")
    saved, errors = 0, []
    shared = {k: v for k, v in body.items() if k != "items"}
    for item in items:
        try:
            evaluation.decide(path, assets, {**shared, **item})
            saved += 1
        except ERRORS as exc:
            errors.append(str(exc))
    return dict(ok=not errors, saved=saved, errors=sorted(set(errors)))


def report(path, assets, kind):
    from ..report.evidence import render_html, render_json
    rows = evaluation.rows(path, assets, detail=True, latest=True)
    data = dict(at=datetime.now(monitor.UTC).isoformat(), rows=rows, excluded=evaluation.excluded(path, assets),
                profile=evaluation.profile(path), changes={r["id"]: evaluation.changes(path, r["id"]) for r in rows})
    return render_html(data) if kind == "html" else render_json(data)


ACTIONS = ("deployment", "vex_add", "vex_decide", "exclude", "reopen", "policy", "vex_export", "report")


def update(workspace, path, body):
    assets = targets.load_targets(workspace)
    evaluation.setup(path)
    action, check = body["action"], body.get("check") is True
    try:
        if action == "deployment":
            if body.get("target") not in {t["id"] for t in assets}:
                raise deployment.Stale("The asset was removed")
            if check:
                deployment.validate(body.get("data"))
                return dict(ok=True)
            if type(body.get("seen")) is not int:
                raise deployment.Stale("Reload the page and try again")
            return dict(ok=True, revision=deployment.save(path, body["target"], body.get("data"), body["seen"]))
        if action == "vex_add":
            if check:
                return dict(ok=True, document=preview(path, assets, body.get("text")))
            return dict(ok=True, hash=vex.add(path, body.get("text")))
        if action == "vex_decide":
            vex.decide(path, body.get("hash"), body.get("approve") is True, body.get("by"), body.get("source", ""),
                       body.get("note", ""), body.get("seen"))
            return dict(ok=True)
        if action == "exclude":
            return exclude(path, assets, body)
        if action == "reopen":
            evaluation.reopen(path, body.get("id"), body.get("seq"), body.get("why"))
            return dict(ok=True)
        if action == "policy":
            if check:
                return dict(ok=True, changes=evaluation.preview_profile(path, assets, body.get("classes")))
            return dict(ok=True, version=evaluation.save_profile(path, body.get("classes"), body.get("by"), body.get("seen")))
        if action == "vex_export":
            chosen = body.get("open") or []
            if not isinstance(chosen, list):
                raise vex.Invalid(["Choose findings from the list"])
            text, left = evaluation.export(path, assets, body.get("author"), chosen)
            return dict(ok=True, text=text, left=left)
        return dict(ok=True, text=report(path, assets, body.get("kind")))
    except ERRORS as exc:
        return dict(ok=False, errors=getattr(exc, "errors", None) or [str(exc)])
