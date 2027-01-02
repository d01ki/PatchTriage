"""What the decision code returned before applicability and reachability existed.

``python tests/baseline.py`` prints the current values. tests/fixtures/baseline.json
was written by commit 6a50a96 and must not be regenerated to make a test pass.
"""
import json
import sqlite3
import tempfile
from importlib import resources
from itertools import product
from pathlib import Path
from unittest.mock import patch

from patchtriage import monitor, policy, review, watch
from patchtriage.assess import assess as run
from patchtriage.models import Finding
from patchtriage.ssvc import (Automatable, Exploitation, HumanImpact, MissionImpact, SafetyImpact, SystemExposure, assess,
                              derive_human_impact)

FILE = Path(__file__).parent / "fixtures" / "baseline.json"
DATABASE = Path(__file__).parent / "fixtures" / "decisions_before.sql"
TARGET = dict(id="aaaaaaaaaaaa", name="old-asset", input_revision=3)


def finding(exploitation="none", exposure="unknown", automatable="", mission="unknown", safety="unknown", **more):
    inputs = {"exploitation": exploitation}
    if automatable:
        inputs["automatable"] = automatable
    return Finding(key="k", vuln_id="CVE-2026-1000", package={"name": "demo", "version": "1.0", "ecosystem": "npm",
                                                             "purl": "pkg:npm/demo@1.0"},
                   asset={"identifier": "asset", "system_exposure": exposure, "mission_impact": mission,
                          "safety_impact": safety}, ssvc_inputs=inputs, **more)


def combinations():
    pairs = {}
    for mission, safety in product(MissionImpact, SafetyImpact):
        pairs.setdefault(derive_human_impact(mission, safety), (mission.value, safety.value))
    rows = {}
    for e, x, a, h in product(Exploitation, SystemExposure, Automatable, HumanImpact):
        result = assess(finding(e.value, x.value, a.value, *pairs[h]))
        rows["/".join((e.value, x.value, a.value, h.value))] = [result.decision.value, result.decision_path]
    return rows


def focus():
    return {"/".join(map(str, key)): list(policy.focus(*key)) for key in product(
        policy.CLASSES, [e.value for e in Exploitation], [x.value for x in SystemExposure], (True, False),
        [m.value for m in MissionImpact], (True, False))}


def demo():
    data = resources.files("patchtriage") / "data"
    snapshot = {name: json.loads((data / f"demo_{name}.json").read_text(encoding="utf-8"))
                for name in ("epss", "kev", "nvd", "vulnrichment")}
    result = run([data / "fixtures" / n for n in ("trivy_sample.json", "grype_sample.json")],
                 inventory=data / "demo_assets.yaml", snapshot=snapshot, provider_status="complete")
    return dict(findings=[[f.key, f.vuln_id, f.triage["ssvc"]["decision"], f.triage["ssvc"]["decision_path"],
                           f.triage["priority"], policy.evaluate(f, f.triage["ssvc"])["focus"]] for f in result.subset],
                actions=[[a.kind, a.package, a.installed_version, a.target_version, a.top_priority, a.deadline_days]
                         for a in result.actions],
                coverage=result.coverage["status"])


def write_database(path):
    """A workspace of the earlier version: one triage run, a KEV addition and a review."""
    feed = path.parent / "feed.sqlite3"
    monitor.initialize(feed)
    watch.capture(path, feed, TARGET, [finding(exposure="open", automatable="yes")])
    assert monitor.sync(feed, "kev", lambda *_: {"CVE-2026-1000": dict(product="demo", vendor="x", description="d",
                                                                      added="2026-01-02", title="t", url=monitor.KEV)})
    watch.advance(path, feed)
    row = watch.timeline(path, [TARGET])[0]
    review.confirm(path, feed, row["id"], row["at"], "reachable", "trace 1", {(TARGET["id"], 3)}, code_path="called")
    return feed


def rows(path):
    keys = ("id", "cve", "at", "decision", "path", "reach", "code_path", "evidence", "exposure", "kev", "review", "reason",
            "latest")
    return [{k: r[k] for k in keys} for r in review.project(path, watch.timeline(path, [TARGET]))]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, patch.dict("os.environ", PATCHTRIAGE_CACHE_DIR=folder):
        database = Path(folder) / "decisions.sqlite3"
        write_database(database)
        con = sqlite3.connect(database)
        DATABASE.write_text("\n".join(con.iterdump()) + "\n", encoding="utf-8")
        print(json.dumps(dict(ssvc=combinations(), focus=focus(), demo=demo(), rows=rows(database)),
                         sort_keys=True, separators=(",", ":")))
