"""Match stored SBOMs against OSV again, so a CVE published after the last
triage run still reaches Triage.

Off unless PATCHTRIAGE_SBOM_RECHECK=1, because each check sends the package
names and versions of the SBOM to OSV.dev without a click, and the names of
packages without an exact version to their registry. A check only adds findings. It never changes a decision, a review or a report, and a CVE missing
from the answer is not treated as fixed; only a triage run replaces findings.
"""
import os
from datetime import datetime, timedelta

from . import watch
from .dedup import dedup
from .models import normalize_ecosystem
from .monitor import UTC, db

INTERVAL = timedelta(days=1)
RETRY = timedelta(hours=1)
PAUSE = timedelta(minutes=1)
FORMATS = ("cyclonedx", "spdx")


def enabled():
    return os.getenv("PATCHTRIAGE_SBOM_RECHECK") == "1"


def setup(path):
    watch.setup(path)
    with db(path) as c:
        c.execute("CREATE TABLE IF NOT EXISTS rechecks(target TEXT PRIMARY KEY,revision INTEGER,"
                  "state TEXT,attempt TEXT,success TEXT,next TEXT,found INTEGER,unchecked INTEGER,"
                  "failures INTEGER,checked INTEGER)")
        if "checked" not in {r[1] for r in c.execute("PRAGMA table_info(rechecks)")}:
            c.execute("ALTER TABLE rechecks ADD COLUMN checked INTEGER")


def interrupted(path):
    """A check cut off by a restart is a failure, not one still running."""
    setup(path)
    with db(path) as c:
        c.execute("UPDATE rechecks SET state='failed' WHERE state='running'")


def previous(path, target):
    with db(path) as c:
        row = c.execute("SELECT * FROM rechecks WHERE target=? AND revision=?",
                        (target["id"], target.get("input_revision", 0))).fetchone()
    return dict(row) if row else {}


def supported(target):
    return bool(target.get("source_file") and not target.get("demo")
                and target.get("source_format") in FORMATS)


def due(path, target, summary, now, force=False):
    """Whether to send this SBOM now. ``summary`` loads the current triage result."""
    if not supported(target):
        return False
    last = previous(path, target)
    if force:
        if last and now - datetime.fromisoformat(last["attempt"]) < PAUSE:
            return False
    elif last and now < datetime.fromisoformat(last["next"]):
        return False
    result = summary()
    if not result:
        return False  # not triaged with its current SBOM and context yet
    # A triage run asked OSV itself, so the first check follows a day later.
    return force or now - datetime.fromtimestamp(result.get("assessed_at") or 0, UTC) >= INTERVAL


def _record(path, target, **values):
    row = {**dict(success=None, found=0, unchecked=0, failures=0, checked=None), **previous(path, target), **values,
           "target": target["id"], "revision": target.get("input_revision", 0)}
    names = ("target", "revision", "state", "attempt", "success", "next", "found", "unchecked", "failures",
             "checked")
    with db(path) as c:
        c.execute(f"INSERT OR REPLACE INTO rechecks({','.join(names)}) "
                  f"VALUES({','.join('?' * len(names))})", [row[n] for n in names])


def _identity(cve, package, version_source):
    # A version chosen from a range moves with each release. It is the same finding.
    version = "" if version_source else package["version"]
    return cve, normalize_ecosystem(package["ecosystem"]), package["name"].lower(), version


def check(path, feed, target, asset, load, enrich, now=None):
    """Send one SBOM to OSV and add what is new. Returns the number added, or None."""
    now = now or datetime.now(UTC)
    setup(path)
    failures = previous(path, target).get("failures", 0) + 1
    retry = (now + min(INTERVAL, RETRY * 2 ** min(failures - 1, 5))).isoformat()
    # Recorded before the request, so a crash loop cannot resend it endlessly.
    _record(path, target, state="running", attempt=now.isoformat(), next=retry, failures=failures)
    try:
        loaded = load(target["source_file"], asset)
        known = {_identity(cve, f["package"], f["package"].get("version_source"))
                 for cve, f in watch.current(path, target)}
        fresh = [f for f in dedup(loaded.findings) if (cve := watch.cve_of(f)) and
                 _identity(cve, f.package.model_dump(mode="json"), f.package.version_source) not in known]
        if fresh:
            enrich(fresh)
            watch.add(path, feed, target, fresh, now)
    except Exception:
        _record(path, target, state="failed")
        raise
    coverage = loaded.coverage
    partial = bool(coverage.failed_components or coverage.vulnerability_details_failed
                   or coverage.unreachable_versions)
    _record(path, target, state="partial" if partial else "ok", found=len(fresh),
            unchecked=coverage.unqueryable_components + coverage.failed_components,
            checked=coverage.queried_components,
            **({} if partial else dict(success=now.isoformat(), failures=0,
                                       next=(now + INTERVAL).isoformat())))
    return len(fresh)


def coverage(row):
    """How much of the SBOM the last check covered, apart from whether it worked."""
    checked, unchecked = row.get("checked"), row.get("unchecked")
    if checked is None or row.get("state") not in ("ok", "partial"):
        return ""
    if not checked:
        return "none" if unchecked else "empty"
    return "partial" if unchecked or row["state"] == "partial" else "full"


def status(path, targets, triaged):
    """One row per asset for Settings. Reads local data only."""
    setup(path)
    rows = []
    for target in targets:
        if target.get("demo"):
            continue
        last = previous(path, target)
        state = last.get("state") or (
            "no_sbom" if not target.get("source_file") else
            "scan_file" if not supported(target) else
            "waiting" if triaged(target) else "not_triaged")
        rows.append(dict(id=target["id"], name=target["name"], state=state, coverage=coverage(last),
                         **{k: last.get(k) for k in ("success", "next", "found", "unchecked", "checked")}))
    return rows
