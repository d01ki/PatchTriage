"""Does the vulnerability apply to this build on this asset?

``evaluate`` compares the facts at hand and names what is missing. Only a
person can take a finding out of the queue, for evidence that matches exactly
and until a date. Such an exclusion is not an SSVC outcome, and it ends as soon
as the evidence, the build or the settings behind it change.
"""
import json
from datetime import datetime, timedelta

from . import deployment, vex
from .monitor import UTC, db, digest, dump
from .plan import compare_versions, versions_comparable

LABELS = {"affected": "Affected", "not_affected": "Not affected", "fixed": "Fixed", "unknown": "Not confirmed",
          "conflict": "Conflicting evidence"}
OUT = ("not_affected", "fixed")
MAX_DAYS = 366


def _facts(facts, package, product, at):
    """What the recorded build and settings show about the component."""
    exact = deployment.usable(facts["evidence"], product, at, build=True)
    good = deployment.usable(facts["evidence"], product, at)
    kinds = {e["id"]: e["kind"] for e in facts["evidence"]}
    found, against, gaps = [], [], []

    def add(part, status, label, text):
        # Runtime observation alone never shows that code is absent or unused.
        proof = [i for i in part["evidence"] if i in exact and kinds[i] in ("build", "configuration", "vendor")]
        if not proof:
            gaps.append(f"{text}, but no accepted build or configuration evidence for this exact build supports it")
            return
        used = [e for e in facts["evidence"] if e["id"] in proof]
        found.append(dict(key=digest([status, label, part, used, product])[:24], status=status, justification=label,
                          source="configuration", text=text, evidence=proof, issuer="Asset details"))

    for part in facts["components"]:
        name = part["component"]
        # Affected code differs between CVEs. Only the absence of the whole component covers them all.
        named = facts["cve"] in part["cves"]
        said = part["code_present"] == "no" or part["feature_enabled"] == "no" or part["code_path"] == "not_called" or part["patched"] == "yes"
        if part["present"] != "no" and said and not named:
            gaps.append(f"The settings of {name} do not name {facts['cve']}, so they say nothing about its affected code")
            continue
        if part["present"] == "no":
            add(part, "not_affected", "component_not_present", f"{name} is recorded as not present")
        elif part["code_present"] == "no":
            add(part, "not_affected", "vulnerable_code_not_present", f"The affected code of {name} is recorded as not in the build")
        elif part["feature_enabled"] == "no":
            add(part, "not_affected", "vulnerable_code_not_in_execute_path",
                f"{part['feature'] or 'The affected feature'} is recorded as off")
        elif part["code_path"] == "not_called":
            if part["observation"]["complete"] == "yes":
                add(part, "not_affected", "vulnerable_code_not_in_execute_path", f"{name}: the function is recorded as never called")
            else:
                gaps.append("No call was seen in the observed period, which does not show that the function is unused")
        if part["patched"] == "yes":
            add(part, "fixed", "", f"{name} is recorded as patched in this build")
        if good & set(part["evidence"]):
            if part["code_path"] == "called" and named:
                against.append(("vulnerable_code_not_in_execute_path", "vulnerable_code_not_present", "component_not_present"))
            elif part["code_present"] == "yes" and named:
                against.append(("vulnerable_code_not_present", "component_not_present"))
            elif part["present"] == "yes":
                against.append(("component_not_present",))
    # A scanner can list one fix per release branch. Only a version at or above all of them counts.
    fixes = [f.strip() for entry in (package.get("fixed_version", ""), *package.get("fixes", [])) for f in entry.split(",") if f.strip()]
    if fixes and package["version"] and not package.get("version_source") and all(
            versions_comparable(f, package["version"], package["ecosystem"]) and
            compare_versions(package["version"], f, package["ecosystem"]) >= 0 for f in fixes):
        fix = ", ".join(dict.fromkeys(fixes))
        found.append(dict(key=digest(["version", package["version"], fix])[:24], status="fixed", justification="",
                          source="version", text=f"Installed version {package['version']} is not older than the fix {fix}",
                          evidence=[], issuer="Scan result"))
    return found, {j for group in against for j in group}, gaps


def evaluate(subject, facts, statements, decision, at, called=False):
    """The local assessment of one finding.

    ``statements`` come from ``vex.related`` and ``decision`` is the last choice
    of a person, or None. ``called`` is the analyst's own record of the code path.
    """
    found, against, gaps = _facts(facts, subject["component"], subject["product"], at)
    exact = [s for s in statements if s["level"] == "exact"]
    approved = [s for s in exact if s["state"] == "approved"]
    # One author may correct a statement: the latest of each document counts.
    latest = {}
    for s in approved:
        latest.setdefault(s["document"], []).append(s)
    valid = [s for group in latest.values() for s in group if s["at"] == max(g["at"] for g in group)]
    for s in valid:
        if s["status"] in OUT:
            text = vex.JUSTIFICATIONS.get(s["justification"]) or s["impact_statement"] or "The issuer states that a fix is included"
            found.append(dict(key=s["key"], status=s["status"], justification=s["justification"], source="vex",
                              text=text, evidence=[s["document"]], issuer=s["author"]))
    affirmed = [s for s in valid if s["status"] == "affected"]
    clash = []
    if affirmed and found:
        clash.append("One accepted source says affected, another says it does not apply")
    if called:
        against = against | {"vulnerable_code_not_in_execute_path", "vulnerable_code_not_present", "component_not_present"}
    if {f["justification"] for f in found if f["status"] == "not_affected"} & against:
        clash.append("The recorded code path contradicts a statement that the code is absent or unused")
    if subject["product"]["clash"]:
        gaps.append("The asset details and the SBOM name different products: " + ", ".join(subject["product"]["clash"]))
    for s in statements:
        who = f"VEX of {s['author']}"
        if s["state"] in ("replaced", "revoked"):
            continue
        if s["level"] != "exact":
            gaps.append(f"{who} does not apply: {s['why']}")
        elif s["state"] == "pending":
            gaps.append(f"{who} matches but its document is not approved")
        elif s["status"] == "under_investigation":
            gaps.append(f"{who} is still investigating")
    if not subject["component"]["version"]:
        gaps.append("The installed version is not known")
    active = decision if decision and decision["state"] == "active" else None
    if active and active["status"] == "affected" and found:
        clash.append("An analyst confirmed it as affected, and another source says it does not apply")
    if clash:
        status = "conflict"
    elif active:
        status = active["status"]
    elif affirmed:
        status = "affected"
    else:
        status = "unknown"
    basis = [dict(source="Scan match", text=f"{subject['component']['name']} {subject['component']['version'] or '(version unknown)'}"
                                            f" is listed for {subject['cve']}")]
    basis += [dict(source=f"VEX, {s['author']}", text="Affected: " + s["action_statement"]) for s in affirmed]
    basis += [dict(source=("VEX, " if f["source"] == "vex" else "") + f["issuer"], text=f["text"]) for f in found]
    if active:
        basis.append(dict(source=f"Analyst, {active['approver']}", text=active["evidence"]))
    return dict(status=status, label=LABELS[status], basis=basis, conflicts=clash, gaps=list(dict.fromkeys(gaps))[:12],
                candidates=[] if clash else found, statements=statements)


# -------------------------------------------------------- decisions of people
def setup(path):
    with db(path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS determinations(seq INTEGER PRIMARY KEY,id TEXT,target TEXT,cve TEXT,at TEXT,
          status TEXT,justification TEXT,evidence TEXT,approver TEXT,expires TEXT,basis TEXT,state TEXT,
          closed TEXT DEFAULT '',why TEXT DEFAULT '[]')""")
        c.execute("CREATE INDEX IF NOT EXISTS decided ON determinations(id,seq)")


def _row(r):
    return {**{k: r[k] for k in ("seq", "id", "target", "cve", "at", "status", "justification", "evidence", "approver",
                                 "expires", "state", "closed")}, "basis": json.loads(r["basis"]), "why": json.loads(r["why"])}


def decisions(path):
    """Every decision, oldest first, by finding."""
    setup(path)
    with db(path) as c:
        found = {}
        for r in c.execute("SELECT * FROM determinations ORDER BY seq"):
            found.setdefault(r["id"], []).append(_row(r))
        return found


def conditions(subject, kev):
    """What an exclusion depends on besides its evidence."""
    return dict(component=subject["component"]["purl"] or subject["component"]["name"], version=subject["component"]["version"],
                product={k: subject["product"][k] for k in ("name", "purl", "version", "digest")}, sbom=subject["sbom"], kev=kev)


def ended(decision, result, subject, at, approved=()):
    """Why an active decision no longer holds. Empty while it does."""
    before, why = decision["basis"], []
    now = conditions(subject, before["conditions"]["kev"])["product"]
    if decision["expires"] and decision["expires"] <= at:
        why.append("Its review date has passed")
    was = before["conditions"]["product"]
    if was != now:
        why.append("The product or build of the asset changed")
    elif before["conditions"]["sbom"] != subject["sbom"] and not now["digest"]:
        # Without a build digest nothing shows that it is still the same build.
        why.append("The SBOM changed and no build digest is recorded")
    if result["conflicts"]:
        why += result["conflicts"]
    elif decision["status"] in OUT:
        current = {c["key"] for c in result["candidates"]}
        for item in before["candidates"]:
            if item["key"] in current:
                continue
            if item["source"] == "vex" and not set(item["evidence"]) & set(approved):
                why.append("The VEX document was withdrawn or replaced")
            elif item["source"] == "vex":
                why.append("The VEX document no longer matches this build")
            else:
                why.append("The recorded build, setting or its evidence changed or expired")
    return list(dict.fromkeys(why))


def notices(decision, kev):
    """What a person should look at again although the exclusion still holds."""
    return ["CISA added this CVE to KEV after the exclusion was approved. Check the evidence again"] \
        if kev and not decision["basis"]["conditions"]["kev"] else []


class Refused(ValueError):
    pass


def check(body, result, now):
    """The fields of a decision, or ``Refused`` with what is missing."""
    status, chosen = body.get("status"), body.get("candidates") or []
    evidence, approver = (str(body.get(k) or "").strip() for k in ("evidence", "approver"))
    if status not in ("affected", *OUT):
        raise Refused("Choose affected, not affected or fixed")
    if not 1 <= len(approver) <= 100:
        raise Refused("Enter who approves this")
    if not 1 <= len(evidence) <= 500:
        raise Refused("Write down what you checked, in at most 500 characters")
    if status == "affected":
        return dict(status=status, justification="", evidence=evidence, approver=approver, expires="", candidates=[])
    if result["conflicts"]:
        raise Refused("The evidence is contradictory. Resolve that first")
    offers = {c["key"]: c for c in result["candidates"] if c["status"] == status}
    if not isinstance(chosen, list) or not chosen or not all(isinstance(k, str) and k in offers for k in chosen):
        raise Refused("No approved evidence with an exact match supports this")
    try:
        day = datetime.strptime(str(body.get("expires") or ""), "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        raise Refused("Enter a date for the next review") from None
    if not now < day <= now + timedelta(days=MAX_DAYS):
        raise Refused("The next review must be within one year from now")
    used = [offers[k] for k in dict.fromkeys(chosen)]
    return dict(status=status, justification=used[0]["justification"], evidence=evidence, approver=approver,
                expires=day.isoformat(), candidates=used)


def store(c, row, fields, condition, now):
    """Add a decision. An earlier one is closed and kept."""
    at = now.isoformat()
    c.execute("UPDATE determinations SET state='replaced',closed=?,why=? WHERE id=? AND state='active'",
              (at, dump(["A new decision was recorded"]), row["id"]))
    return c.execute("INSERT INTO determinations(id,target,cve,at,status,justification,evidence,approver,expires,basis,state) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,'active')",
                     (row["id"], row["target_id"], row["cve"], at, fields["status"], fields["justification"], fields["evidence"],
                      fields["approver"], fields["expires"],
                      dump(dict(candidates=fields["candidates"], conditions=condition)))).lastrowid


def close(c, seq, why, now):
    """End an active decision. Its record stays as it was."""
    return c.execute("UPDATE determinations SET state='reopened',closed=?,why=? WHERE seq=? AND state='active'",
                     (now.isoformat(), dump(why), seq)).rowcount
