"""Synthetic workspace for the evidence tests. No network, no model, no real data."""
import json
from datetime import datetime, timedelta

from patchtriage import deployment, evaluation, monitor, targets, vex, watch
from patchtriage.models import Finding
from patchtriage.webapp import continuous

CVE = "CVE-2026-1000"
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LIB = "pkg:npm/parser@1.2.0"
BUILD = {"a": "sha256:" + "a" * 64, "b": "sha256:" + "b" * 64, "c": "sha256:" + "c" * 64}
SHOP = "pkg:oci/shop@2.0.0"
DESK = "pkg:oci/desk@3.1.0"


def finding(name="parser", version="1.2.0", cve=CVE, vector=RCE, exposure="open", mission="mef_support_crippled",
            purl=None, **more):
    return Finding(key=f"{cve}|{name}|{version}", vuln_id=cve,
                   package=dict(name=name, version=version, ecosystem="npm",
                                purl=f"pkg:npm/{name}@{version}" if purl is None else purl),
                   asset=dict(identifier="internal-name", system_exposure=exposure, mission_impact=mission,
                              safety_impact="marginal"),
                   enrichment=dict(nvd_cvss_vector=vector, exploit_sources_checked=["nvd"]), **more)


def evidence(ident="e1", kind="build", build="b", **more):
    return dict(dict(id=ident, kind=kind, source="build log 7", accepted=True, reason="checked",
                     build=BUILD.get(build, "")), **more)


def details(product=DESK, build="b", **more):
    return dict(product=dict(purl=product, digest=BUILD.get(build, "")), **more)


def document(status="not_affected", product=DESK, part=LIB, cve=CVE, build="b", version=1, ident="urn:vex:1", at="2026-12-01T00:00:00Z",
             author="Example Vendor", **more):
    item = {"@id": product, "identifiers": {"purl": product}}
    if build:
        item["hashes"] = {"sha-256": BUILD[build][7:]}
    if part:
        item["subcomponents"] = [{"@id": part, "identifiers": {"purl": part}}]
    statement = dict(vulnerability={"name": cve}, products=[item], status=status)
    statement.update({"not_affected": dict(justification="vulnerable_code_not_present"),
                      "affected": dict(action_statement="Update")}.get(status, {}))
    statement.update(more)
    return json.dumps({"@context": vex.CONTEXT, "@id": ident, "author": author, "timestamp": at, "version": version,
                       "statements": [statement]})


class Workspace:
    def __init__(self, folder, monkeypatch, session="1" * 32):
        monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(folder))
        monkeypatch.setattr(continuous, "ACTIVE", True)
        self.session, self.feed = session, continuous.feed()
        self.feed.parent.mkdir(parents=True, exist_ok=True)
        monitor.initialize(self.feed)
        targets.targets_dir(session).mkdir(parents=True, exist_ok=True)
        self.path = continuous.private(session)
        watch.setup(self.path)
        evaluation.setup(self.path)

    @property
    def assets(self):
        return targets.load_targets(self.session)

    def asset(self, name, *found, record=None, sbom=None, **fields):
        target = targets.add_target(name, workspace_id=self.session, **fields)
        if sbom:
            targets.save_source(target["id"], json.dumps(sbom), "cyclonedx", workspace_id=self.session)
        self.capture(target["id"], *found)
        if record:
            self.details(target["id"], record)
        return target["id"]

    def capture(self, ident, *found):
        continuous.register(self.session, targets.get_target(ident, self.session), list(found))

    def details(self, ident, record):
        seen = (deployment.latest(self.path).get(ident) or (0,))[0]
        return deployment.save(self.path, ident, record, seen)

    def publish(self, source, **records):
        assert monitor.sync(self.feed, source, lambda *_: records)
        while watch.advance(self.path, self.feed):
            pass

    def kev(self, *cves):
        self.publish("kev", **{c: dict(product="p", vendor="v", description="d", added="2026-12-30", title="t", url="u")
                               for c in cves or (CVE,)})

    def rows(self, now=None):
        return [r for r in evaluation.rows(self.path, self.assets, latest=True, now=now)]

    def row(self, asset, cve=CVE, now=None):
        return next(r for r in self.rows(now) if r["target_id"] == asset and r["cve"] == cve)

    def approve(self, text):
        key = vex.add(self.path, text)
        vex.decide(self.path, key, True, "Analyst", "Downloaded from the vendor portal")
        return key

    def body(self, asset, status="not_affected", days=90, **more):
        row = self.row(asset)
        return dict(dict(id=row["id"], at=row["at"], seen=row["decision_seq"], deployment=row["deployment"], status=status,
                         evidence="Compared the build hash with the release page", approver="Analyst",
                         expires=str((datetime.now(monitor.UTC) + timedelta(days=days)).date()),
                         candidates=[c["key"] for c in row["applicability"]["candidates"] if c["status"] == status]), **more)

    def exclude(self, asset, **more):
        evaluation.decide(self.path, self.assets, self.body(asset, **more))

    def decided(self, asset):
        row = self.row(asset)
        return row["applicability"]["status"], bool(row["excluded"])

    def count(self, table):
        with monitor.db(self.path) as c:
            return c.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
