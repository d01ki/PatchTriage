"""Optional facts about one deployed asset: its build, routes, settings and the
evidence behind them. Entered by a person or imported as JSON, kept per workspace.

Nothing here is an SSVC input. ``unknown`` means that nobody has confirmed the
value; ``no`` is an explicit answer. An earlier revision is never overwritten.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .models import normalize_ecosystem, parse_purl
from .monitor import UTC, db, digest, dump

SCHEMA = "patchtriage-deployment/1"
MAX_BYTES = 512 * 1024
ORIGINS = ("external", "internal", "local", "user_action")
Answer = Literal["yes", "no", "unknown"]
Text = Annotated[str, Field(max_length=300)]
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")]
Cve = Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=30)]


def _moment(value):
    """An ISO date or time in UTC. A time without a zone is taken as UTC."""
    if not value:
        return ""
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(UTC).isoformat()


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @field_validator("*", mode="after")
    @classmethod
    def printable(cls, value):
        if isinstance(value, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("must not contain control characters")
        return value


class Evidence(_Model):
    id: Identifier
    kind: Literal["network", "configuration", "runtime", "build", "business", "vendor"]
    source: Annotated[str, Field(min_length=1, max_length=300)]
    scope: Text = ""
    observed: str = ""
    retrieved: str = ""
    version: Annotated[str, Field(max_length=100)] = ""
    build: Annotated[str, Field(pattern=r"^(sha256:[0-9a-f]{64})?$")] = ""
    sha256: Annotated[str, Field(pattern=r"^([0-9a-f]{64})?$")] = ""
    expires: str = ""
    accepted: bool | None = None
    reason: Text = ""

    _times = field_validator("observed", "retrieved", "expires", mode="before")(_moment)

    @model_validator(mode="after")
    def decided(self):
        if self.accepted is not None and not self.reason.strip():
            raise ValueError("give a reason for accepting or rejecting this evidence")
        return self


class Control(_Model):
    kind: Literal["waf", "firewall", "segmentation", "authentication", "sandbox", "configuration", "other"]
    target: Text = ""
    effective: Answer = "unknown"
    evidence: Annotated[list[Identifier], Field(max_length=20)] = []


class Route(_Model):
    id: Identifier
    origin: Literal["external", "internal", "local", "user_action"]
    kind: Literal["direct", "indirect"] = "direct"
    zone: Text = ""
    entry: Text = ""
    service: Text = ""
    component: Text = ""
    cves: Annotated[list[Cve], Field(max_length=50)] = []
    allowed: Answer = "unknown"
    authentication: Literal["none", "required", "unknown"] = "unknown"
    function: Text = ""
    code_path: Literal["unknown", "called", "not_called"] = "unknown"
    input_control: Answer = "unknown"
    controls: Annotated[list[Control], Field(max_length=20)] = []
    evidence: Annotated[list[Identifier], Field(max_length=20)] = []


class Observation(_Model):
    start: str = ""
    end: str = ""
    complete: Answer = "unknown"
    scope: Text = ""

    _times = field_validator("start", "end", mode="before")(_moment)


class Component(_Model):
    component: Annotated[str, Field(min_length=1, max_length=300)]
    cves: Annotated[list[Cve], Field(max_length=50)] = []
    present: Answer = "unknown"
    code_present: Answer = "unknown"
    feature: Text = ""
    feature_enabled: Answer = "unknown"
    loaded: Answer = "unknown"
    code_path: Literal["unknown", "called", "not_called"] = "unknown"
    patched: Answer = "unknown"
    observation: Observation = Observation()
    evidence: Annotated[list[Identifier], Field(max_length=20)] = []


class Product(_Model):
    name: Text = ""
    purl: Annotated[str, Field(pattern=r"^(pkg:.+)?$", max_length=500)] = ""
    version: Annotated[str, Field(max_length=100)] = ""
    digest: Annotated[str, Field(pattern=r"^(sha256:[0-9a-f]{64})?$")] = ""


class Complete(_Model):
    """Whether every route of one origin is listed. ``yes`` with no route means there is none."""
    external: Answer = "unknown"
    internal: Answer = "unknown"
    local: Answer = "unknown"
    user_action: Answer = "unknown"


class Business(_Model):
    confirmed_by: Text = ""
    confirmed_at: str = ""
    evidence: Annotated[list[Identifier], Field(max_length=20)] = []

    _times = field_validator("confirmed_at", mode="before")(_moment)


class Deployment(_Model):
    format: Literal["patchtriage-deployment/1"] = SCHEMA
    environment: Literal["production", "staging", "test", "development", "unknown"] = "unknown"
    product: Product = Product()
    routes_complete: Complete = Complete()
    routes: Annotated[list[Route], Field(max_length=200)] = []
    components: Annotated[list[Component], Field(max_length=200)] = []
    business: Business = Business()
    evidence: Annotated[list[Evidence], Field(max_length=200)] = []

    @model_validator(mode="after")
    def references(self):
        for name, items in (("evidence", self.evidence), ("routes", self.routes)):
            ids = [i.id for i in items]
            twice = {i for i in ids if ids.count(i) > 1}
            if twice:
                raise ValueError(f"{name}: duplicate id {sorted(twice)[0]}")
        known = {e.id for e in self.evidence}
        used = [(f"routes {r.id}", r.evidence + [i for c in r.controls for i in c.evidence]) for r in self.routes]
        used += [(f"components {c.component}", c.evidence) for c in self.components]
        used += [("business", self.business.evidence)]
        for where, ids in used:
            missing = [i for i in ids if i not in known]
            if missing:
                raise ValueError(f"{where}: unknown evidence id {missing[0]}")
        return self


class Invalid(ValueError):
    """What is wrong, one line per field, in words a person can act on."""
    def __init__(self, errors):
        super().__init__("; ".join(errors))
        self.errors = errors


class Stale(ValueError):
    """Somebody saved another revision after this one was opened."""


def validate(data):
    """The normalized deployment record, or ``Invalid`` with every problem."""
    if isinstance(data, str):
        if len(data.encode("utf-8", "replace")) > MAX_BYTES:
            raise Invalid([f"The file is larger than {MAX_BYTES // 1024} KB"])
        try:
            data = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise Invalid([f"Not valid JSON: {exc}"]) from None
    if not isinstance(data, dict):
        raise Invalid(["The file must contain one JSON object"])
    try:
        return Deployment.model_validate(data).model_dump(mode="json")
    except ValidationError as exc:
        raise Invalid([(".".join(map(str, e["loc"])) + ": " if e["loc"] else "") + e["msg"].removeprefix("Value error, ")
                       for e in exc.errors()[:20]]) from None
    except RecursionError:
        raise Invalid(["The file is nested too deeply"]) from None


def setup(path):
    with db(path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS deployments(target TEXT,revision INTEGER,at TEXT,body TEXT,PRIMARY KEY(target,revision));
        CREATE TABLE IF NOT EXISTS inventory(target TEXT,sha TEXT,ecosystem TEXT,name TEXT,version TEXT,purl TEXT);
        CREATE INDEX IF NOT EXISTS contains ON inventory(ecosystem,name);
        CREATE TABLE IF NOT EXISTS subjects(target TEXT PRIMARY KEY,sha TEXT,at TEXT,product TEXT);
        """)


def save(path, target, data, seen):
    """Add a revision. ``seen`` is the one the editor started from, 0 for none."""
    body = validate(data)
    setup(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        last = c.execute("SELECT revision,body FROM deployments WHERE target=? ORDER BY revision DESC LIMIT 1",
                         (target,)).fetchone()
        if (last["revision"] if last else 0) != seen:
            raise Stale("The details were changed after this page was opened. Reload and try again.")
        if last and json.loads(last["body"]) == body:
            return seen
        c.execute("INSERT INTO deployments VALUES(?,?,?,?)", (target, seen + 1, datetime.now(UTC).isoformat(), dump(body)))
        return seen + 1


def latest(path):
    """{asset: (revision, time, record)}"""
    setup(path)
    with db(path) as c:
        return {r["target"]: (r["revision"], r["at"], json.loads(r["body"])) for r in c.execute(
            "SELECT * FROM deployments WHERE (target,revision) IN "
            "(SELECT target,max(revision) FROM deployments GROUP BY target)")}


def described(data):
    """The product an SBOM says it describes. Empty when it does not say."""
    if data.get("bomFormat") == "CycloneDX":
        main = (data.get("metadata") or {}).get("component") or {}
        hashes = {str(h.get("alg", "")).upper(): str(h.get("content", "")).lower()
                  for h in main.get("hashes") or [] if isinstance(h, dict)}
        sha = hashes.get("SHA-256", "")
        name, version, purl = (str(main.get(k) or "") for k in ("name", "version", "purl"))
    else:
        from .ingest.sbom import _purl_from_spdx_pkg
        wanted = data.get("documentDescribes") or []
        wanted = [wanted] if isinstance(wanted, str) else wanted
        wanted = list(wanted) + [r.get("relatedSpdxElement") for r in data.get("relationships") or []
                                 if isinstance(r, dict) and r.get("relationshipType") == "DESCRIBES"]
        packages = [p for p in data.get("packages") or [] if isinstance(p, dict) and p.get("SPDXID") in wanted]
        main = packages[0] if len(packages) == 1 else {}
        name, version = str(main.get("name") or ""), str(main.get("versionInfo") or "")
        purl = _purl_from_spdx_pkg(main) if main else ""
        sha = next((str(c.get("checksumValue", "")).lower() for c in main.get("checksums") or []
                    if isinstance(c, dict) and c.get("algorithm") == "SHA256"), "")
    found = dict(name=name[:300], purl=purl if purl.startswith("pkg:") and len(purl) <= 500 else "",
                 version=(version or parse_purl(purl)[3])[:100],
                 digest="sha256:" + sha if re.fullmatch(r"[0-9a-f]{64}", sha) else "")
    return found if any(found.values()) else {}


def record(path, target):
    """Remember what the SBOM of a triage run lists. A scan file has no such list."""
    from pathlib import Path
    from .ingest.sbom import parse_sbom_components
    setup(path)
    product, parts = {}, []
    if target.get("source_format") in ("cyclonedx", "spdx") and target.get("source_file"):
        data = json.loads(Path(target["source_file"]).read_text(encoding="utf-8"))
        product, parts = described(data), parse_sbom_components(data)
    sha = str(target.get("source_sha256") or "")
    with db(path) as c:
        c.execute("DELETE FROM inventory WHERE target=?", (target["id"],))
        c.executemany("INSERT INTO inventory VALUES(?,?,?,?,?,?)", {
            (target["id"], sha, normalize_ecosystem(p.ecosystem), p.name.lower(), p.version, p.purl) for p in parts})
        c.execute("INSERT OR REPLACE INTO subjects VALUES(?,?,?,?)",
                  (target["id"], sha, datetime.now(UTC).isoformat(), dump(product)))


def subjects(path):
    """{asset: what its SBOM describes}"""
    setup(path)
    with db(path) as c:
        return {r["target"]: dict(sha=r["sha"], at=r["at"], product=json.loads(r["product"]))
                for r in c.execute("SELECT * FROM subjects")}


def elsewhere(path, targets, packages, matched):
    """Assets that contain one of these packages without a match for the CVE.

    ``packages`` are (ecosystem, name); ``matched`` are assets that have it.
    """
    setup(path)
    names = {t["id"]: t["name"] for t in targets}
    current = {t["id"]: str(t.get("source_sha256") or "") for t in targets}
    found = []
    with db(path) as c:
        for ecosystem, name in sorted(packages):
            for r in c.execute("SELECT inventory.*,subjects.at FROM inventory JOIN subjects USING(target,sha) "
                               "WHERE ecosystem=? AND name=? ORDER BY version", (ecosystem, name.lower())):
                if r["target"] in names and r["target"] not in matched and current[r["target"]] == r["sha"]:
                    found.append(dict(target_id=r["target"], target=names[r["target"]], package=r["name"],
                                      version=r["version"], sbom=r["sha"], at=r["at"]))
    return found


def product(record_, subject):
    """The identity of the deployed product and where it comes from, plus a contradiction if there is one."""
    own = {k: v for k, v in (record_ or {}).get("product", {}).items() if v}
    sbom = {k: v for k, v in (subject or {}).get("product", {}).items() if v}
    clash = [k for k in ("purl", "version", "digest") if own.get(k) and sbom.get(k) and own[k] != sbom[k]]
    merged = {**sbom, **own}
    if merged.get("purl") and not merged.get("version"):
        merged["version"] = parse_purl(merged["purl"])[3]
    return dict(name=merged.get("name", ""), purl=merged.get("purl", ""), version=merged.get("version", ""),
                digest=merged.get("digest", ""), source="asset details" if own else "SBOM" if sbom else "",
                clash=clash)


def concerns(text, cves, package, cve):
    """Whether a route or component entry is about this finding. Names must be equal."""
    if cves and cve not in cves:
        return False
    if not text:
        return True
    if text.startswith("pkg:"):
        kind, space, name, version = parse_purl(text)
        other = parse_purl(package["purl"])
        return (normalize_ecosystem(kind), space, name) == (normalize_ecosystem(other[0]), *other[1:3]) \
            and version in ("", package["version"])
    return text.casefold() == package["name"].casefold()


def relevant(record_, package, cve):
    """The part of a record that concerns one finding, with the evidence it cites."""
    record_ = record_ or Deployment().model_dump(mode="json")
    routes = [r for r in record_["routes"] if concerns(r["component"], r["cves"], package, cve)]
    parts = [p for p in record_["components"] if concerns(p["component"], p["cves"], package, cve)]
    ids = {i for r in routes for i in r["evidence"] + [e for c in r["controls"] for e in c["evidence"]]}
    ids |= {i for p in parts for i in p["evidence"]}
    return dict(cve=cve, environment=record_["environment"], routes=routes, components=parts,
                complete=record_["routes_complete"], evidence=[e for e in record_["evidence"] if e["id"] in ids])


def usable(items, product_, at, build=False):
    """Evidence IDs that are accepted and still valid. ``build`` asks for this exact build as well."""
    good = set()
    for e in items:
        other = e["build"] and product_["digest"] and e["build"] != product_["digest"]
        if e["accepted"] is not True or (e["expires"] and e["expires"] <= at) or other:
            continue
        if build and not (e["build"] and e["build"] == product_["digest"]
                          or not product_["digest"] and product_["version"] and e["version"] == product_["version"]):
            continue
        good.add(e["id"])
    return good
