"""OpenVEX v0.2.0: read, match and write. Nothing is fetched, also not @context.

A document is a claim of its author about certain products. It gets no effect
from being uploaded: a person approves the document by its hash after checking
where it came from, and then each exclusion that is based on it.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote

from .models import normalize_ecosystem, parse_purl
from .monitor import UTC, db, digest, dump
from .plan import compare_versions, versions_comparable

SPEC = "0.2.0"
CONTEXT = "https://openvex.dev/ns/v" + SPEC
STATUSES = ("affected", "not_affected", "fixed", "under_investigation")
JUSTIFICATIONS = {
    "component_not_present": "The component is not in the product",
    "vulnerable_code_not_present": "The vulnerable code is not in the build",
    "vulnerable_code_not_in_execute_path": "The product never runs the vulnerable code",
    "vulnerable_code_cannot_be_controlled_by_adversary": "An attacker cannot control the vulnerable code",
    "inline_mitigations_already_exist": "Built-in protections prevent exploitation",
}
MAX_BYTES, MAX_DEPTH = 2 * 1024 * 1024, 20
MAX_STATEMENTS, MAX_PRODUCTS, MAX_PARTS, MAX_TEXT = 2000, 200, 200, 4000
MAX_DOCUMENTS = 200
# Purl qualifiers that say where to download, not which build it is.
ORIGIN_ONLY = {"vers", "download_url", "vcs_url", "checksum", "file_name"}


class Invalid(ValueError):
    def __init__(self, errors):
        super().__init__("; ".join(errors))
        self.errors = errors


class Stale(ValueError):
    """The document changed state after the page was opened."""


def _depth(text):
    """Nesting without parsing, so a hostile file cannot exhaust the parser."""
    level = top = 0
    inside = escaped = False
    for ch in text:
        if inside:
            inside = escaped or ch != '"'
            escaped = not escaped and ch == "\\"
        elif ch == '"':
            inside = True
        elif ch in "[{":
            level += 1
            top = max(top, level)
        elif ch in "]}":
            level -= 1
    return top


def _time(value):
    if not isinstance(value, str) or len(value) > 50:
        return ""
    # Go writes nanoseconds. Python reads six digits.
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip().replace("Z", "+00:00"))
    try:
        moment = datetime.fromisoformat(text)
        return moment.astimezone(UTC).isoformat() if moment.tzinfo else ""
    except (ValueError, OverflowError):
        return ""


def _component(item, where, errors):
    """One product or subcomponent: its identifiers only."""
    if not isinstance(item, dict):
        errors.append(f"{where} must be an object")
        return None
    ids, hashes = item.get("identifiers") or {}, item.get("hashes") or {}
    if not isinstance(ids, dict) or not isinstance(hashes, dict):
        errors.append(f"{where}: identifiers and hashes must be objects")
        return None
    name = item.get("@id") or ""
    purls = [v for v in (ids.get("purl"), name) if isinstance(v, str) and v.startswith("pkg:")]
    found = dict(id=name if isinstance(name, str) else "", purls=list(dict.fromkeys(purls)),
                 cpes=[v for k, v in ids.items() if k in ("cpe22", "cpe23") and isinstance(v, str)],
                 hashes={str(k).lower(): v.lower() for k, v in hashes.items() if isinstance(v, str)})
    if any(len(v) > 1000 for v in [found["id"], *found["purls"], *found["cpes"], *found["hashes"].values()]):
        errors.append(f"{where}: an identifier is too long")
    if not (found["id"] or found["purls"] or found["cpes"] or found["hashes"]):
        errors.append(f"{where} has no identifier")
    return found


def _statement(item, index, document, errors):
    where = f"statements[{index}]"
    if not isinstance(item, dict):
        errors.append(f"{where} must be an object")
        return None
    texts = {}
    for key in ("status", "justification", "impact_statement", "action_statement", "status_notes", "supplier"):
        value = item.get(key) or ""
        if not isinstance(value, str) or len(value) > MAX_TEXT:
            errors.append(f"{where}.{key} must be text of at most {MAX_TEXT} characters")
            value = ""
        texts[key] = value.strip()
    vulnerability = item.get("vulnerability")
    vulnerability = vulnerability if isinstance(vulnerability, dict) else {}
    name, aliases = vulnerability.get("name"), vulnerability.get("aliases") or []
    if not isinstance(name, str) or not 1 <= len(name) <= 200:
        errors.append(f"{where}.vulnerability.name is required")
        name = ""
    if not isinstance(aliases, list) or len(aliases) > 100 or not all(isinstance(a, str) and len(a) <= 200 for a in aliases):
        errors.append(f"{where}.vulnerability.aliases must be a list of names")
        aliases = []
    status = texts["status"]
    if status not in STATUSES:
        errors.append(f"{where}.status must be one of {', '.join(STATUSES)}")
    if texts["justification"] and texts["justification"] not in JUSTIFICATIONS:
        errors.append(f"{where}.justification is not an OpenVEX label")
    if status == "not_affected" and not texts["justification"] and not texts["impact_statement"]:
        errors.append(f"{where}: not_affected needs a justification or an impact_statement")
    if status == "affected" and not texts["action_statement"]:
        errors.append(f"{where}: affected needs an action_statement")
    at = item.get("timestamp")
    at = _time(at) if at is not None else document
    if not at:
        errors.append(f"{where}.timestamp must be a date and time with a zone")
    products = item.get("products")
    if not isinstance(products, list) or not products:
        errors.append(f"{where}.products must list at least one product")
        products = []
    if len(products) > MAX_PRODUCTS:
        errors.append(f"{where} has more than {MAX_PRODUCTS} products")
        products = []
    result = []
    for n, product in enumerate(products):
        found = _component(product, f"{where}.products[{n}]", errors)
        parts = product.get("subcomponents") or [] if isinstance(product, dict) else []
        if not isinstance(parts, list) or len(parts) > MAX_PARTS:
            errors.append(f"{where}.products[{n}].subcomponents must be a list of at most {MAX_PARTS}")
            parts = []
        if found:
            found["parts"] = [p for m, part in enumerate(parts)
                              if (p := _component(part, f"{where}.products[{n}].subcomponents[{m}]", errors))]
            result.append(found)
    return dict(index=index, name=name, aliases=aliases, products=result, at=at, **texts)


def _openvex(data):
    errors = []
    version = data["@context"].rstrip("/").rpartition("/")[2]
    if version != "v" + SPEC:
        errors.append(f"@context must be {CONTEXT}. Other OpenVEX versions are not supported")
    for key in ("@id", "author"):
        if not isinstance(data.get(key), str) or not 1 <= len(data[key].strip()) <= 1000:
            errors.append(f"{key} is required")
    at = _time(data.get("timestamp"))
    if not at:
        errors.append("timestamp is required, with a time zone")
    if type(data.get("version")) is not int or data["version"] < 0:
        errors.append("version must be a whole number")
    statements = data.get("statements")
    if not isinstance(statements, list) or not statements:
        errors.append("statements must list at least one statement")
        statements = []
    if len(statements) > MAX_STATEMENTS:
        errors.append(f"statements: at most {MAX_STATEMENTS} are supported")
        statements = []
    parsed = []
    for index, item in enumerate(statements):
        parsed.append(_statement(item, index, at, errors))
        if len(errors) >= 20:
            break
    if errors:
        raise Invalid(errors[:20])
    return dict(format="openvex", spec=SPEC, id=data["@id"].strip(), author=data["author"].strip(),
                role=str(data.get("role") or "")[:200], at=at, version=data["version"], statements=parsed)


# Another format needs a function that returns the same structure.
READERS = {"openvex": _openvex}


def _kind(data):
    context = data.get("@context")
    if isinstance(context, str) and context.startswith("https://openvex.dev/ns"):
        return "openvex"
    if data.get("bomFormat") == "CycloneDX":
        return "CycloneDX VEX"
    return "CSAF" if isinstance(data.get("document"), dict) and "csaf_version" in data["document"] else ""


def parse(text):
    """The checked content of a VEX document, or ``Invalid`` with what is missing."""
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise Invalid([f"The document is larger than {MAX_BYTES // 1024 // 1024} MB"])
    if _depth(text) > MAX_DEPTH:
        raise Invalid([f"The document is nested more than {MAX_DEPTH} levels deep"])
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise Invalid([f"Not valid JSON: {exc}"]) from None
    kind = _kind(data) if isinstance(data, dict) else ""
    if kind not in READERS:
        raise Invalid([f"{kind} is not supported yet. Use OpenVEX {SPEC}" if kind else f"Not an OpenVEX {SPEC} document"])
    return READERS[kind](data)


# ------------------------------------------------------------------ matching
ORDER = ("other", "mismatch", "insufficient", "exact")


def _qualifiers(purl):
    query = purl.partition("#")[0].partition("?")[2]
    return {k.lower(): unquote(v) for k, _, v in (p.partition("=") for p in query.split("&")) if k and v}


def in_range(text, version, ecosystem):
    """Whether a version is in a ``vers`` range. None when that cannot be decided."""
    found = re.fullmatch(r"vers:([a-z0-9.+-]+)/(.+)", text.strip())
    if not found or normalize_ecosystem(found[1]) != normalize_ecosystem(ecosystem):
        return None
    points = []
    for part in found[2].split("|"):
        m = re.fullmatch(r"(>=|<=|!=|>|<|=)?\s*([^<>=!*|]+)", part.strip())
        if not m or not versions_comparable(m[2], version, ecosystem):
            return None
        points.append((m[1] or "=", compare_versions(version, m[2], ecosystem), m[2]))
    if any(op == "!=" and c == 0 for op, c, _ in points):
        return False
    if any(op in ("=", ">=", "<=") and c == 0 for op, c, _ in points):
        return True
    bounds = [(op[0], c) for op, c, _ in points if op[0] in "<>"]
    # Bounds are listed in ascending order: an optional upper one, pairs, an optional lower one.
    if bounds and bounds[0][0] == "<":
        if bounds.pop(0)[1] < 0:
            return True
    while bounds:
        op, low = bounds.pop(0)
        if op != ">":
            return None
        if not bounds:
            return low > 0
        op, high = bounds.pop(0)
        if op != "<":
            return None
        if low > 0 and high < 0:
            return True
    return False if points else None


def _purl(text, have):
    """Compare one purl of a statement with an installed item."""
    kind, space, name, version = parse_purl(text)
    other = parse_purl(have["purl"])
    if not have["purl"] or (normalize_ecosystem(kind), space.lower(), name.lower()) != (
            normalize_ecosystem(other[0]), other[1].lower(), other[2].lower()):
        return "other", "it names another product"
    installed, wanted = have["version"] or other[3], _qualifiers(text)
    if not installed:
        return "insufficient", "the installed version is not known"
    if wanted.get("vers"):
        inside = in_range(wanted["vers"], installed, kind)
        if inside is None:
            return "insufficient", f"the version range {wanted['vers']} cannot be compared"
        if not inside:
            return "mismatch", f"it covers {wanted['vers']}, installed is {installed}"
    elif not version:
        return "insufficient", "the statement names no version"
    elif version != installed:
        return "mismatch", f"it covers version {version}, installed is {installed}"
    own = _qualifiers(have["purl"])
    for key, value in sorted(wanted.items()):
        if key in ORIGIN_ONLY:
            continue
        if key not in own:
            return "insufficient", f"the statement is for {key}={value}, which is not recorded for the installed item"
        if own[key] != value:
            return "mismatch", f"it covers {key}={value}, installed is {own[key]}"
    return "exact", ""


def _same(item, have):
    """(level, reason) of one product or subcomponent of a statement."""
    levels = [_purl(p, have) for p in item["purls"]]
    best = max(levels, key=lambda r: ORDER.index(r[0]), default=("other", "it names another product"))
    sha = item["hashes"].get("sha-256")
    mine = have.get("digest", "").removeprefix("sha256:")
    if sha and mine:
        return ("exact", "") if sha == mine else ("mismatch", "it is for another build") if best[0] != "other" else best
    if item["hashes"] and best[0] == "exact":
        return "insufficient", "the statement names a build hash, and the SHA-256 of the installed build is not recorded"
    if best[0] == "other" and not item["purls"]:
        return "insufficient", ("identified by CPE only, which can also mean other products" if item["cpes"] else
                                "the product has no package URL or hash to compare")
    return best


def match(statement, subject):
    """How a statement relates to one finding: (level, reason, scope).

    Only ``exact`` can support a decision. ``other`` is a statement about
    something else, for example the same library inside another product.
    """
    names = {subject["cve"], *subject["aliases"]}
    if statement["name"] not in names:
        if subject["cve"] not in statement["aliases"]:
            return "other", "it is about another vulnerability", ""
        unsure = f"{statement['name']} is not a confirmed alias of {subject['cve']}"
    else:
        unsure = ""
    component, product = subject["component"], subject["product"]
    best = ("other", "it is about another product", "")
    for item in statement["products"]:
        itself = ("other", "") if item["parts"] else _same(item, component)
        if itself[0] not in ("other", "insufficient") or itself[0] == "insufficient" and item["purls"]:
            found = (*itself, "component")
        else:
            level, why = _same(item, product)
            if level == "other" and not product["purl"] and not product["digest"]:
                level, why = "insufficient", "the product and build of this asset are not recorded"
            scope = "product"
            if level != "other" and item["parts"]:
                parts = [_same(p, component) for p in item["parts"]]
                part = max(parts, key=lambda r: ORDER.index(r[0]))
                if part[0] == "other":
                    level, why = "other", "it is about another component of this product"
                elif ORDER.index(part[0]) < ORDER.index(level):
                    level, why = part[0], "component: " + part[1]
                scope = "product and component"
            found = (level, why, scope)
        if ORDER.index(found[0]) > ORDER.index(best[0]):
            best = found
    if unsure and best[0] == "exact":
        return "insufficient", unsure, best[2]
    return best


# ------------------------------------------------------------------- storage
def setup(path):
    with db(path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS vex_documents(hash TEXT PRIMARY KEY,doc TEXT,version INTEGER,at TEXT,
          body TEXT,parsed TEXT,state TEXT,approver TEXT DEFAULT '',source TEXT DEFAULT '',decided TEXT DEFAULT '',
          note TEXT DEFAULT '')""")
        c.execute("""CREATE TABLE IF NOT EXISTS vex_events(seq INTEGER PRIMARY KEY,hash TEXT,at TEXT,state TEXT,
          by TEXT,source TEXT,note TEXT)""")


def _event(c, key, state, by="", source="", note=""):
    at = datetime.now(UTC).isoformat()
    c.execute("UPDATE vex_documents SET state=?,approver=?,source=?,decided=?,note=? WHERE hash=?",
              (state, by, source, at, note, key))
    c.execute("INSERT INTO vex_events VALUES(NULL,?,?,?,?,?,?)", (key, at, state, by, source, note))


def add(path, text):
    """Store the original text. Returns its hash. The same file is stored once."""
    parsed = parse(text)
    key = hashlib.sha256(text.encode()).hexdigest()
    setup(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM vex_documents WHERE hash=?", (key,)).fetchone():
            return key
        if c.execute("SELECT count(*) FROM vex_documents").fetchone()[0] >= MAX_DOCUMENTS:
            raise Invalid([f"This workspace already has {MAX_DOCUMENTS} documents"])
        others = c.execute("SELECT hash,version,parsed FROM vex_documents WHERE doc=? AND state IN ('pending','approved')",
                           (parsed["id"],)).fetchall()
        # The author decides what is newer: first the version, then the time.
        if any((r["version"], json.loads(r["parsed"])["at"]) > (parsed["version"], parsed["at"]) for r in others):
            raise Invalid(["A newer version of this document is already stored"])
        c.execute("INSERT INTO vex_documents(hash,doc,version,at,body,parsed,state) VALUES(?,?,?,?,?,?,'pending')",
                  (key, parsed["id"], parsed["version"], datetime.now(UTC).isoformat(), text, dump(parsed)))
        for r in others:
            _event(c, r["hash"], "replaced", note=f"Replaced by version {parsed['version']}")
        _event(c, key, "pending")
    return key


def decide(path, key, approve, by, source="", note="", seen="pending"):
    """Approve a document by its hash, or withdraw it. Each needs a name."""
    if not isinstance(by, str) or not 1 <= len(by.strip()) <= 100:
        raise Invalid(["Enter who checked this"])
    if not all(isinstance(v, str) and len(v) <= 500 for v in (source, note)):
        raise Invalid(["Use at most 500 characters"])
    if approve and not source.strip():
        raise Invalid(["Enter where the document came from and how you checked its issuer"])
    if not approve and not note.strip():
        raise Invalid(["Enter why the document is withdrawn"])
    setup(path)
    with db(path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT state FROM vex_documents WHERE hash=?", (key,)).fetchone()
        if not row or row["state"] != seen or approve and seen not in ("pending", "revoked") or \
                not approve and seen not in ("pending", "approved"):
            raise Stale("The document changed after this page was opened. Reload and try again.")
        if approve and c.execute("SELECT 1 FROM vex_documents WHERE doc=(SELECT doc FROM vex_documents WHERE hash=?) "
                                 "AND hash!=? AND state IN ('pending','approved')", (key, key)).fetchone():
            raise Stale("Another version of this document is in use.")
        _event(c, key, "approved" if approve else "revoked", by.strip(), source.strip(), note.strip())


def documents(path):
    """Every stored document without its text, newest first."""
    setup(path)
    with db(path) as c:
        past = {}
        for r in c.execute("SELECT * FROM vex_events ORDER BY seq"):
            past.setdefault(r["hash"], []).append({k: r[k] for k in ("at", "state", "by", "source", "note")})
        return [dict(hash=r["hash"], state=r["state"], stored=r["at"], approver=r["approver"], source=r["source"],
                     decided=r["decided"], note=r["note"], events=past.get(r["hash"], []), **json.loads(r["parsed"]))
                for r in c.execute("SELECT * FROM vex_documents ORDER BY at DESC,hash")]


def original(path, key):
    setup(path)
    with db(path) as c:
        row = c.execute("SELECT body FROM vex_documents WHERE hash=?", (key,)).fetchone()
    return row["body"] if row else None


def related(docs, subject):
    """Statements that mention this CVE, each with how it relates to the finding."""
    rows = []
    for doc in docs:
        for s in doc["statements"]:
            level, why, scope = match(s, subject)
            # Another product with the same library is worth a line. Another CVE is not.
            if level == "other" and why == "it is about another vulnerability":
                continue
            rows.append(dict(key=digest([doc["hash"], s["index"]])[:24], document=doc["hash"], doc_id=doc["id"],
                             doc_version=doc["version"], author=doc["author"], state=doc["state"], statement=s["index"],
                             level=level, why=why, scope=scope, at=s["at"],
                             **{k: s[k] for k in ("status", "justification", "impact_statement", "action_statement",
                                                  "status_notes")}))
    return rows


# -------------------------------------------------------------------- export
def export(items, author, now):
    """One OpenVEX document with this organization as the author.

    ``items`` are (cve, component purl, product, status, text fields). The
    issuer of a vendor document is named in the notes and never as the author.
    """
    author = (author or "").strip()
    if not 1 <= len(author) <= 200:
        raise Invalid(["Enter the organization that makes these statements"])
    if not items:
        raise Invalid(["Nothing to export. Only approved exclusions of assets with a recorded product are written"])
    at = now.astimezone(timezone.utc).isoformat()
    statements = []
    for cve, component, product, status, texts in items:
        target = dict(**({"@id": product["purl"], "identifiers": {"purl": product["purl"]}} if product["purl"] else {}),
                      **({"hashes": {"sha-256": product["digest"].removeprefix("sha256:")}} if product["digest"] else {}))
        target["subcomponents"] = [{"@id": component, "identifiers": {"purl": component}}]
        statements.append(dict(vulnerability={"name": cve}, products=[target], status=status, timestamp=at,
                               **{k: v for k, v in texts.items() if v}))
    statements.sort(key=dump)
    body = {"@context": CONTEXT, "author": author, "role": "Operator assessment", "timestamp": at, "version": 1,
            "tooling": "PatchTriage", "statements": statements}
    body["@id"] = "urn:patchtriage:vex:" + digest(body)[:32]
    text = json.dumps(body, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    parse(text)  # never hand out a document that could not be read back
    return text
