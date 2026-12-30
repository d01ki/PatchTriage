"""Triage criteria: one definition for the rules, the AI prompts and the UI.

The SSVC Deployer table stays the only source of the decision. These criteria
do two things around it, always the same way for the same inputs:

* ``classify`` names the kind of vulnerability from its CVSS vector and CWEs.
* ``focus`` orders findings that share one SSVC decision, so an analyst sees
  an internet-facing takeover before a local or denial-of-service issue.

``suggestions`` lists SSVC inputs the published metrics support. They are
candidates for the review form. Nothing here writes an SSVC input.
"""
from __future__ import annotations

import re

from .models import Finding

VERSION = "1"

# Order matters: CWE families that mean "runs code" or "skips authentication".
CODE_EXECUTION = {77, 78, 94, 95, 96, 98, 119, 120, 121, 122, 123, 134, 190, 415, 416,
                  434, 502, 787, 843, 913, 917, 1321, 1336}
AUTH_BYPASS = {287, 288, 289, 290, 294, 302, 303, 304, 305, 306, 322, 384, 425, 639,
               798, 862, 863, 1390, 1391, 1392, 1393}

CLASSES = {
    "unauth_rce": "Unauth. RCE or takeover",
    "auth_bypass": "Authentication bypass",
    "remote_unauth": "Unauth. data access",
    "remote_limited": "Unauth., limited impact",
    "authenticated": "Requires an account",
    "adjacent": "Adjacent network only",
    "client": "Needs user interaction",
    "local": "Local access required",
    "dos": "Denial of service only",
    "unknown": "Not classified",
}
SEVERE = ("unauth_rce", "auth_bypass", "remote_unauth")
QUIET = ("dos", "local", "client", "adjacent", "authenticated", "remote_limited")

FOCUS = {"first": "Act first", "normal": "Standard", "watch": "Watch"}
RANK = {"first": 2, "normal": 1, "watch": 0}

# Shown in the UI and sent to agents verbatim. Keep in step with ``focus``.
CRITERIA = (
    ("first", "Exploitation is active (CISA KEV or CISA Vulnrichment)."),
    ("first", "Unauthenticated RCE, authentication bypass or unauthenticated data access "
              "on an internet-facing system. An unconfirmed exposure counts as internet-facing."),
    ("watch", "Denial of service only, local, client-side, adjacent, limited-impact or "
              "account-required issues without a public exploit."),
    ("watch", "Any issue without a public exploit on a system confirmed as local "
              "(System Exposure: Small)."),
    ("normal", "Everything else, including the severe classes on an internal system such as a "
               "backend database, any public exploit, and unclassified vulnerabilities."),
    ("normal", "Denial of service is never on watch when an outage was confirmed to stop an "
               "essential function (Mission Impact: MEF Failure or Mission Failure)."),
)


def _metrics(vector: str) -> dict[str, str]:
    return dict(part.split(":", 1) for part in (vector or "").upper().split("/") if ":" in part)


def _cwe(values) -> set[int]:
    found = (re.fullmatch(r"CWE-([0-9]{1,6})", str(v), re.IGNORECASE) for v in values or [])
    return {int(m[1]) for m in found if m}


def classify(vector: str, cwes=()) -> dict:
    """The vulnerability class and the published facts behind it (CVSS v2 to v4)."""
    m = _metrics(vector)
    impact = [m.get("V" + k, m.get(k)) for k in "CIA"]
    if "VC" in m:  # CVSS v4 rates the systems behind the vulnerable one separately
        impact = [max(v, m.get("S" + k, "N"), key="NLH".find) if v else v for v, k in zip(impact, "CIA")]
    if m.get("AV") not in ("N", "A", "L", "P") or None in impact:
        # An incomplete vector must not look like a low-impact vulnerability.
        return {"key": "unknown", "label": CLASSES["unknown"], "evidence": ["No complete CVSS vector was published"]}
    if "AU" in m and "VC" not in m:  # CVSS v2 writes Au, and P/C instead of L/H
        access = "N" if m["AU"] == "N" else "L"
        impact = [{"C": "H", "P": "L"}.get(v, v) for v in impact]
    else:
        access = m.get("PR", "N")
    ids = _cwe(cwes)
    high = [v == "H" for v in impact]
    evidence = [f"CVSS {'/'.join(f'{k}:{m[k]}' for k in ('AV', 'AC', 'PR', 'AU', 'UI') if k in m)}, "
                f"impact C:{impact[0]} I:{impact[1]} A:{impact[2]}"]
    if impact[0] == impact[1] == "N":
        key = "dos" if impact[2] != "N" else "remote_limited"
    elif m["AV"] in ("L", "P"):
        key = "local"
    elif m["AV"] == "A":
        key = "adjacent"
    elif m.get("UI", "N") != "N":
        key = "client"
    elif access != "N":
        key = "authenticated"
    elif ids & AUTH_BYPASS and any(high[:2]):
        key = "auth_bypass"
    elif all(high) or (ids & CODE_EXECUTION and high[1]):
        key = "unauth_rce"
    elif any(high[:2]):
        key = "remote_unauth"
    else:
        key = "remote_limited"
    used = sorted(ids & (AUTH_BYPASS if key == "auth_bypass" else CODE_EXECUTION if key == "unauth_rce" else set()))
    if used:
        evidence.append(", ".join(f"CWE-{n}" for n in used))
    return {"key": key, "label": CLASSES[key], "evidence": evidence}


def focus(kind: str, exploitation: str, exposure: str, exposure_confirmed: bool,
          mission: str = "", mission_confirmed: bool = False) -> tuple[str, str]:
    """Attention within one SSVC decision. Only confirmed context lowers it."""
    if exploitation == "active":
        return "first", "Exploitation is active"
    if kind in SEVERE and exposure == "open":
        return "first", CLASSES[kind] + (" on an internet-facing system" if exposure_confirmed
                                         else ", and exposure is not confirmed")
    if exploitation == "public_poc":
        return "normal", "A public exploit exists"
    if kind == "dos" and mission_confirmed and mission in ("mef_failure", "mission_failure"):
        return "normal", "An outage stops an essential function"
    if kind in QUIET:
        return "watch", CLASSES[kind] + ", no public exploit"
    if exposure_confirmed and exposure == "small":
        return "watch", "Local system, no public exploit"
    if kind == "unknown":
        return "normal", "The vulnerability is not classified"
    return "normal", CLASSES[kind] + " on an internal system"


def suggestions(vector: str, kind: str) -> list[dict]:
    """Automatable candidates that the published metrics support."""
    m = _metrics(vector)
    if m.get("AU") in ("Y", "N") and "VC" in m:
        return []  # CVSS v4 states it; SSVC already uses it
    if kind in ("local", "client"):
        why = "Needs local access" if kind == "local" else "Needs an action by a user"
        return [{"field": "automatable", "value": "no",
                 "reason": why + ", so an attacker cannot reliably automate every step."}]
    if kind in ("unauth_rce", "auth_bypass") and m.get("AC") == "L" and m.get("AT", "N") == "N":
        return [{"field": "automatable", "value": "yes",
                 "reason": "Reachable over the network with low complexity, no account and no user action."}]
    return []


def evaluate(finding: Finding, assessment: dict) -> dict:
    """The criteria applied to one assessed finding."""
    e = finding.enrichment
    kind = classify(e.nvd_cvss_vector, e.cwe_ids)
    exposure, mission, auto = (assessment[k] for k in ("system_exposure", "mission_impact", "automatable"))
    level, reason = focus(kind["key"], assessment["exploitation"]["value"], exposure["value"],
                          not exposure["needs_confirmation"], mission["value"],
                          not mission["needs_confirmation"])
    return {"version": VERSION, "class": kind["key"], "class_label": kind["label"],
            "evidence": kind["evidence"], "focus": level, "focus_label": FOCUS[level], "reason": reason,
            "suggestions": suggestions(e.nvd_cvss_vector, kind["key"]) if auto["needs_confirmation"] else []}


def prompt() -> str:
    """The same criteria as text for the agents."""
    lines = [f"Organization triage criteria, version {VERSION}:"]
    lines += [f"- {FOCUS[level]}: {text}" for level, text in CRITERIA]
    lines.append("Vulnerability classes: " + "; ".join(CLASSES.values()) + ".")
    return "\n".join(lines)
