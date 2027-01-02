"""Which input can reach the affected function, route by route.

It evaluates the routes, settings and observations that were recorded for an
asset. It sends nothing to the asset and analyses no code. The result is shown
next to the analyst's own record; it changes neither System Exposure nor SSVC.
"""
from . import deployment
from .deployment import ORIGINS

NOTE = "Assessment based on the evidence provided"
NAMES = {"external": "outside the organization", "internal": "the internal network", "local": "a local account",
         "user_action": "an action of a user"}
# A filter in front of a service can be bypassed, so it never proves a denial.
PARTIAL = ("waf", "authentication")


def _code(route, parts, evidence, good, exact, cve):
    """The code path that the evidence supports, and what is missing."""
    if route["code_path"] != "unknown":
        claims = [(route["code_path"], route["evidence"], None, route["cves"])]
    else:
        claims = [(p["code_path"], p["evidence"], p["observation"], p["cves"]) for p in parts if p["code_path"] != "unknown"]
    kinds = {e["id"]: e["kind"] for e in evidence}
    states, gaps = set(), []
    for state, ids, seen, cves in claims:
        if cve not in cves:
            gaps.append(f"Is the recorded function the one that {cve} affects? Add the CVE to the entry.")
            continue
        if state == "called":
            if good & set(ids):
                states.add("called")
            else:
                gaps.append("Which accepted evidence shows that the function is called?")
        elif seen and seen["complete"] == "yes" and any(i in exact and kinds[i] != "runtime" for i in ids):
            states.add("not_called")
        else:
            gaps.append("No call was seen, but the observation does not cover every case. Is the function used at all?")
    if "called" in states:
        return "called", gaps
    return ("not_called" if states else "unknown"), gaps or ([] if states else ["Is the affected function called on this route?"])


def _route(route, facts, product, at):
    good = deployment.usable(facts["evidence"], product, at)
    exact = deployment.usable(facts["evidence"], product, at, build=True)
    kinds = {e["id"]: e["kind"] for e in facts["evidence"]}
    cited = [i for i in route["evidence"] if i in good]
    shown = any(kinds[i] in ("network", "configuration") for i in cited)
    gaps = []
    if route["allowed"] == "yes":
        network = "reachable" if shown else "possible"
        if not shown:
            gaps.append("Which accepted network evidence shows that this route is open?")
    elif route["allowed"] == "no":
        effective = [c for c in route["controls"] if c["effective"] == "yes" and c["kind"] not in PARTIAL
                     and set(c["evidence"]) & exact]
        network = "unreachable" if effective and shown and facts["complete"][route["origin"]] == "yes" else "unknown"
        if network == "unknown":
            if facts["complete"][route["origin"]] != "yes":
                gaps.append(f"Are all routes from {NAMES[route['origin']]} listed?")
            if not effective:
                gaps.append("Which control blocks this route on the deployed build, and what shows that it works?")
            if not shown:
                gaps.append("Which accepted network evidence shows that this route is closed?")
    else:
        network = "unknown"
        gaps.append(f"Is this route open from {NAMES[route['origin']]}?")
    code, missing = _code(route, facts["components"], facts["evidence"], good, exact, facts["cve"])
    control = route["input_control"] if route["input_control"] == "no" or cited else "unknown"
    if network != "unreachable":
        gaps += missing
        if control != "yes":
            gaps.append("Can the sender control the input that reaches the function?")
        if route["kind"] == "indirect":
            gaps.append("Does the vulnerability accept input that arrives through another service?")
        if any(c["kind"] == "waf" for c in route["controls"]):
            gaps.append("Which inputs does the WAF let through? A WAF alone does not make the function unreachable.")
        if route["authentication"] == "unknown":
            gaps.append("Does this entry need an account?")
    verdict = ("unreachable" if network == "unreachable" else
               "reachable" if (network, code, control) == ("reachable", "called", "yes") else
               "possible" if network in ("reachable", "possible") else "unknown")
    used = {i for c in route["controls"] for i in c["evidence"]} | {i for p in facts["components"] for i in p["evidence"]}
    return {**{k: route[k] for k in ("id", "origin", "kind", "zone", "entry", "service", "function", "authentication")},
            "verdict": verdict, "network": network, "code_path": code, "input_control": control,
            "controls": [dict(kind=c["kind"], target=c["target"], effective=c["effective"]) for c in route["controls"]],
            "evidence": sorted(set(route["evidence"]) | used), "open": gaps}


def _shared(facts):
    """Settings on which every record about the component agrees, as fixed words."""
    known = {}
    for name in ("code_present", "feature_enabled", "loaded", "patched", "code_path"):
        values = {p[name] for p in facts["components"]}
        known[name] = values.pop() if len(values) == 1 else "unknown"
    return dict(known, controls=sorted({c["kind"] for r in facts["routes"] for c in r["controls"]}))


def evaluate(facts, product, at):
    """``facts`` from ``deployment.relevant``. The same facts always give the same answer."""
    routes = [_route(r, facts, product, at) for r in facts["routes"]]
    verdicts = {r["verdict"] for r in routes}
    origins, questions = {}, []
    for origin in ORIGINS:
        own = {r["verdict"] for r in routes if r["origin"] == origin}
        done = facts["complete"][origin] == "yes"
        origins[origin] = (next(v for v in ("reachable", "possible", "unknown", "unreachable") if v in own) if own
                           else "no_route" if done else "not_recorded")
        if not done and "reachable" not in own:
            questions.append(f"Are all routes from {NAMES[origin]} listed?" if own else
                             f"Is there a route from {NAMES[origin]}?")
    if "reachable" in verdicts:
        overall = "reachable"
    elif "possible" in verdicts:
        overall = "possible"
    elif verdicts == {"unreachable"} and set(facts["complete"].values()) == {"yes"}:
        overall = "unreachable"
    else:
        overall = "unknown"
    # Open points of the most likely route come first.
    ranked = sorted(routes, key=lambda r: (("reachable", "possible", "unknown", "unreachable").index(r["verdict"]), r["id"]))
    asked = [q for r in ranked for q in r["open"]] + questions
    return dict(overall=overall, routes=routes, origins=origins, questions=list(dict.fromkeys(asked))[:8], note=NOTE, facts=_shared(facts),
                collected=bool(facts["routes"] or facts["components"]))


def exposure(result):
    """The System Exposure these routes point to, with the reason. None when they do not say.

    Only ever a suggestion for Assets. A lower value needs all outside routes to be listed.
    """
    network = {(r["origin"], r["kind"]) for r in result["routes"] if r["network"] == "reachable"}
    if ("external", "direct") in network:
        return "open", "An open route leads directly from outside the organization to this asset"
    if result["origins"]["external"] not in ("no_route", "unreachable"):
        return None
    if any(origin == "internal" for origin, _ in network):
        return "controlled", "All outside routes are listed and closed. The internal network can reach this asset"
    if result["origins"]["internal"] in ("no_route", "unreachable") and network:
        return "small", "No network route is open. Only local or user-started routes remain"
    return None
