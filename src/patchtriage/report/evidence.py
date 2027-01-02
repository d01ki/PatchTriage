"""The evaluation of a workspace as one JSON or HTML file, the same as on screen."""
import json
from html import escape

from .fonts import font_css

KEEP = ("id", "cve", "target", "package", "version", "component_purl", "product", "deployment", "decision", "path", "tree", "kev",
        "poc", "reach", "code_path", "evidence", "exposure", "review", "missing", "policy", "applicability", "reachability",
        "conflicts", "due", "overdue", "at", "rank", "points")
ORIGINS = {"external": "External", "internal": "Internal", "local": "Local", "user_action": "User action"}


def render_json(data):
    queue = [{k: r.get(k) for k in KEEP} | dict(changes=data["changes"].get(r["id"], []))
             for r in sorted(data["rows"], key=lambda r: r["rank"]) if not r["excluded"]]
    body = dict(format="patchtriage-evidence/1", created=data["at"], policy=data["profile"], findings=queue,
                excluded=[{k: v for k, v in d.items() if k != "target_id"} for d in data["excluded"]])
    return json.dumps(body, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def _e(value):
    return escape(str(value if value is not None else ""))


def _list(items, empty="None"):
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else f"<p>{_e(empty)}</p>"


def _finding(row, changes):
    a, r = row["applicability"], row["reachability"]
    routes = "".join(f"<tr><td>{_e(ORIGINS[x['origin']])}, {_e(x['kind'])}</td><td>{_e(x['entry'] or x['id'])}</td>"
                     f"<td>{_e(x['function'] or 'Not recorded')}</td><td>{_e(x['verdict'])}</td>"
                     f"<td>{_e(', '.join(x['evidence']) or 'None')}</td></tr>" for x in r["routes"])
    points = "".join(f"<tr><td>{_e(p['key'].replace('_', ' ').capitalize())}</td><td>{_e(p['label'])}</td><td>{_e(p['source'])}"
                     f"{' (default, not confirmed)' if p['confirm'] else ''}</td></tr>" for p in row["points"])
    past = [f"{c['at'][:16]}: {c['applicability']}, reachability {c['reachability']}, {c['decision']}, {c['focus']} ({', '.join(c['causes'])})" for c in changes]
    product = row["product"]
    build = " ".join(v for v in (product["purl"] or product["name"], product["version"], product["digest"]) if v) or "not recorded"
    return f"""<section><h2>{_e(row['cve'])} · {_e(row['decision'])} <small>{_e(row['policy']['focus_label'])}
{' · Needs review' if row['review'] else ''}</small></h2>
<p>{_e(row['target'])} · {_e(row['package'])} {_e(row['version'])} · Product and build: {_e(build)}</p>
<h3>Applicability: {_e(a['label'])}</h3>{_list([f"{b['source']}: {b['text']}" for b in a['basis']])}
<h4>Open points</h4>{_list(a['conflicts'] + a['gaps'])}
<h3>Reachability: {_e(r['overall'])}</h3><p>{_e(r['note'])}. Analyst record: {_e(row['reach'])}{': ' + _e(row['evidence']) if row['evidence'] else ''}</p>
{'<table><tr><th>Origin</th><th>Entry</th><th>Function</th><th>Result</th><th>Evidence</th></tr>' + routes + '</table>' if routes else '<p>No route is recorded.</p>'}
<h4>Questions</h4>{_list(r['questions'])}
<h3>SSVC</h3><p><code>{_e(row['path'])}</code> · {_e(row['tree'])}</p><table><tr><th>Input</th><th>Value</th><th>Source</th></tr>{points}</table>
<h3>Order</h3><p>{_e(row['policy']['reason'])}. Criteria {_e(row['policy']['version'])}, organization settings {_e(row['policy']['profile'])}.</p>
<h3>Changes</h3>{_list(past, 'No change is recorded yet.')}</section>"""


def render_html(data):
    queue = sorted((r for r in data["rows"] if not r["excluded"]), key=lambda r: r["rank"])
    out = "".join(
        f"<tr><td class=\"cve\">{_e(d['cve'])}</td><td>{_e(d['target'])}</td><td>{_e(d['package'])} {_e(d['version'])}</td>"
        f"<td>{_e('Not affected' if d['status'] == 'not_affected' else 'Fixed')}</td>"
        f"<td>{_e(d['evidence'])}<br>{_e('; '.join(b['issuer'] + ': ' + b['text'] for b in d['basis']['candidates']))}</td>"
        f"<td>{_e(d['approver'])}, {_e(d['at'][:10])}</td><td>{_e(d['expires'][:10])}</td>"
        f"<td>{_e(d['state'].replace('_', ' '))}<br>{_e('; '.join(d['why']))}</td></tr>" for d in data["excluded"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PatchTriage evidence report</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:">
<style>{font_css()}body{{color:#1b1f33;max-width:1100px;margin:32px auto;padding:0 20px}}
section{{border-top:1px solid #e3e6ee;padding:12px 0}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #e3e6ee;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#edf0f8}}
h1{{color:#4e12e2}}small{{color:#5a6178;font:var(--type-description);letter-spacing:normal}}.cve{{font:var(--type-cve);letter-spacing:var(--track-cve);white-space:nowrap}}</style></head><body><h1>PatchTriage evidence report</h1>
<p>Created {_e(data['at'][:16])} UTC · {len(queue)} findings in the queue. Assessment based on the evidence provided.</p>
{''.join(_finding(r, data['changes'].get(r['id'], [])) for r in queue) or '<p>No findings in the queue.</p>'}
<h2>Exclusion history</h2>{'<table><tr><th>CVE</th><th>Asset</th><th>Component</th><th>Result</th><th>Evidence</th><th>Approved</th><th>Review by</th><th>State</th></tr>' + out + '</table>' if out else '<p>Nothing was excluded.</p>'}
</body></html>
"""
