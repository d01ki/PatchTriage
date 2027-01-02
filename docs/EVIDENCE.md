# Evidence-aware triage

A scanner says that a package version is listed for a CVE. This page explains how
PatchTriage records whether that matters for **your** build, which input can reach
the function, and when a finding may leave the queue.

Everything here is optional. Without an SBOM, a VEX document, asset details or an
AI key, PatchTriage works as before, and open points are shown as **not confirmed**.

## Rules that always hold

- The [SSVC Deployer table](GUIDE.md#why-patchtriage-uses-ssvc) alone decides the
  priority. The same confirmed inputs and the same table give the same decision.
  AI, VEX documents and organization settings cannot change it.
- "Not confirmed" is not "no". A missing fact never lowers attention.
- Only a person excludes a finding, for an exact version and build, with evidence
  and a date for the next review. An exclusion is not **Defer** and is counted apart.
- Nothing is deleted. Scanner findings, earlier decisions and the original text of
  every VEX document stay.

## How a finding is assessed

```mermaid
flowchart LR
  SBOM["SBOM or scan"] --> UNIT["One finding:<br/>asset, build, component,<br/>version, CVE"]
  DET["Asset details<br/>(routes, settings, evidence)"] --> APP
  VEX["Approved OpenVEX<br/>document"] --> APP
  UNIT --> APP{"Does it apply<br/>to this build?"}
  DET --> REACH["Reachability<br/>per route"]
  UNIT --> SSVC["SSVC table"]
  FEED["KEV, NVD, EPSS"] --> SSVC
  APP -->|"exact evidence and<br/>approval of a person"| OUT[("Exclusion history")]
  APP -->|"affected, not confirmed<br/>or contradictory"| QUEUE["Priority queue"]
  SSVC --> QUEUE
  REACH --> QUEUE
  OUT -->|"date, build or<br/>evidence changed"| QUEUE
  AI["AI agents<br/>(optional)"] -.->|"quoted proposals"| PERSON["Analyst"]
  PERSON --> DET
  PERSON --> SSVC
```

| Step | Code | Stored in `decisions.sqlite3` |
|---|---|---|
| Read an SBOM, match and enrich | `assess.py`, `ingest/`, `webapp/runner.py` | |
| One versioned finding per asset input revision, component, version and CVE | `watch.py` | `watched`, `history` |
| Product, build, routes, settings and evidence | `deployment.py` | `deployments`, `inventory`, `subjects` |
| OpenVEX: read, match, approve, write | `vex.py` | `vex_documents`, `vex_events` |
| Does it apply, and the decisions of people | `applicability.py` | `determinations` |
| Which input reaches the function | `reachability.py` | |
| Put it together, keep inputs and results, replay | `evaluation.py` | `contexts`, `profiles` |
| Order inside one SSVC decision | `policy.py` | |
| Review of SSVC inputs | `review.py` | `reviews` |
| Check every AI answer | `evidence_validation.py`, `research.py` | `research`, `steps`, `judgements` |

## Record what runs

**Assets → Evidence and VEX → an asset.** Fill in the form or import a JSON file.
Each save is a new revision, and only findings of that asset are assessed again.

- **Product and build.** Package URL, version and SHA-256 of the build. Read from
  the SBOM if it names its product. Without these, a VEX document can not match.
- **Components and settings.** Is the component, the affected code or the feature
  in this build? Is it on, loaded or called? Is the patch included?
- **Routes.** Origin, entry, service, function, and the controls on the way. Say
  separately when every route of an origin is listed.
- **Evidence.** Source, scope, times, build and your decision. Other entries refer
  to it by ID. Evidence that is rejected, expired or from another build proves nothing.

Affected code differs between CVEs. An entry about a function, a feature, affected
code or a patch counts only for the CVEs it names.

[`storefront.details.json`](examples/evidence/storefront.details.json) is a complete
example. The page also offers one to download. Errors name the field that is wrong,
and nothing is saved until all are fixed.

## Import an OpenVEX document

OpenVEX 0.2.0 JSON, up to 2 MB. CSAF and CycloneDX VEX are not supported yet.
PatchTriage never opens a link in a document.

1. **Import OpenVEX** shows which findings would match. Nothing is stored yet.
2. **Store document**, then **Approve document** after you checked where it came from
   and who issued it. Approval belongs to the SHA-256 of that file. A newer version
   replaces it and needs a new approval.
3. Decide each exact match, one by one or together.

| Match | Meaning |
|---|---|
| Exact match | Same CVE, product, component, version and, if stated, build |
| Not enough to compare | A version, build or product is unknown, or the product is given as CPE only |
| Other version or build | The statement covers something you do not run |
| Other product | For example the same component in another product |

`affected` and `under_investigation` never exclude. Contradictory statements about the
same build are shown as **Conflicting evidence**, and the finding keeps its priority.

Without VEX you can use recorded facts in the same way: a component, code or feature
that is not in this build. Each needs accepted build, configuration or vendor
evidence for exactly this build. A version that is not older than every fix your
scanner lists is offered as **Fixed**. A published fix alone excludes nothing.

## When an exclusion ends

It returns to the queue, with the reason and the earlier record, when its date
passes, the document is withdrawn, replaced or contradicted, the product or build
changes, the SBOM changes while no build digest is recorded, or the recorded setting
or its evidence changes. If CISA adds the CVE to KEV, the exclusion holds but asks
for another look under **Needs review**.

**Export OpenVEX** writes your approved exclusions under your own name. A vendor
whose document you used is named in the notes only. Open findings are included as
`under_investigation` only when you select them.

## Reachability

Each route gets its own result: **Reachable**, **Possible**, **Unknown** or
**Unreachable**. It is an assessment based on the evidence provided. PatchTriage
sends nothing to your systems and analyses no code.

- **Reachable** needs accepted evidence of an open route, a call of the function and
  input that the sender controls.
- **Unreachable** needs all routes of the origin to be listed, a control other than
  a WAF or a sign-in that is shown to work on this build, and network evidence.
- A WAF, an internal placement, a product type or a period without calls never makes
  a finding unreachable. They lead to questions instead.
- One reachable route is enough for the finding to count as reachable.

The result never sets System Exposure. If the routes point to another value, the
finding shows it with the decision before and after. You change it in **Assets**.

## Organization settings

**Settings → Organization settings** can change, per vulnerability class, the
attention inside one SSVC decision and the number of days until a review. **Preview**
lists the findings that would change. Protections win: known exploitation is always
**Act first**, a public exploit or a confirmed outage of an essential function is
never **Watch**, and an unconfirmed exposure never lowers a finding. Unknown names and
values are refused, and the last valid version stays in use.

## Try it with two products

The files in [`docs/examples/evidence`](examples/evidence) describe two invented
products with the same component and CVE-2021-23337. No AI is needed. Matching an
SBOM asks OSV.dev.

1. Add two assets, **Storefront** and **Agent**. Attach `storefront.cdx.json` and
   `agent.cdx.json`, and run triage.
2. Import `storefront.details.json` for Storefront. The finding becomes **Reachable**.
3. Import `agent.openvex.json`, approve it and exclude the match. Only the Agent
   finding for CVE-2021-23337 leaves the queue.
4. Change the build digest of Agent. The finding returns with the reason.

`tests/browser_evidence.py` runs the same steps offline, including a KEV addition.

## Reports, backup and replay

**Triage → HTML report** or **JSON** contains what the page shows: the queue in
order, routes, open points and the exclusion history.

```bash
patchtriage backup ../patchtriage-backup   # every workspace, without keys
patchtriage replay                         # repeat stored results, offline and without AI
patchtriage vex-check vendor.openvex.json  # check a document without storing it
```

With Docker, run them in the GUI container, which holds the data, and copy the
backup out:

```bash
docker compose exec gui patchtriage backup /home/patchtriage/.cache/backup
docker compose cp gui:/home/patchtriage/.cache/backup ./patchtriage-backup
docker compose exec gui rm -r /home/patchtriage/.cache/backup
```

**Update from an earlier version.** Tables are added at the first start. Existing
decisions, reviews and history are not rewritten, and new fields start as not
confirmed. Make a backup first. **To restore**, stop PatchTriage, move the current data
folder away, copy the backup in its place and start again. The older version ignores
the new tables, so a downgrade keeps working with the same data. Your browser opens
its workspace with its cookie, so use the same browser profile.

## Limits

- Matching needs package URLs. Free text and CPE names never match exactly.
- Routes and settings are what you recorded. PatchTriage cannot tell if they are true.
- Approver names are typed in, because there is no sign-in. They are not proof of identity.
- OpenVEX signatures are not verified. Check the origin before you approve.
