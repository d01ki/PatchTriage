# PatchTriage guide

Detailed reference. For installation and first run, see the [README](../README.md).
All commands below run inside Docker; from PowerShell prefix them with
`docker compose run --rm triage` (for example
`docker compose run --rm triage run /work/trivy.json --html /out/report.html`).
Files under the repository folder appear at `/work`; reports written to `/out`
land in `./out`.

## Why PatchTriage uses SSVC

PatchTriage is an **SSVC-first patch deployment decision tool**. It implements
the published CERT/CC Deployer decision model (`ssvc:DT_DP:1.0.0`) rather than
inventing a proprietary risk score. For every finding, the engine records the
four decision points that determine deployment timing:

```text
Exploitation + System Exposure + Automatable + Human Impact
                              |
                              v
           Defer / Scheduled / Out-of-Cycle / Immediate
```

Mission Impact and Safety Impact are combined through the published Human
Impact table. CISA KEV can establish `Exploitation = Active`, but it does not
bypass the SSVC tree; EPSS and CVSS remain visible supporting evidence instead
of silently becoming a new score. Unknown inputs use the official conservative
defaults and are flagged for confirmation.

The implementation is checked offline against all **72 Deployer paths** and
all **16 Human Impact combinations** with `patchtriage verify`. See the
[reviewer validation protocol](VALIDATION.md).

## Supported inputs

The **Upload SBOM** button accepts:

- Trivy JSON;
- Grype JSON;
- osv-scanner JSON;
- CycloneDX JSON SBOM;
- SPDX JSON SBOM.

Scanner JSON already contains vulnerabilities. An SBOM contains components,
not vulnerability findings, so PatchTriage resolves its packages through
[OSV.dev](https://osv.dev) before assessment. That SBOM path therefore needs
network access; the bundled demo does not.

The **Import repository** button has two acquisition paths behind the same GUI
and API contract:

- `github.com` URLs use GitHub's Dependency Graph SBOM API. Repository code is
  not cloned or executed. A local deployment reads `GITHUB_TOKEN` or `GH_TOKEN`
  from the environment and uses the repository access granted to that token.
- The local Docker GUI can also accept generic HTTPS Git URLs. It clones
  into a disposable directory with hooks, submodules, LFS, and interactive
  prompts disabled, then uses the pinned OSV-Scanner v2 binary in
  static source-scan mode. A trusted empty scanner configuration prevents the
  repository from supplying ignore rules. Package managers and repository code
  are never run.

A GitHub `tree/<ref>` is retained as provenance, but GitHub's SBOM endpoint is
repository-wide, so the result is marked partial instead of claiming a
ref-specific scan.

See [Repository import and coverage model](REPOSITORY_IMPORT.md) for the
support matrix, threat boundary, coverage states, and deployment controls.

## Authoritative decision points: CISA Vulnrichment

The hardest SSVC inputs to answer are the vulnerability-specific ones. CISA
publishes them itself: through the **Vulnrichment** program it acts as an
Authorized Data Publisher on the CVE record, adding **Exploitation**,
**Automatable**, and **Technical Impact**. PatchTriage reads those decision
points straight from the official CVE record and prefers them over its own
heuristics, because "CISA assessed this" outranks "we inferred it".

What that changes, measured on a 12-CVE mix of KEV headliners and quiet
library CVEs:

| | Before | With Vulnrichment |
|---|---:|---:|
| Findings needing analyst confirmation | 12 / 12 | **3 / 12** |
| Automatable answered authoritatively | 0 | **9** |
| Corrected *down* from the conservative "assume Yes" | — | **4** |

That last row matters most: those four findings were being over-prioritized
by the conservative default. The bundled offline demo shows both directions on
two equally KEV-listed findings: CVE-2022-22965 (Spring4Shell) carries
Automatable = Yes and lands on **Immediate**, while CVE-2023-4911 carries
Automatable = No (local privilege escalation is not automatable at scale) and
lands on **Out-of-Cycle** instead of Immediate.

Roughly half of all CVEs carry a Vulnrichment assessment. The rest keep the
existing honest behavior: the official conservative default, visibly flagged
for confirmation. Absence of an assessment is never read as absence of risk,
and a local exploit reference that contradicts a published `none` is surfaced
as a conflict rather than silently dropped.

Cached for a week on disk; `--no-vulnrichment` disables the lookup, and the
offline demo ships a bundled snapshot so it still needs no network.

## CISA BOD 26-04: a separate response policy

[BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk)
(issued 2026-06-10) assigns remediation timelines with its own decision table,
published by CERT/CC as
[`cisa:DT_BOD2604:1.0.0`](https://certcc.github.io/SSVC/howto/cisa_response/).
PatchTriage evaluates it **next to** the SSVC Deployer result and never
changes that result.

| | SSVC Deployer | BOD 26-04 |
|---|---|---|
| Inputs | Exploitation, System Exposure, Automatable, Human Impact | In KEV, Publicly Exposed, Automatable, Technical Impact |
| Outcomes | Defer, Scheduled, Out-of-Cycle, Immediate | Fix on system upgrade, 60 days, 14 days, 3 days, 3 days & forensic triage |

**Applicability** is a per-target input: `required` (US federal civilian
executive branch system), `voluntary` (adopted by policy), `not_applicable`,
or `unknown` (the default). Only `required` and `voluntary` reach the
effective deadline; otherwise the BOD result is shown as a reference and the
existing SSVC behavior is unchanged.

**Inputs follow CISA's implementation guidance.** A failed KEV lookup leaves
In KEV unresolved. CISA's Automatable = No / Technical Impact = Total default
is applied only when both are unpublished after a completed Vulnrichment
lookup and the CVE is not in KEV. **Publicly Exposed** is its own answer —
not SSVC System Exposure; internet-exposure evidence can set it to Yes, but
nothing sets it to No except an explicit answer. Unresolved inputs show every
candidate outcome plus a clearly labelled *provisional* (most urgent) one.

**Effective action** names the rule that set it: `ssvc_only`, `bod_maximum`,
`workflow_target_stricter`, `bod_fix_on_upgrade`, or
`bod_unresolved_provisional`. Every obligation is kept — forensic triage
stays attached even when another deadline is shorter, and "fix on system
upgrade" is never turned into Defer or a number. BOD timelines are
calendar-day maximums counted from the earlier of the KEV addition or the
agency identifying the CVE on the asset; because that identification date is
not known to PatchTriage, no absolute due date is computed.

```bash
patchtriage run trivy.json --bod2604 voluntary --publicly-exposed yes \
  --html report.html -o report.json
```

The GUI has the same two inputs under **CISA BOD 26-04 policy**; an asset
inventory accepts `bod2604_applicability` and `publicly_exposed`. This is
decision support, not a compliance attestation: asset tagging, CDM reporting,
and the forensic triage itself remain the operator's responsibility.

## Fleet: assess an organization, not one repository

One deployed system is a *target*; an organization's repositories are a
*fleet*. The **Import organization…** button (GUI) and `patchtriage fleet`
(CLI) list a GitHub account's public repositories, turn each recently pushed
one into a target with its Dependency Graph SBOM attached — the exact same
no-clone, no-execution path and provenance rules as a single-repository
import — and merge the per-target SSVC results into one organization-wide,
outcome-ordered action queue.

```bash
patchtriage fleet https://github.com/your-org --limit 10 \
    --ssvc-exposure controlled --ssvc-mission-impact mef_support_crippled \
    --html fleet_report.html -o fleet.json
```

Boundaries, stated plainly:

- Aggregation never re-decides anything. Every finding's outcome was produced
  per target by the deterministic SSVC engine; the fleet view only merges and
  orders those results.
- Forks and archived repositories are skipped by default (`--include-forks`
  / `--include-archived` to opt in), and the listing reports exactly what was
  skipped or capped, so a fleet result is always explainable as "these
  repositories, chosen by this rule".
- Shared SSVC context supplied at import time is a starting point for
  triage, not a per-system assessment. Review each target's context in the
  GUI before treating its decision as final; unknown values use the official
  conservative defaults and stay flagged.
- One repository's failure (no dependency graph, too large) never aborts the
  rest; a provider rate limit or a target/quota ceiling stops the remainder
  visibly instead of half-succeeding in silence. Re-running an import is
  idempotent — already-imported repositories are recognized, not duplicated.
- Per-target coverage states carry into the fleet report, and unassessed
  targets are listed and excluded from every total, so an incomplete fleet
  can never look complete.

The hosted deployment caps repositories per import request
(`PATCHTRIAGE_MAX_FLEET_IMPORT_REPOS`, default 15) inside the existing
per-session target and evidence quotas, and its anonymous importer remains
public-repositories-only.

## What target context means

The GUI asks only for organizational inputs that belong to the official SSVC
Deployer method. Describe the deployed target and the credible consequence of
its failure, not the vulnerability itself.

| GUI field | What to assess | CERT/CC values | Default when unknown |
|---|---|---|---|
| System Exposure | How attackers can reach this deployed system | Small, Controlled, Open | Open |
| Mission Impact | Effect on Mission Essential Functions (MEFs) | Degraded, MEF Support Crippled, MEF Failure, Mission Failure | MEF Support Crippled |
| Safety Impact | Highest credible harm to people, systems, environment, finances, or well-being | Negligible, Marginal, Critical, Catastrophic | Marginal |

The SSVC engine evaluates the remaining decision points as follows:

- **Exploitation** is derived from authoritative threat evidence. A CISA KEV
  listing is Active; CISA's published Vulnrichment assessment is used next;
  public exploit evidence (NVD Exploit references or an Exploit-DB entry)
  can establish Public PoC. The GUI lets an analyst
  confirm the value for each finding. An analyst input cannot downgrade
  authoritative CISA KEV Active evidence; a conflicting input is kept visible
  and flagged for confirmation.
- **Automatable** is vulnerability-specific. PatchTriage prefers CISA's
  published Vulnrichment value, then CVSS v4 `AU`. If neither is available,
  the official conservative default is Yes and the GUI asks an analyst to
  confirm or replace the value. It is intentionally not a target-wide field.
- **Human Impact** is derived by the published CERT/CC table from the target's
  Mission Impact and Safety Impact.

`Unknown` is a PatchTriage capture state, not an additional SSVC value. The
official conservative default is applied and the inferred field remains
visibly marked for confirmation.

Official definitions:

- [SSVC Deployer decision tree](https://certcc.github.io/SSVC/howto/deployer_tree/)
- [System Exposure](https://certcc.github.io/SSVC/reference/decision_points/system_exposure/)
- [Automatable](https://certcc.github.io/SSVC/reference/decision_points/automatable/)
- [Mission Impact](https://certcc.github.io/SSVC/reference/decision_points/mission_impact/)
- [Safety Impact](https://certcc.github.io/SSVC/reference/decision_points/safety_impact/)
- [Human Impact](https://certcc.github.io/SSVC/reference/decision_points/human_impact/)

## Reading the result

SSVC produces a categorical deployment decision, not a numerical risk score.

| Outcome | Plain-language action | PatchTriage operational target |
|---|---|---:|
| Immediate | Act now | 3 days |
| Out-of-Cycle | Use the next available deployment opportunity | 14 days |
| Scheduled | Include in normal maintenance | 30 days |
| Defer | Monitor and reassess | 90 days |

The day targets are PatchTriage workflow defaults; they are not additional
CERT/CC decision values. Organizations should map them to their own policy.

The local GUI opens on **Overview**. Choose **Assets** in the sidebar, then add a
target or run the offline demo; saved results stay there after a refresh. Public
mode, and `PATCHTRIAGE_MONITOR=0`, open with the introduction **Patch what
matters first.** instead; there, choose **Open workspace**.

The desktop workspace keeps the target list and totals on the left and the selected result on
the right. At typical laptop viewport sizes (1280×720 and 1366×768), the demo's
Decision path, sources, and report links fit without scrolling the page.
Long queues and detailed evidence scroll within their tab; narrow screens
use a stacked layout. Controls and primary labels use readable 14–16 px text.

**Patch decisions** shows a compact outcome breakdown across assessed targets.
Select a target to see its highest-priority action and four result tabs:

- **Decision path**: pick a finding to see its route through the CERT/CC
  Deployer tree (Exploitation → System Exposure → Automatable → Human
  Impact → outcome), the alternatives at each level, and what each Human
  Impact value would yield. Values marked `?` are conservative defaults that
  need confirmation. NVD, CISA KEV, vendor and Exploit-DB links for the
  finding are listed below the tree;
- **Action queue**: one row per package change with its SSVC outcome,
  workflow target, CISA BOD 26-04 result and effective deadline;
- **Evidence & policy**: the highest-priority finding's supporting signals,
  policy details, audit evidence, and optional ranking comparison;
- **Review inputs**: confirm vulnerability-specific SSVC inputs and rerun.

**Open full report** and **Download HTML report** remain above the tabs.
**Review context** opens the target form; **Manage evidence** lets you replace
the scan/SBOM or import a repository. The full report retains all findings and
actions, including any beyond the GUI's display limits.

**Run all** queues work within the advertised concurrency limit. Brief polling
failures reconnect to the same server job; longer interruptions offer a
reconnect action rather than claiming that triage failed. Refreshing restores
current results, recent job failures, active jobs, and this tab's queued work.
Queued work is tied to the target's input revision, so changing the evidence
does not silently run a previously queued assessment against new inputs.

### Triage criteria: what to look at first

SSVC decides the priority. Many findings share a decision, so one fixed set of
criteria (`src/patchtriage/policy.py`, shown under **Settings**) orders them.
The rules, the console and every AI prompt use the same text.

| Vulnerability class (from CVSS and CWE) | Internet-facing or unconfirmed | Internal, e.g. backend database | Local or client only |
|---|---|---|---|
| Unauthenticated RCE, authentication bypass, unauthenticated data access | **Act first** | Standard | Watch |
| Denial of service, local, user interaction, adjacent, account required, limited impact | Watch | Watch | Watch |
| Not classified | Standard | Standard | Watch |

- Active exploitation (KEV or CISA Vulnrichment) is always **Act first**.
- A public exploit is never **Watch**.
- Denial of service is not **Watch** when you confirmed that an outage stops an
  essential function (Mission Impact MEF Failure or Mission Failure).
- An unconfirmed exposure counts as internet-facing. Only confirmed context
  lowers attention.

Organization settings can change the attention per class, within these limits. See
[evidence-aware triage](EVIDENCE.md#organization-settings).

The criteria do not change an SSVC outcome. To lower the outcome itself, confirm
its inputs: set System Exposure in **Assets**, and answer **Automatable** on the
vulnerability page. The form shows the decision each answer leads to, and
suggests an answer when the published metrics support one. For example, a
local-only vulnerability is not automatable.

SSVC is as accurate as its inputs. Until you confirm them, exposure and
Automatable assume the worst case, which ranks many findings too high. Mission
and safety impact assume a moderate case (Human Impact Low), which can rank a
**critical system too low**. Set all three once per asset to remove both errors.

### Where GUI data is stored

The scan/SBOM upload and generated HTML report are processed on the machine
running PatchTriage and stored under its configuration directory. With Docker
Compose this is the `config` volume mounted at
`/home/patchtriage/.config/patchtriage`.

The web GUI assigns each browser a random HttpOnly session cookie. Targets,
uploads, run summaries, and reports are stored in a separate server directory for that
anonymous session, so one visitor cannot list or open another visitor's data.
Public session data expires after six hours. Local monitoring extends inactive workspace retention to 30 days. Refreshing the page restores
the latest summary. Changing evidence, target context, or vulnerability-level
SSVC inputs invalidates the old summary and report before another run.

This is anonymous isolation, not user authentication. A person who obtains a
session cookie can access that session, so the public demo should not receive
confidential production scans. Use the local Docker deployment or add an
authentication proxy when assessing sensitive assets.

### Why Scheduled has no SSVC score

That is intentional. A Scheduled result is a complete SSVC outcome, not a
missing calculation. The GUI and HTML report still show:

- the four decision-point values and their evidence sources;
- confidence and any values that need confirmation;
- CVSS;
- EPSS 30-day probability;
- CISA KEV status;
- fixed-version availability;
- vendor advisories and the machine-audit result.

CVSS, EPSS, KEV, and fix availability remain visible as supporting evidence.
Inside the same outcome, the SSVC decision points are compared first, followed
by EPSS and CVSS tie-breakers. No values are added together into a score, and
no tie-breaker can override the categorical outcome.

### Zero findings and incomplete coverage

PatchTriage separates these states:

- **No findings reported** means a supplied scanner result contained no
  vulnerability records, or every queryable SBOM component was checked and no
  matching OSV record was returned.
- **Coverage incomplete or bounded** means at least one component lacked a
  usable package identity/version, an OSV batch/detail request failed, a
  provider returned no packages, no supported repository manifest was
  detected, or the original scanner/provider scope could not be independently
  verified.

A bounded result says exactly what was and was not checked, names the skipped
components, and gives the remedy — because "no findings" is the most
dangerous thing a scanner can display:

```text
10 of 21 component(s) were checked against OSV and none had a known
vulnerability. 11 component(s) could not be checked because the source lists
them without a resolved version: uvicorn, pytest, rich, fastapi, httpx and 6
more. Everything that could be checked was CI/workflow tooling, so no
application dependency was actually assessed. Commit a lockfile (uv.lock,
poetry.lock, package-lock.json, pinned requirements.txt) or upload scanner
output for full coverage.
```

That last warning matters most. **GitHub's Dependency Graph lists a
repository's dependencies without resolved versions when no lockfile is
committed**, and OSV cannot match a range. The entries that remain checkable
are then the GitHub Actions in your workflows — so a repository import can
report zero findings having examined nothing you actually ship. PatchTriage
says so rather than letting the empty result read as a clean bill of health.

Neither state is an SSVC Defer decision or proof that the target is secure.
Every non-`complete` status is highlighted in both the GUI and downloadable
HTML report. The result records total, queryable, queried, skipped, and failed
components so the operator can decide whether the evidence is sufficient.

## Bundled demo

The demo uses frozen Trivy, Grype, EPSS, CISA KEV, NVD, and CISA Vulnrichment
evidence, so it works without a network or API key. Assessed against an Open,
MEF-Failure, Critical-safety target, its four deduplicated findings illustrate
why severity alone is not the deployment decision:

| SSVC outcome | Vulnerability | Package | CVSS | EPSS | CISA KEV | CISA Automatable |
|---|---|---|---:|---:|---|---|
| Immediate | CVE-2022-22965 | spring-beans | 9.8 | 0.945 | Yes | Yes |
| Out-of-Cycle | CVE-2023-4911 | libc6 | 7.8 | 0.856 | Yes | No |
| Scheduled | CVE-2024-3094 | xz-utils | 10.0 | 0.372 | No | Yes |
| Scheduled | CVE-2021-23337 | lodash | 7.2 | 0.018 | No | — |

Both known-exploited findings are surfaced before the CVSS 10.0 finding, but
they do not receive the same deadline: Spring4Shell is remotely automatable
and lands on **Immediate** (3 days), while the equally KEV-listed local
privilege escalation in glibc is **Out-of-Cycle** (14 days). The exact outcome
stays explainable from the SSVC path and target context. This small demo
proves pipeline behavior, not real-world effectiveness.

The demo's **Outcome check** table asks what each ranking method would surface
when only the top *k* findings can be reviewed. A cell shown as `x/y` means
"`x` target findings surfaced in this top-*k* queue, out of `y` target findings
in the complete demo result." For example, `1/2` at `top 1` means that ranking
puts one of the two relevant findings first. **KEV** counts CISA Known
Exploited Vulnerabilities; **Urgent** counts SSVC Immediate or Out-of-Cycle
(P1/P2) decisions. The table compares ordering behavior; it is not a success
score or probability.

## Scriptable usage

```bash
# Scanner output to JSON and self-contained HTML reports
patchtriage run trivy.json grype.json \
  --assets assets.yaml \
  --html report.html \
  -o report.json

# SBOM to assessed findings through OSV.dev
patchtriage run sbom.spdx.json --html report.html

# Enter explicit target context without an inventory
patchtriage run trivy.json \
  --ssvc-exposure open \
  --ssvc-mission-impact mef_failure \
  --ssvc-safety-impact critical

# Skip slower NVD enrichment; retain EPSS and CISA KEV
patchtriage run trivy.json --no-nvd

# Query every vendor connector, or disable vendor advisories
patchtriage run trivy.json --vendor-sources all
patchtriage run trivy.json --no-vendor-advisories
```

An advanced `--ssvc-automatable yes|no` override exists for cases where an
analyst has established the value for the vulnerabilities in that run. Do not
use it as a generic property of the target.

Example `assets.yaml`:

```yaml
assets:
  - match: "web-frontend*"
    system_exposure: open
    mission_impact: mef_failure
    safety_impact: critical
```

Generate inputs with scanners you already use:

```bash
trivy image --format json -o trivy.json myorg/web-frontend:1.4
grype myorg/web-frontend:1.4 -o json > grype.json
osv-scanner scan source --format json --recursive ./repo > osv.json
```

## Apply and verify a dependency patch

`patchtriage remediate` turns a confirmed upgrade action from the JSON report
into a real repository diff. It clones the local repository's committed
`HEAD` into an isolated output directory, changes the dependency declaration,
refreshes a supported lockfile with package lifecycle scripts disabled, runs
the checks explicitly supplied by the operator, and rescans with OSV-Scanner
when it is available.

For a local guided workflow, run the command without arguments. It walks
through the report, local Git repository, upgrade action, verification
commands, and output directory, shows the execution plan for confirmation,
then prints the exact Git commands for reviewing or applying the patch:

```bash
patchtriage remediate
```

The existing `patchtriage start` wizard also offers this remediation step
after it creates a JSON and HTML triage report.

```bash
# 1. Produce findings and the package-level action queue.
patchtriage run osv.json -o report.json

# 2. Patch the highest-priority confirmed upgrade in an isolated clone.
patchtriage remediate report.json \
  --repository ./application \
  --output-dir ./out/application-remediation \
  --check "npm test"

# Select another report action when needed.
patchtriage remediate report.json \
  --repository ./application \
  --action-id 'upgrade:application:npm::lodash:4.17.20' \
  --output-dir ./out/lodash-remediation
```

The output contains:

- `workspace/`: a Git clone on a `patchtriage/<package>-<version>` branch;
- `remediation.patch`: the reviewable binary-safe Git diff;
- `remediation.json`: source commit, action, commands, changed files, scan
  result, and verification status;
- `osv-remediation.json`: the post-change scan when OSV-Scanner is available.

Direct dependency editing currently supports npm/pnpm `package.json`, Python
`requirements*.txt`, PEP 621 `pyproject.toml`, and Poetry dependency sections.
Lockfile refresh supports `package-lock.json`, `pnpm-lock.yaml`, and `uv.lock`
when their package-manager executable is installed. Unsupported lockfiles are
left unchanged and called out in the result. The command never modifies the
source checkout and never pushes, merges, or deploys a change.

If a package is declared in several directories of a monorepo, choose one with
`--manifest path/to/package.json`. A manifest pinned to a version other than
the one in the report is refused, because the report does not describe that
checkout.

Package managers and the rescan run with a minimal environment and an isolated
home directory, so tokens and your user-level registry settings are not
available to them. To use a private registry, list the variables to forward in
`PATCHTRIAGE_REMEDIATION_PASS_ENV` (comma-separated). `--check` commands are
your own and keep your full environment.

A lockfile is left unchanged, with a warning, when refreshing it would run code
from the repository: a project-level `.npmrc` or `.pnpmfile.cjs`, or a
`pyproject.toml` with dynamic metadata, a local build backend, or `tool.uv`
settings. PatchTriage also no longer overrides Git's ownership check. If Git
reports dubious ownership, add the repository with
`git config --global --add safe.directory <path>` after confirming you trust it.

In Docker, place (or clone) the application under the PatchTriage folder so it
appears below `/work`:

```powershell
docker compose run --rm triage remediate /out/report.json --repository /work/application --output-dir /out/application-remediation
```

## Evidence connectors

Core enrichment uses EPSS, CISA KEV, CISA Vulnrichment, and NVD. By default
(`auto`) every CVE is also checked against Red Hat, Microsoft, and Exploit-DB;
Ubuntu, Debian, and GitHub are added from package and distribution metadata.
`--vendor-sources all` queries every connector.

| Source | Evidence returned |
|---|---|
| Microsoft MSRC | Security Update Guide entry and monthly update document (a missing record is not an error) |
| Red Hat RHSA | Advisory, severity, and released packages |
| Ubuntu USN | Advisory, affected packages, and fixed versions |
| Debian Security Tracker | Distribution release status and fixed versions |
| GitHub GHSA | Advisory, ecosystem packages, patched version, and vulnerable functions |
| Exploit-DB | Published exploit entries; a hit is public PoC evidence for SSVC Exploitation |

The public evidence connectors work without credentials. In a local
deployment, `GITHUB_TOKEN`/`GH_TOKEN` supplies the repository access granted
to that token and raises GitHub API rate limits; `NVD_API_KEY` raises the NVD
rate limit. Connector failures are recorded per finding and do not abort the
assessment. Exploit-DB is searched live for each CVE on every run and its
results are never written to disk; a failed search is not recorded as a
completed exploit search.

When NVD rate-limits a run (HTTP 403 or 429), PatchTriage waits once, as long
as `Retry-After` asks and at most 10 seconds, then stops NVD requests for 30
seconds while still using cached NVD records and the other sources. Per-CVE
lookups share one time budget per run, 900 seconds by default
(`PATCHTRIAGE_ENRICH_BUDGET_SECONDS`). Past it, only cached records are used;
every lookup that was skipped is recorded as failed, so the result is marked
coverage incomplete instead of the run staying open. Re-running fills the gaps
from the cache.

## Optional AI explanations

AI does not decide. A model can answer the same question differently, can be
steered by text inside an advisory, and leaves no rule to audit. PatchTriage uses
it for what rules cannot do: read prose, propose a value with a quote as
evidence, and explain a result.

The `ai` backend is provider-neutral. Choose exactly where finding evidence is
sent; PatchTriage never switches providers implicitly when more than one is
configured. The Docker image already includes the AI client libraries; set the
variables in the same PowerShell window before `docker compose ...`.

A provider receives the vulnerability ID, public scores, the SSVC categories, the
ecosystem and plain version numbers. The package name is sent when OSV.dev matched
the package itself (SBOM and repository scans) or a vendor advisory names it. Title and description are sent
only when PatchTriage got them from OSV.dev. Results of other scanners can contain internal names, so
their text and package names stay on your computer, and the explanation speaks of
"the affected package".

Anthropic:

```powershell
$env:PATCHTRIAGE_AI_PROVIDER = "anthropic"
$env:ANTHROPIC_API_KEY = "..."

docker compose run --rm triage run /work/trivy.json --triage ai --html /out/report.html
docker compose run --rm triage run /work/trivy.json --triage cascade --html /out/report.html
```

OpenAI:

```powershell
$env:PATCHTRIAGE_AI_PROVIDER = "openai"
$env:OPENAI_API_KEY = "..."
$env:PATCHTRIAGE_AI_MODEL = "<model-id>"

docker compose run --rm triage run /work/trivy.json --triage ai --html /out/report.html
```

OpenAI-compatible gateways and local runtimes such as Ollama (from inside the
container, the host is `host.docker.internal`):

```powershell
$env:PATCHTRIAGE_AI_PROVIDER = "ollama"
$env:PATCHTRIAGE_AI_BASE_URL = "http://host.docker.internal:11434/v1"
$env:PATCHTRIAGE_AI_MODEL = "<local-model-id>"

docker compose run --rm triage run /work/trivy.json --triage ai --html /out/report.html
```

- `rules`: deterministic SSVC only; default and suitable for CI.
- `ai`: deterministic SSVC plus a provider-generated explanation.
- `cascade`: screens every result and escalates only urgent, uncertain, or
  audit-failing explanations to the larger configured model.
- `claude`: deprecated compatibility alias for `ai --provider anthropic`.

If an API call fails, the finding falls back to deterministic output. The
audit rejects outcome, action, deadline, or signal claims that conflict with
the evidence.

## Pipeline

```text
scan JSON / SBOM
        |
        v
ingest -> deduplicate -> apply target context -> enrich threat/vendor evidence
        -> SSVC Deployer decision -> machine audit -> remediation plan
        -> JSON + self-contained HTML report
        -> isolated dependency patch -> checks + rescan -> reviewable diff
```

Aliases such as CVE and GHSA are merged conservatively. Correlation keeps the
package ecosystem, purl namespace, installed version, and asset identity, so
same-name packages or different installed versions are not silently combined.
Remediation version ordering handles common SemVer, PEP 440, Maven qualifier,
and Debian-style forms and retains conflicting candidates instead of
discarding them. Evidence
provenance is retained in the JSON result. The HTML report has no CDN
dependency and can be opened offline or attached to a review ticket.

## Reproducibility and reviewer verification

The container image installs the exact Python packages of `docker/requirements.txt`,
checked by hash, on a base image pinned by digest. The same commit therefore installs
the same Python packages on any day. Git and Node.js come from Debian at build time and take
its security fixes. An install with pip outside Docker uses the version ranges in
`pyproject.toml`. To update the locked versions, run the command at the top of
`docker/requirements.in`.

Run the current engine's offline proof from a clean checkout:

```powershell
docker compose run --rm triage verify --repeats 100 --output /out/verification_report.json
```

The verification command checks:

- all 72 published SSVC Deployer decision-table paths;
- all 16 published Human Impact combinations;
- target-registry context reaching the production decision engine unchanged;
- conservative handling of unknown context;
- repeated deterministic decision hashes;
- the frozen end-to-end ingest-to-audit pipeline;
- detection of altered outcomes, actions, deadlines, and decision paths.

The output includes SHA-256 fingerprints for the expectation data, frozen
inputs, engine source, and decisions. Run it twice and compare
`input_fingerprint` and `decision_fingerprint`; timestamps and environment
metadata may differ.

See [VALIDATION.md](VALIDATION.md) for the reviewer protocol. Files
under `benchmarks/` are retained as historical engineering artifacts and are
not evidence of the current SSVC engine's real-world effectiveness.

## Deployment notes

The GUI binds to localhost by default. For a trusted container or platform
service, bind explicitly and supply its assigned port:

```bash
PATCHTRIAGE_ALLOWED_HOSTS=triage.example.com \
  patchtriage serve --host 0.0.0.0 --port 8765 --no-browser
```

The local console has no sign-in, so it refuses a non-loopback address unless
you name its host (`PATCHTRIAGE_ALLOWED_HOSTS`), run public mode, or run in a
container that publishes the port on 127.0.0.1 (`PATCHTRIAGE_LOCAL_CONTAINER=1`,
set by Docker Compose). Naming a host is not access control: put your own in front.

Do not use `patchtriage demo` as a web-service start command: it writes a
report and exits, so no port remains open. The production demo at
[patch-triage.com](https://patch-triage.com/) runs the same container entry
point on AWS Lightsail. Place any non-demo internet-facing instance behind the
access controls appropriate for vulnerability and asset data.

Use explicit deployment settings behind TLS termination:

```bash
PATCHTRIAGE_DEPLOYMENT_MODE=public
PATCHTRIAGE_ALLOW_GENERIC_REPOSITORIES=false
PATCHTRIAGE_COOKIE_SECURE=true
PATCHTRIAGE_ALLOWED_HOSTS=your.public.hostname
PATCHTRIAGE_BUILD_SHA=<deployed-git-sha>
```

Local mode answers only to `localhost` and loopback addresses. To reach it by a
LAN name or IP, list those in `PATCHTRIAGE_ALLOWED_HOSTS`. A public deployment
offers AI backends only with `PATCHTRIAGE_PUBLIC_AI=true`. Those runs spend the
operator's key, so they are bounded server-wide rather than per session:
`PATCHTRIAGE_PUBLIC_AI_RUNS_PER_HOUR` (default 10) AI runs started per rolling
hour across all visitors (a run counts when it is accepted, even if it later
fails; `0` turns public AI off), and `PATCHTRIAGE_PUBLIC_AI_MAX_FINDINGS`
(default 25) findings per run sent to the provider, the most urgent first in
deterministic order. The rest keep the deterministic result; the GUI result
header, run message and HTML report say how many. A run refused by the hourly
budget gets `429` with `error_code: ai_budget_exhausted`, sends nothing, and
the rules backend stays available.

`/api/config` exposes the application version, build SHA, UI schema version,
repository capabilities, retention, and anonymous-workspace limits. Local and
hosted deployments serve the same HTML and API; unavailable capabilities are
reported and disabled rather than implemented as a separate interface.

## Limits

- Automatic patching currently covers supported direct npm and Python
  dependency declarations; arbitrary source-level vulnerability fixes are not
  generated.
- Remediation creates an isolated review workspace and patch artifact. It does
  not push, merge, deploy, or modify the source checkout.
- The result page lists at most 250 findings at a time. The chart and its
  filters cover every finding loaded, and the full report lists them all.
- A request must reach the server within 120 seconds. Set
  `PATCHTRIAGE_REQUEST_DEADLINE_SECONDS` higher for large uploads over a slow
  connection.
- A damaged settings file is not used. PatchTriage names the file at start;
  `patchtriage setup` writes a new one and keeps the old as `config.json.damaged`.
- It is not a replacement for a vulnerability scanner.
- No tool can correctly scan every repository URL or ecosystem. Unsupported,
  inaccessible, or insufficiently described inputs fail explicitly or
  produce `coverage_incomplete`; they are never presented as a clean result.
- An empty result is not proof that a target is secure.
- SSVC depends on accurate organizational context and current threat evidence.
- The built-in evaluation compares queue orderings on the supplied inventory;
  it is not independent ground truth for remediation effectiveness.
- Human review remains required for inferred inputs and important deployment
  decisions.

## Development

Contributors working on the source need Python 3.10+ on the host:

```bash
python -m pip install -e ".[dev]"
pytest -q
node --test tests/webapp_state.test.cjs  # GUI recovery/queue tests; Node 20+
patchtriage verify --repeats 25 --output verification_report.json
```


### Fonts

The console, the hosted page and the HTML reports use three bundled fonts:
Outfit for the logo and headings, Inter for text, tables and numbers, and
JetBrains Mono for CVE IDs and code. Nothing is loaded from a font service.
HTML reports embed the fonts, which adds about 135 KB to each file, so a saved
report looks the same offline. Japanese text uses a font installed on your computer.

Every family, size, weight and tracking value is a token in
`src/patchtriage/webapp/typography.css`. `scripts/build_fonts.py` rebuilds the
WOFF2 files from the Google Fonts sources. Each font is under the SIL Open Font
License; the license texts are next to the files.

## Local continuous monitoring

Start with `docker compose up -d --build gui` on the loopback interface. Use the same browser profile and host for each visit. No login. Keep the dashboard private. The public deployment mode does not mount monitor routes. The Compose GUI port is bound to 127.0.0.1. For an offline demonstration use the CLI demo or disable the monitor and use the bundled demo.

1. Overview and Intelligence read SQLite even with no targets. First sync needs Internet access. KEV runs at startup, every 15 min and around 08:00 JST. Initial NVD covers 30 days of changes, then a two-hour delta with overlap. The initial window is split into three-day slices, newest first. Each slice is committed separately and a restart resumes at the next one; the success time is recorded only when all of them are stored, so no gap is skipped. NVD publications of days 31–90 are added once for the activity chart in ten-day slices; if one fails, the normal window is still saved and the rest is retried. GitHub advisories cover seven days initially. CVE records (hourly) and Exploit-DB search metadata (six-hourly) rotate through up to 20 public IDs per run. They are partial samples, not a full mirror. EPSS refreshes daily for known NVD/KEV IDs from the bulk file; if that is unavailable, the query API is used in batches of 50. Only the latest score is stored. EPSS runs once more right after the first NVD synchronization. EPSS, CVE and Exploit-DB wait for public IDs on first launch. Newly added IDs may need the next cycle. KEV daily counts stay unconfirmed until a successful refresh at or after 08:00 JST. First detections include the initial import. Search recognizes compact forms of explicit nicknames such as “aka Demo-Bug” via “demobug”. A failed source keeps the previous successful snapshot. Look at Settings before interpreting an empty feed. On Overview a dash means not collected and `0` means collected with no match; a failed source is labelled. **Last 24 hours** uses exact times for NVD; KEV and Exploit-DB publish dates only, so both dates the window touches are included. A public PoC counts on the day its first reference appeared: the Exploit-DB publication date, or the day an NVD reference was first observed. Charts use JST days, and today's point is incomplete. Select a finding to open `/vulnerability?cve=…` with its SSVC rationale, evidence, review form and decision history.
2. Assets opens the workspace directly at /assets. The shared navigation keeps the selected target and running jobs in place. Use the browser history to return to Intelligence or Triage. Import a repository, scan or SBOM, set exposure and impact, and run triage. Each successful non-demo run registers the CVE findings resolved by the existing pipeline. Repeat after changing assets or context and to discover newly affected packages. An absent finding is not proof of non-applicability. Archived decisions are not substitutes for fresh scanner runs.
3. Triage shows per-workspace re-evaluation for existing CVE matches when KEV or NVD evidence changes. It does not rewrite the original report or BOD evaluation. Record network reachability and code invocation independently with local evidence. Neither changes SSVC automatically. Confirming Automatable here affects the monitor snapshot only. Use Assets for enduring overrides and explicit System Exposure. A new asset run replaces the monitor inputs. If KEV disappears, investigate the retained Active result and refresh the underlying asset evidence.
4. Agent Activity lists up to 100 recent calls. Settings reports configuration and source state. KEV and NVD connection tests use the fixed upstream endpoints without updating cursors. Intelligence displays prior placement hypotheses for an exact KEV vendor/product pair for 30 days, with version applicability unconfirmed. Settings also shows progress and the next run, and Sync now brings a free source forward (at most once a minute). Change `.env` and recreate the GUI container. No API key entry or secret readback in the browser.

|Environment|Meaning|
|---|---|
|PATCHTRIAGE_MONITOR=0|Disable the new local service|
|NVD_API_KEY|Optional NVD header|
|PATCHTRIAGE_SBOM_RECHECK=1|Match stored SBOMs against OSV.dev once a day. Off by default because it sends package names and versions to OSV.dev and package registries without a click. See below.|
|PATCHTRIAGE_X_ENABLED=1 and X_BEARER_TOKEN|Opt into paid recent search. PATCHTRIAGE_X_LIMIT defaults to 20 results per request, clamped to 10–100. PATCHTRIAGE_X_QUERY changes the query. Partial windows are not complete trends.|
|PATCHTRIAGE_X_POST_USD and PATCHTRIAGE_X_DAILY_USD|Required for X. Enter a conservative USD price per post and daily cap as positive decimals. Each request reserves the maximum number of results before sending. Reservations persist across restarts and timeouts until midnight UTC. Check actual billing with the provider.|
|PATCHTRIAGE_INPUT_USD_PER_MILLION and PATCHTRIAGE_OUTPUT_USD_PER_MILLION|Agent Activity estimates USD from reported token counts and these two rates at call time. Cached tokens use the same input rate. Missing prices or usage appear as unknown.|
|PATCHTRIAGE_AGENTS=1|Opt into analyst-triggered structured suggestions. Configure PATCHTRIAGE_AI_PROVIDER, credentials and model as described above.|
|PATCHTRIAGE_AUTO_AGENTS=1|Start with automatic research on. The **Automatic research** switch in Agent Activity overrides it for the current browser workspace.|
|PATCHTRIAGE_DAILY_CALLS|Default 10, maximum 500 provider attempts per UTC day per browser workspace. Set 0 to prevent new calls. This is not a monetary cap. Set separate provider-side spending limits.|

### Daily SBOM check

A triage run reports the CVEs known at that moment. Collected feeds update those
findings, but a CVE published later is matched to your packages only by another
run. With `PATCHTRIAGE_SBOM_RECHECK=1` PatchTriage asks OSV.dev again once a day
while it is open, starting a day after the last triage run.

- New CVEs are enriched, decided by the same SSVC table and added to Triage with
  the **SBOM check** mark. The next triage run takes them over.
- Existing decisions, reviews and reports are never changed, and a CVE missing
  from the answer is not treated as fixed. The result page in Assets shows the
  last triage run, so run triage again to update it.
- **Checked** shows how many packages the check covered. "0 new" says nothing about
  packages without a usable version. They are not sent more than once a day.
- OSV.dev receives the package names and versions. As in a triage run, packages
  listed without an exact version are also looked up by name in their registry
  (npm, PyPI and others). CVE sources receive only the new CVE IDs.
- It checks the stored SBOM, not the current state of the system. Upload a new
  SBOM after you change dependencies.
- Only CycloneDX and SPDX files can be checked. For Trivy, Grype or OSV scanner
  results, run the scanner again. Findings without a CVE ID are not monitored.
- If OSV.dev or a registry is unreachable or partly fails, the check is retried after one hour, then at
  growing intervals of up to a day. Settings shows the state of each asset and
  **Check now**.

### When a public source changes

Collected records update the findings of your assets. A value published for the
first time, and any change that raises a priority, applies at once. A correction,
a rejected CVE record or a removed exploit reference that alone would lower the
decision or the focus does not: the earlier value stays in force, the finding is
marked **Needs review**, and the vulnerability page names what changed. Run triage
on the asset to use the new values. The page also shows which CVSS vector and CWE
were used, where they came from, and what NVD publishes now.

A CVE that CISA removes from KEV keeps its Active assessment and inputs. You can
still record reachability.

Two open pages cannot overwrite each other. The second one shows the review saved
first and keeps your text. **All reviews** lists every earlier one.

### Monitor agents

Two agents work in sequence, and neither decides a priority:

1. The **intelligence agent** reads the public records of a CVE and describes the
   product, its usual placement and the impact. It lists the sign-in, the feature
   and the versions an attack needs separately, each with its quote and a question
   for you. They describe the product and never change an input. What the records
   do not say is shown as not stated.
2. The **triage agent** receives the checked notes of the first one, the same
   public records, one exposure category and, if you recorded asset details, facts
   about the asset as fixed words such as `feature_enabled: yes`. It proposes values for unconfirmed
   SSVC inputs, or a question for the analyst.
3. You check the quoted evidence and confirm an input. You can also accept, hold or
   reject a proposal with a reason, which only records your opinion. The SSVC table decides.

Start them from **Research next finding** in Agent Activity or from a
vulnerability page. Turn on **Automatic research** in Agent Activity to let them
work through the queue in the background, most urgent finding first. The choice
is kept for this browser workspace and takes effect at once; a finding in progress
is completed. Agent Activity highlights the running step with its CVE and
elapsed time, and a dot in the navigation shows on every page that an agent is
working. The page also shows the queue,
the requests left today and the reason whenever a request gave no result.
Findings with a checked suggestion carry an **AI note** mark in Triage.

- The queue holds findings whose system exposure or automatable status is unconfirmed,
  because agents can propose only these SSVC inputs. Mission and safety impact are
  yours to set in Assets, and exploitation comes from the collectors. A finding that
  lacks only those uses no requests. You can still research it from its page.
- An older CVE outside the synchronized window is read from NVD by its ID.
- An assessment belongs to one asset. Another asset with the same CVE shows its own
  suggestions, or none. Product notes come from public records and apply to all.
- A suggestion can be used only while the records, the asset, the provider and the
  model are the ones it was made with. Otherwise it moves to **Earlier
  suggestions** with its date. An NVD record that was looked up counts for 7 days.
- A rejected key, a rate limit or an outage pauses automatic research for 5
  minutes, doubling up to 6 hours. The findings stay in the queue. A restart ends
  the pause, so a corrected key works at once.
  A timeout or a lost connection counts as an outage, not as a rejected answer.
- Two rejected answers set a finding aside until the next UTC day, then it comes
  after the others. A CVE without text in NVD is asked for again after a day. New
  evidence or a changed asset brings a finding back at once. This survives a restart.
- One request of the daily limit is one request to the provider. PatchTriage turns
  off the automatic retries of the client library here.
- The source next to a suggestion opens the cited record with the quoted words
  marked. An earlier version of a record is named as such and is not linked.
- Agent Activity lists each investigation with its requests, reused answers,
  discarded notes and cost. An unknown cost is not counted as zero, and a reused
  answer is not counted twice.
- Up to three browser workspaces are researched at the same time, one finding each.
- A new version of the prompt, the criteria or the answer format never reuses an
  older answer. The older ones stay readable.
- **Suggest assessment** on a vulnerability page counts for the queue as well.
  **Research product** does not, because it answers nothing about your asset.
- **Test connection** in Settings checks the key and the model without a paid
  request.
- Small local models work, but many of their notes are rejected or of little use.
  Expect about a minute per finding without a GPU.

Monitor agents send a CVE, selected public record fields, hashes, checked notes about them, and optionally one exposure category with recorded facts from a fixed list of words. They never receive raw targets, SBOMs, VEX documents, names, addresses, routes or your notes. No allowed answer says that a finding does not apply. Each suggestion must quote its cited record word for word; others are dropped. A suggested SSVC input needs a quote of at least three words. One that contradicts the published CVSS metrics is flagged and cannot be adopted with one click. A matching quote shows where a text comes from, not that it supports the value. A quoted sentence with a negation or a condition is marked, and you decide. **Use in review** selects the value and records which suggestion you started from. It never writes your evidence, and a quote alone is not accepted as evidence. Only your confirmation changes an SSVC input. With automatic research on, the most urgent finding with unconfirmed inputs is researched first. The original CLI / GUI explanation backend is a separate feature. Keep the original backend on rules if you only want monitor suggestions. Disable both X and agents to avoid their paid APIs.

Storage is under the existing private config directory (Compose config volume). The shared intelligence.sqlite3 stores public records. Per-browser sessions contain targets/decisions.sqlite3. Session cleanup removes private decisions and activity. Back up the **entire** config directory with the service stopped, including any SQLite sidecars and existing credentials. Restore to an empty private directory with the service stopped. Restoring access to a browser workspace requires its original unexpired session cookie. `patchtriage backup FOLDER` copies every database consistently while the service runs, without keys. See [backup and restore](EVIDENCE.md#reports-backup-and-replay). Never commit these files.

Offline checks: `scripts/check.sh` runs the Python, Node, verification and browser checks in parallel. CI runs it with `CHECK_STRICT=1`, which fails when an optional check is not installed. Also run `docker compose config --quiet`.


For the browser smoke test, install Playwright in the test environment and run
`python -m playwright install chromium`. Start the local GUI on port 8765 and run
`python tests/browser_monitor.py`. Add `--live` to exercise both connection buttons.
This uses a fresh browser profile. The monitor continues its normal background sync.

Run `python tests/browser_visual.py` for every screen, layout and state with fixture data
(`--shots DIR` keeps screenshots).
Run `python tests/browser_replay.py` with an editable install to replay an old CVE
entering KEV twice, inspect the Active path and submit a review in Chromium.
This test runs its own loopback server with temporary storage and fixture data.
