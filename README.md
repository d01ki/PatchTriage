# PatchTriage : Evidence-Driven Patch Prioritization


[![CI](https://github.com/d01ki/PatchTriage/actions/workflows/ci.yml/badge.svg)](https://github.com/d01ki/PatchTriage/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Decision model: CERT/CC SSVC Deployer](https://img.shields.io/badge/decision-CERT%2FCC%20SSVC%20Deployer-5b5bd6.svg)](https://certcc.github.io/SSVC/howto/deployer_tree/)

PatchTriage turns vulnerability scans or SBOMs into environment-specific patch
decisions. It deduplicates findings, adds exploitation and vendor evidence, and
applies the deterministic
[CERT/CC SSVC Deployer model](https://certcc.github.io/SSVC/howto/deployer_tree/)
to produce an action queue: **Immediate**, **Out-of-Cycle**, **Scheduled**, or
**Defer**. The local console also collects public intelligence (CISA KEV, NVD,
EPSS and more) in the background and reassesses your findings when the evidence
changes.

> AI never chooses the SSVC outcome and never invents a score. Optional AI
> explanations are checked against the deterministic result. Monitor agents
> can also suggest evidence for separate analyst review.

![PatchTriage Overview: new CVEs, KEV additions, public PoCs and X trends, the vulnerability activity chart, SSVC decisions for monitored assets, and the priority queue](docs/demo.png)

*Overview with sample data. Your own console shows the feeds and assets it has collected.*

<details>
<summary>Decision path for a single finding</summary>

![Assets with the bundled offline demo: the SSVC Deployer decision path of CVE-2022-22965: Active, Open, Automatable, High human impact, Immediate](docs/demo-decision-path.png)

</details>

## How it works

```mermaid
flowchart TB
  subgraph A["2. Asset management"]
    SBOM["SBOM, repository<br/>or scan file"] --> ADB[("Assets and context")]
    ENV["System exposure, mission<br/>and safety impact"] --> ADB
  end
  subgraph I["1. Vulnerability intelligence"]
    SRC["Collectors: KEV, NVD,<br/>EPSS, GitHub and more"] --> VDB[("Vulnerability data")]
  end
  subgraph T["3. Risk-based triage"]
    MATCH["Match packages to CVEs<br/>(OSV.dev or the scan file)"] --> SSVC["SSVC decision table<br/>(fixed, no AI)"]
    subgraph G["AI agents (optional, off by default)"]
      IA["Intelligence agent"] -->|checked notes| TA["Triage agent"]
    end
    MATCH -.->|unconfirmed inputs| IA
    TA -.->|quoted suggestions| REVIEW["Analyst review"]
    REVIEW -->|confirmed values only| SSVC
    VEX["OpenVEX, build and<br/>route evidence (optional)"] --> APP["Applicability and<br/>reachability"]
    MATCH --> APP
    APP -->|exact match, approved| HIST
    SSVC --> HIST[("Decisions and history")]
  end
  ADB --> MATCH
  VDB -->|latest evidence| SSVC
  VDB -.->|public records| IA
  HIST --> UI["PatchTriage console"]
  ADB --> UI
  VDB --> UI
```

Collection, matching and the SSVC table work without AI. Dotted lines exist only
when the agents are on. Agents read public records and suggest inputs with a
quote; a suggestion changes a decision only after an analyst confirms it. A
finding leaves the queue only with exact evidence for your build, the approval of
a person and a review date: see [evidence-aware triage](docs/EVIDENCE.md). See also
[what leaves your computer](docs/SECURITY.md#what-leaves-your-computer).

## Quick start (Windows PowerShell)

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) and
Git. Python is not required.

**1. Clone**

```powershell
git clone https://github.com/d01ki/PatchTriage
cd PatchTriage
```

**2. Set up** (builds the container image once)

```powershell
docker compose build
```

Optional but recommended: a free NVD API key makes the first data collection
several times faster. Everything also works without it.

```powershell
Copy-Item .env.example .env
notepad .env                    # paste the key after NVD_API_KEY=
```

[Request the key](https://nvd.nist.gov/developers/request-an-api-key) with an
email address, then open the link NVD sends you. `.env` is ignored by Git and
also holds the other [optional settings](#optional-settings).

**3. Run** — pick one.

| | Command | Best for |
|---|---|---|
| A | `docker compose up -d gui` → open <http://localhost:8765> | Dashboard, continuous monitoring, repository URL or SBOM import |
| B | `docker compose run --rm start` | Guided run in the terminal |
| C | `docker compose run --rm demo` | Offline demo, no network or keys |

**4. Open the report**

```powershell
Invoke-Item .\out\report.html        # B: guided run
Invoke-Item .\out\demo_report.html   # C: demo
```

**5. Stop** the GUI with `docker compose down` (targets and caches are kept).

### A. Web GUI

No login is required, and the console is reachable only from your computer.

1. Select **Assets** in the sidebar, then **Add target**. Name the system and
   answer the SSVC context you know (unknown is fine; it is flagged for
   confirmation).
2. Select **Import repository** and paste an HTTPS repository URL, or
   **Upload SBOM** to pick a scan/SBOM file. You can also drop the file there.
3. Select **Run triage**, then **Open full report**.

To look around first, select **Run the offline demo** in **Assets**.

| Page | What it shows |
|---|---|
| Overview | New CVEs, KEV additions, public PoCs, your SSVC results and the priority queue |
| Intelligence | Every collected CVE, searchable without an SBOM |
| Assets | Targets, evidence upload, triage results and reports. **Evidence and VEX** holds builds, routes, settings and OpenVEX documents |
| Triage | Priority queue, exclusion history and report; select a finding to see if it applies, what can reach it, why SSVC decided so, and what changed |
| Agent Activity | Requests made by the optional AI agents |
| Settings | Collector status, connection tests and organization settings |

A dash means not collected yet, `0` means collected with no match. AI and X are
off by default, and X also requires a per-post rate and a daily USD limit. Set `PATCHTRIAGE_MONITOR=0` before
starting to use the GUI without monitoring. See
[continuous monitoring](docs/GUIDE.md#local-continuous-monitoring) for settings
and limitations.

#### When is data collected?

In the background while the GUI runs, never while you open a page. Data stays
in a local database (a Docker volume), so a restart does not download it again.

| Source | Used for | Refreshed |
|---|---|---|
| CISA KEV | Known exploitation | At every start, then every 15 minutes |
| NVD | CVE details, CVSS, PoC references | Every 2 hours, changed records only |
| FIRST EPSS | Exploitation probability | Daily, one file |
| GitHub Advisory | Aliases | Every 3 hours, changed records only |
| CVE.org, Exploit-DB | CISA SSVC values, public exploits | Hourly / every 6 hours, 20 CVEs at a time |

Only the first start is slow: NVD's last 30 days are loaded newest first, then
the publications of the last 90 days. The first CVEs appear in under a minute,
each part is saved as it arrives, and an interrupted run continues where it
stopped. After a restart, only sources whose interval has passed are requested.
**Settings** shows the progress and next run of each source, and has a **Sync now**
button.

### B. Guided terminal run

To save API keys once for later runs, use `docker compose run --rm setup`
(optional; environment variables below take precedence). If the wizard asks
**Run setup first?** and you have no keys to save, answer `n`.

The wizard asks, in order:

1. **Input** — a GitHub repository URL, or a scan or SBOM path. The PatchTriage
   folder is visible to the container, so copy a file there first and enter its
   name: `Copy-Item C:\path\to\sbom.json .` → `sbom.json`
2. **Target context** — SSVC System Exposure, Mission Impact, Safety Impact,
   and the separate CISA BOD 26-04 inputs (press Enter for `unknown`).
3. **Backend** — `rules` (deterministic) unless an AI provider is configured.
4. **Report** — written to `.\out\report.html` and `.\out\report.json`.
5. **Local patch** (optional) — prepare a dependency upgrade in an isolated
   clone.

`github.com` URLs work by default. Other HTTPS Git hosts need
`$env:PATCHTRIAGE_ALLOW_GENERIC_REPOSITORIES = "true"` and are not available in
a public deployment.

### Optional settings

Put these in `.env` (copy `.env.example`, which explains every setting), then run
`docker compose up -d gui` to apply them. A variable set in the shell wins over
the file.

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | Faster NVD collection and enrichment (free) |
| `GITHUB_TOKEN` | Private repositories; higher GitHub rate limits (free) |
| `PATCHTRIAGE_AI_PROVIDER` + `ANTHROPIC_API_KEY` | AI explanations ([details](docs/GUIDE.md#optional-ai-explanations)) |
| `PATCHTRIAGE_AGENTS=1` | AI agents that propose evidence for your review |
| `PATCHTRIAGE_PORT` | Use another GUI port |

**Settings** in the GUI shows which keys are set. **Test connection** confirms
that NVD accepts yours.

### Inputs

Trivy, Grype, or osv-scanner JSON; CycloneDX or SPDX JSON SBOMs (resolved
online through [OSV.dev](https://osv.dev)); GitHub repository URLs (GUI and
guided terminal run).
A result marked **coverage incomplete** names what could not be checked — an
empty result is never proof of safety.

## Reading the result

| Outcome | Action | Workflow target |
|---|---|---:|
| Immediate | Act now | 3 days |
| Out-of-Cycle | Next available deployment opportunity | 14 days |
| Scheduled | Normal maintenance | 30 days |
| Defer | Monitor and reassess | 90 days |

Findings with the same outcome are ordered by fixed
[triage criteria](docs/GUIDE.md#triage-criteria-what-to-look-at-first): an
unauthenticated RCE or authentication bypass on an internet-facing system is
**Act first**; a local, client-side or denial-of-service issue without a public
exploit is **Watch**.

Day targets are PatchTriage workflow defaults, not CERT/CC values. CISA
BOD 26-04 is evaluated separately next to SSVC and is decision support, not a
compliance attestation.

## More documentation

- [Guide](docs/GUIDE.md) — SSVC model, CISA Vulnrichment, BOD 26-04, fleet
  import, continuous monitoring, scripted `run` options, dependency remediation, evidence connectors,
  AI backends, deployment, limits, development
- [Evidence-aware triage](docs/EVIDENCE.md) — OpenVEX, asset details, reachability,
  exclusions, organization settings, backup and restore
- [Repository import and coverage model](docs/REPOSITORY_IMPORT.md)
- [Reviewer validation protocol](docs/VALIDATION.md)
- [Security of PatchTriage itself](docs/SECURITY.md)

### macOS and Linux

Use the same `docker compose` commands, or `./run.sh` (`./run.sh demo`,
`./run.sh start`, `./run.sh` for the GUI). On Linux the terminal services run
as the owner of your clone, so reports in `./out` belong to you whatever your
user id; nothing extra to set.

### Without Docker

With Python 3.10 or newer (repository URLs are read through the GitHub API, so
no scanner is needed for GitHub):

```sh
python -m venv .venv
. .venv/bin/activate              # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
patchtriage demo                  # offline demo -> demo_report.html
patchtriage serve                 # GUI at http://localhost:8765
patchtriage start                 # guided terminal run
```

Importing non-GitHub HTTPS repositories without Docker also needs
`PATCHTRIAGE_ALLOW_GENERIC_REPOSITORIES=true` and
[osv-scanner](https://google.github.io/osv-scanner/) on `PATH`; the Docker
setup includes both.

## License

[Apache License 2.0](LICENSE)
