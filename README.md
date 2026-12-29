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
| Assets | Targets, evidence upload, triage results and reports |
| Triage | Monitored findings; select one for its decision rationale, evidence, review form and history |
| Agent Activity | Requests made by the optional AI agents |
| Settings | Collector status and connection tests |

Collectors start with the GUI and need Internet access; the first NVD
synchronization can take several minutes. A dash means not collected yet, `0`
means collected with no match. AI and X are off by default, and X also requires
a per-post rate and a daily USD limit. Set `PATCHTRIAGE_MONITOR=0` before
starting to use the GUI without monitoring. See
[continuous monitoring](docs/GUIDE.md#local-continuous-monitoring) for settings
and limitations.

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

Set these in the same PowerShell window before `docker compose ...`. All are
optional.

| Variable | Purpose |
|---|---|
| `$env:GITHUB_TOKEN = "..."` | Private repositories; higher GitHub rate limits |
| `$env:NVD_API_KEY = "..."` | Faster NVD enrichment |
| `$env:PATCHTRIAGE_AI_PROVIDER = "anthropic"` + `$env:ANTHROPIC_API_KEY = "..."` | AI explanations ([details](docs/GUIDE.md#optional-ai-explanations)) |
| `$env:PATCHTRIAGE_PORT = "9000"` | Use another GUI port |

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

Day targets are PatchTriage workflow defaults, not CERT/CC values. CISA
BOD 26-04 is evaluated separately next to SSVC and is decision support, not a
compliance attestation.

## More documentation

- [Guide](docs/GUIDE.md) — SSVC model, CISA Vulnrichment, BOD 26-04, fleet
  import, continuous monitoring, scripted `run` options, dependency remediation, evidence connectors,
  AI backends, deployment, limits, development
- [Repository import and coverage model](docs/REPOSITORY_IMPORT.md)
- [Reviewer validation protocol](docs/VALIDATION.md)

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
